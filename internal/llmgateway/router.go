// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package llmgateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"cloud.google.com/go/auth"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/usage"
	golog "github.com/ipfs/go-log/v2"
)

var logger = golog.Logger("agentmesh-llmgateway")

// MeshTarget describes one verified local or remote mesh inference:// target
// supplied by internal/node's MeshBackend.
type MeshTarget struct {
	PeerID      string // empty for local mesh service
	ServiceName string
	BaseURL     string // base URL dialed through Client
	Client      *http.Client
	Labels      map[string]string
}

// MeshModel describes one inference model advertised on the mesh together with
// its hosting peer ID (or "local" for a local mesh inference service).
type MeshModel struct {
	ID      string
	OwnedBy string
}

// VisibleModel describes a model exposed on /v1/models or /v1beta/models.
type VisibleModel struct {
	ID      string
	OwnedBy string
}

// MeshBackend decouples internal/llmgateway from internal/node while keeping
// all mesh Biscuit, tar_block, and attested-label enforcement inside internal/node.
type MeshBackend interface {
	IsAttached() bool
	IsConnected() bool
	ListModels(ctx context.Context) ([]MeshModel, error)
	// ResolveTargets returns verified, label-checked mesh providers for model,
	// ranked in failover order.
	ResolveTargets(ctx context.Context, model string, requiredLabels map[string]string, callerBiscuit []byte) ([]MeshTarget, error)
	// BorderTokenProvider optionally returns an auth.Credentials backed by the
	// control plane's border JWT STS exchange for zero-credential Vertex calls.
	BorderCredentials(ctx context.Context, destination, audience string) (*auth.Credentials, error)
}

// RequestMeta carries per-request session and identity context injected by the
// sidecar auth middleware (never trusted from raw client JSON).
type RequestMeta struct {
	RequestID       string
	SessionID       string
	Client          string
	Principal       string
	ActorNode       string
	MeshRoles       []string
	MeshTask        string
	SessionMode     api.GatewayMode // optional immutable session mode override
	PinnedProvider  string          // optional operator session pin
	PinnedModel     string          // optional operator session pin
	RequiredLabels  map[string]string
	CallerBiscuit   []byte
	PassthroughAuth string // captured only for public auth=passthrough
}

type resolvedTarget struct {
	name       string // provider name or "mesh/<peer>/<svc>"
	trustZone  string // enterprise | public | on-device
	routeKind  string // local-provider | mesh-peer
	model      string // final upstream model ID
	baseURL    string
	apiKey     string
	cfg        api.GatewayProviderConfig
	meshTarget *MeshTarget
}

type configuredProvider struct {
	cfg        api.GatewayProviderConfig
	trustZone  string
	httpClient *http.Client

	mu            sync.Mutex
	cachedModels  []string
	modelsExpires time.Time
}

// Gateway coordinates trust-zone routing, official SDK execution, native
// passthrough, correlation caching, and usage metering.
type Gateway struct {
	mu               sync.RWMutex
	mode             api.GatewayMode
	preference       api.RoutePreference
	defaultProvider  string
	activeProvider   string
	activeModel      string
	maxBodyBytes     int64
	homeDir          string
	providers        []*configuredProvider
	providersByName  map[string]*configuredProvider
	localEgressFloor map[string]string
	effectivePolicy  *api.GatewayPolicy

	mesh   MeshBackend
	cache  *CorrelationCache
	sink   usage.Sink
	pricer *usage.Pricer
}

// Options configures a new Gateway instance.
type Options struct {
	Config           api.GatewayConfig
	LocalEgressFloor map[string]string
	EffectivePolicy  *api.GatewayPolicy
	HomeDir          string
	Mesh             MeshBackend
	Sink             usage.Sink
	Pricer           *usage.Pricer
	UsePresets       bool
	ProbeOllama      bool
}

// New creates a configured Gateway with built-in presets when no explicit
// providers are declared and UsePresets is true.
func New(ctx context.Context, opts Options) (*Gateway, error) {
	mode := api.GatewayMode_GATEWAY_MODE_PUBLIC
	if opts.Config.Mode != "" {
		m, err := api.ParseGatewayMode(opts.Config.Mode)
		if err != nil {
			return nil, err
		}
		if m != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
			mode = m
		}
	}
	pref := api.RoutePreference_ROUTE_PREFERENCE_ENTERPRISE_FIRST
	if opts.Config.Preference != "" {
		p, err := api.ParseRoutePreference(opts.Config.Preference)
		if err != nil {
			return nil, err
		}
		if p != api.RoutePreference_ROUTE_PREFERENCE_UNSPECIFIED {
			pref = p
		}
	}

	maxMiB := opts.Config.MaxBodyMiB
	if maxMiB <= 0 {
		maxMiB = 64
	}
	pricer := opts.Pricer
	if pricer == nil {
		pricer = usage.NewPricer(opts.Config.Usage.Pricing)
	}

	g := &Gateway{
		mode:             mode,
		preference:       pref,
		defaultProvider:  opts.Config.DefaultProvider,
		maxBodyBytes:     int64(maxMiB) << 20,
		homeDir:          opts.HomeDir,
		providersByName:  map[string]*configuredProvider{},
		localEgressFloor: opts.LocalEgressFloor,
		effectivePolicy:  opts.EffectivePolicy,
		mesh:             opts.Mesh,
		cache:            NewCorrelationCache(defaultCorrelationCacheSize, defaultCorrelationTTL),
		sink:             opts.Sink,
		pricer:           pricer,
	}

	cfgs := opts.Config.Providers
	if len(cfgs) == 0 && opts.UsePresets {
		cfgs = BuiltinPresets(ctx, opts.ProbeOllama)
	}
	for _, p := range cfgs {
		if err := g.addProvider(p); err != nil {
			return nil, err
		}
	}

	// Enforce locked_mode immediately at boot if managed/control-plane policy demands it.
	if locked := g.effectivePolicy.GetLockedMode(); locked != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if !api.ModeAllowedByLock(g.mode, locked) {
			g.mode = locked
		}
	}
	usage.SetGatewayModeMetric(g.mode)
	return g, nil
}

func (g *Gateway) addProvider(cfg api.GatewayProviderConfig) error {
	if err := api.ValidateGatewayProviderConfig(cfg); err != nil {
		return err
	}
	if cfg.Backend == "" {
		cfg.Backend = api.GatewayBackendDirect
	}
	tz := api.InferProviderTrustZone(cfg)
	allowLocal := api.IsLoopbackURL(cfg.BaseURL)
	if cfg.Backend == api.GatewayBackendDirect {
		if _, isLoc, err := ValidateUpstreamBaseURL(cfg.BaseURL); err != nil {
			return err
		} else {
			allowLocal = isLoc
		}
	}
	cp := &configuredProvider{
		cfg:        cfg,
		trustZone:  tz,
		httpClient: HardenedHTTPClient(allowLocal, tz == api.TrustZoneEnterprise),
	}
	g.providers = append(g.providers, cp)
	g.providersByName[cfg.Name] = cp
	return nil
}

// UpdateEffectivePolicy atomically replaces the merged managed + control-plane
// GatewayPolicy and tightens the active default mode if required.
func (g *Gateway) UpdateEffectivePolicy(p *api.GatewayPolicy) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.effectivePolicy = p
	if locked := p.GetLockedMode(); locked != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if !api.ModeAllowedByLock(g.mode, locked) {
			logger.Warnf("[Gateway] policy locked_mode=%s tightened active mode from %s",
				api.GatewayModeString(locked), api.GatewayModeString(g.mode))
			g.mode = locked
			usage.SetGatewayModeMetric(g.mode)
		}
	}
}

// SetMesh updates the MeshBackend handle (used on hot-attach/detach).
func (g *Gateway) SetMesh(m MeshBackend) {
	g.mu.Lock()
	g.mesh = m
	g.mu.Unlock()
}

// EvictSession purges any in-memory correlation state for sessionID.
func (g *Gateway) EvictSession(sessionID string) {
	g.cache.EvictSession(sessionID)
}

// SetRoute updates the node default mode, preference, or active provider pin,
// enforcing managed and control-plane policy ceilings fail-closed.
func (g *Gateway) SetRoute(req *api.SetGatewayRouteRequest) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if req.GetMode() != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if locked := g.effectivePolicy.GetLockedMode(); !api.ModeAllowedByLock(req.GetMode(), locked) {
			return fmt.Errorf("mode %q is forbidden by enterprise policy (locked to %s)",
				api.GatewayModeString(req.GetMode()), api.GatewayModeString(locked))
		}
		g.mode = req.GetMode()
		usage.SetGatewayModeMetric(g.mode)
		logger.Infow("Gateway Route Mode Changed", "mode", api.GatewayModeString(g.mode))
	}
	if req.GetPreference() != api.RoutePreference_ROUTE_PREFERENCE_UNSPECIFIED {
		g.preference = req.GetPreference()
	}
	if req.GetClearOverride() {
		g.activeProvider = ""
		g.activeModel = ""
		return nil
	}
	if prov := strings.TrimSpace(req.GetActiveProvider()); prov != "" {
		if prov != "mesh" {
			p, ok := g.providersByName[prov]
			if !ok {
				return fmt.Errorf("unknown provider %q", prov)
			}
			if !api.ModeAllowsTrustZone(g.mode, p.trustZone) {
				return fmt.Errorf("provider %q (trust_zone=%s) is not permitted in %s mode",
					prov, p.trustZone, api.GatewayModeString(g.mode))
			}
		}
		g.activeProvider = prov
		g.activeModel = strings.TrimSpace(req.GetActiveModel())
	} else if req.GetActiveModel() != "" {
		g.activeModel = strings.TrimSpace(req.GetActiveModel())
	}
	return nil
}

// Mode returns the current default GatewayMode.
func (g *Gateway) Mode() api.GatewayMode {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.mode
}

// StatusSnapshot returns the current mode, preference, policy, and providers.
func (g *Gateway) StatusSnapshot(ctx context.Context) (
	mode api.GatewayMode,
	pref api.RoutePreference,
	effPolicy *api.GatewayPolicy,
	activeProv string,
	activeModel string,
	providers []*api.GatewayProviderStatus,
	meshModelCount int,
) {
	g.mu.RLock()
	mode = g.mode
	pref = g.preference
	effPolicy = g.effectivePolicy
	activeProv = g.activeProvider
	activeModel = g.activeModel
	provs := append([]*configuredProvider(nil), g.providers...)
	mesh := g.mesh
	g.mu.RUnlock()

	for _, cp := range provs {
		models := cp.listKnownModels(ctx, g.homeDir)
		healthy := g.providerKeyHealthy(cp)
		providers = append(providers, &api.GatewayProviderStatus{
			Name:      cp.cfg.Name,
			Protocol:  cp.cfg.Protocol,
			Backend:   cp.cfg.Backend,
			TrustZone: cp.trustZone,
			Healthy:   healthy,
			Models:    models,
			Labels:    cp.cfg.Labels,
		})
	}
	if mesh != nil && mesh.IsConnected() {
		if mModels, err := mesh.ListModels(ctx); err == nil {
			meshModelCount = len(mModels)
		}
	}
	return
}

func (g *Gateway) providerKeyHealthy(cp *configuredProvider) bool {
	if cp.cfg.Auth == api.GatewayAuthNone || cp.cfg.Auth == api.GatewayAuthPassthrough ||
		cp.cfg.Auth == api.GatewayAuthADC || cp.cfg.Auth == api.GatewayAuthAWSDefault ||
		cp.cfg.Auth == api.GatewayAuthBorderJWT {
		return true
	}
	if cp.cfg.APIKeyPath == "" && cp.cfg.APIKeyEnv == "" {
		return cp.trustZone == api.TrustZoneOnDevice
	}
	_, err := ResolveProviderAPIKey(cp.cfg, g.homeDir)
	return err == nil
}

// ListVisibleModels returns model IDs reachable under mode (filtered strictly
// to the caller's trust zone so public sessions never see enterprise topology).
func (g *Gateway) ListVisibleModels(ctx context.Context, mode api.GatewayMode) []string {
	entries := g.ListVisibleModelEntries(ctx, mode)
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.ID
	}
	return out
}

// ListVisibleModelEntries returns sorted models visible under sessionMode,
// preserving the hosting mesh peer ID (or provider name) in OwnedBy.
func (g *Gateway) ListVisibleModelEntries(ctx context.Context, sessionMode api.GatewayMode) []VisibleModel {
	g.mu.RLock()
	mode := sessionMode
	if mode == api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		mode = g.mode
	}
	provs := append([]*configuredProvider(nil), g.providers...)
	mesh := g.mesh
	g.mu.RUnlock()

	seen := map[string]bool{}
	var out []VisibleModel
	add := func(id, owner string) {
		if id != "" && !seen[id] {
			seen[id] = true
			if owner == "" {
				owner = "agentmesh"
			}
			out = append(out, VisibleModel{ID: id, OwnedBy: owner})
		}
	}
	if api.ModeAllowsTrustZone(mode, api.TrustZoneEnterprise) && mesh != nil && mesh.IsConnected() {
		if mModels, err := mesh.ListModels(ctx); err == nil {
			for _, m := range mModels {
				owner := m.OwnedBy
				if owner == "" {
					owner = "mesh"
				}
				add(m.ID, owner)
				add("mesh:"+m.ID, owner)
			}
		}
	}
	for _, cp := range provs {
		if !api.ModeAllowsTrustZone(mode, cp.trustZone) {
			continue
		}
		for _, m := range cp.listKnownModels(ctx, g.homeDir) {
			if strings.Contains(m, "*") {
				continue
			}
			add(m, cp.cfg.Name)
			add(cp.cfg.Name+":"+m, cp.cfg.Name)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// resolveCandidates enforces the strict panel-hardened routing precedence:
//  1. Effective org policy (locked_mode, forbid_static_local_api_keys, require_inspected_inference, mandatory_egress_floor).
//  2. Session mode trust-zone lock.
//  3. Operator pin (session pin or daemon activeProvider/activeModel) — BEFORE request prefix.
//  4. Explicit request model prefix (mesh:<m>, <provider>:<m>, or /).
//  5. Automatic matching within permitted trust zones ONLY (never crossing zones on failover).
func (g *Gateway) resolveCandidates(ctx context.Context, rawModel string, meta RequestMeta) (
	targets []resolvedTarget,
	effMode api.GatewayMode,
	err error,
) {
	g.mu.RLock()
	effMode = g.mode
	if meta.SessionMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		effMode = meta.SessionMode
	}
	pref := g.preference
	effPolicy := g.effectivePolicy
	localFloor := g.localEgressFloor
	pinProv := meta.PinnedProvider
	pinModel := meta.PinnedModel
	if pinProv == "" {
		pinProv = g.activeProvider
		pinModel = g.activeModel
	}
	defaultProv := g.defaultProvider
	provs := append([]*configuredProvider(nil), g.providers...)
	provsByName := g.providersByName
	mesh := g.mesh
	g.mu.RUnlock()

	// Step 1: Org policy lock ceiling.
	if locked := effPolicy.GetLockedMode(); locked != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if !api.ModeAllowedByLock(effMode, locked) {
			return nil, effMode, &CanonicalError{
				StatusCode: http.StatusForbidden,
				Code:       "enterprise_policy_locked",
				Message:    fmt.Sprintf("mode %q blocked by enterprise policy (locked to %s)", api.GatewayModeString(effMode), api.GatewayModeString(locked)),
			}
		}
	}

	reqLabels := mergeRequiredLabels(meta.RequiredLabels, localFloor, effPolicy.GetMandatoryEgressFloor())

	// Helper to build a validated configured provider target.
	buildDirect := func(cp *configuredProvider, reqModel string) (resolvedTarget, error) {
		if !api.ModeAllowsTrustZone(effMode, cp.trustZone) {
			return resolvedTarget{}, &CanonicalError{
				StatusCode: http.StatusForbidden,
				Code:       "trust_zone_blocked",
				Message:    fmt.Sprintf("provider %q (%s) is blocked in %s mode", cp.cfg.Name, cp.trustZone, api.GatewayModeString(effMode)),
			}
		}
		if effMode == api.GatewayMode_GATEWAY_MODE_ENTERPRISE {
			// Self-declared YAML labels never bypass enterprise cryptographic attestation:
			// direct cloud providers are only allowed in enterprise mode if backend is
			// vertex/bedrock/azure AND require_inspected_inference is false.
			if effPolicy.GetRequireInspectedInference() {
				return resolvedTarget{}, &CanonicalError{
					StatusCode: http.StatusForbidden,
					Code:       "inspected_inference_required",
					Message:    "enterprise policy requires inference through attested mesh peers only",
				}
			}
			if cp.cfg.Backend == api.GatewayBackendDirect {
				return resolvedTarget{}, &CanonicalError{
					StatusCode: http.StatusForbidden,
					Code:       "trust_zone_blocked",
					Message:    fmt.Sprintf("direct provider %q is not permitted in enterprise mode", cp.cfg.Name),
				}
			}
		}
		if effPolicy.GetForbidStaticLocalApiKeys() && (cp.cfg.APIKeyPath != "" || cp.cfg.APIKeyEnv != "") && cp.trustZone == api.TrustZoneEnterprise {
			return resolvedTarget{}, &CanonicalError{
				StatusCode: http.StatusForbidden,
				Code:       "static_keys_forbidden",
				Message:    fmt.Sprintf("provider %q uses static API keys forbidden by enterprise policy", cp.cfg.Name),
			}
		}
		if len(reqLabels) > 0 && !api.LabelsSatisfy(reqLabels, cp.cfg.Labels) {
			return resolvedTarget{}, &CanonicalError{
				StatusCode: http.StatusForbidden,
				Code:       "label_mismatch",
				Message:    fmt.Sprintf("provider %q does not satisfy required labels", cp.cfg.Name),
			}
		}
		var apiKey string
		if cp.cfg.Auth != api.GatewayAuthPassthrough && cp.cfg.Auth != api.GatewayAuthNone &&
			cp.cfg.Auth != api.GatewayAuthADC && cp.cfg.Auth != api.GatewayAuthAWSDefault &&
			cp.cfg.Auth != api.GatewayAuthBorderJWT {
			var kErr error
			apiKey, kErr = ResolveProviderAPIKey(cp.cfg, g.homeDir)
			if kErr != nil && (cp.cfg.APIKeyPath != "" || cp.cfg.APIKeyEnv != "") {
				return resolvedTarget{}, &CanonicalError{
					StatusCode: http.StatusBadGateway,
					Code:       "provider_credential_unavailable",
					Message:    kErr.Error(),
				}
			}
		}
		finalModel := resolveProviderModel(cp.cfg, reqModel)
		return resolvedTarget{
			name:      cp.cfg.Name,
			trustZone: cp.trustZone,
			routeKind: "local-provider",
			model:     finalModel,
			baseURL:   cp.cfg.BaseURL,
			apiKey:    apiKey,
			cfg:       cp.cfg,
		}, nil
	}

	// Helper to resolve attested mesh inference:// targets.
	buildMesh := func(model string) ([]resolvedTarget, error) {
		if !api.ModeAllowsTrustZone(effMode, api.TrustZoneEnterprise) {
			return nil, &CanonicalError{
				StatusCode: http.StatusServiceUnavailable,
				Code:       "mesh_disabled_in_mode",
				Message:    fmt.Sprintf("mesh routing is disabled in %s mode", api.GatewayModeString(effMode)),
			}
		}
		if mesh == nil || !mesh.IsAttached() || !mesh.IsConnected() {
			return nil, &CanonicalError{
				StatusCode: http.StatusServiceUnavailable,
				Code:       "mesh_unavailable",
				Message:    "mesh is not connected (refusing silent fallback to public providers)",
			}
		}
		mTargets, mErr := mesh.ResolveTargets(ctx, model, reqLabels, meta.CallerBiscuit)
		if mErr != nil {
			return nil, mErr
		}
		if len(mTargets) == 0 {
			return nil, &CanonicalError{
				StatusCode: http.StatusNotFound,
				Code:       "model_not_found",
				Message:    fmt.Sprintf("model %q is not served by any eligible mesh peer", model),
			}
		}
		out := make([]resolvedTarget, 0, len(mTargets))
		for i := range mTargets {
			mt := mTargets[i]
			name := "mesh/" + mt.ServiceName
			if mt.PeerID != "" {
				short := mt.PeerID
				if len(short) > 12 {
					short = short[len(short)-12:]
				}
				name = fmt.Sprintf("mesh/%s/%s", short, mt.ServiceName)
			}
			out = append(out, resolvedTarget{
				name:       name,
				trustZone:  api.TrustZoneEnterprise,
				routeKind:  "mesh-peer",
				model:      model,
				baseURL:    mt.BaseURL,
				cfg:        api.GatewayProviderConfig{Name: name, Protocol: api.GatewayProtocolOpenAIChat, Backend: api.GatewayBackendMesh, TrustZone: api.TrustZoneEnterprise},
				meshTarget: &mt,
			})
		}
		return out, nil
	}

	// Strip any untrusted prefix from rawModel for use under operator pins.
	reqPrefix, bareModel := parseModelPrefix(rawModel, provsByName)

	// Step 3: Operator pin takes precedence over untrusted request prefix.
	if pinProv != "" {
		chosenModel := bareModel
		if pinModel != "" {
			chosenModel = pinModel
		}
		if pinProv == "mesh" {
			mt, err := buildMesh(chosenModel)
			return mt, effMode, err
		}
		cp, ok := provsByName[pinProv]
		if !ok {
			return nil, effMode, &CanonicalError{StatusCode: http.StatusBadGateway, Code: "invalid_override", Message: fmt.Sprintf("pinned provider %q not found", pinProv)}
		}
		t, err := buildDirect(cp, chosenModel)
		if err != nil {
			return nil, effMode, err
		}
		return []resolvedTarget{t}, effMode, nil
	}

	// Step 4: Explicit prefix in request model ("mesh:..." or "<provider>:...").
	if reqPrefix != "" {
		if reqPrefix == "mesh" {
			mt, err := buildMesh(bareModel)
			return mt, effMode, err
		}
		cp, ok := provsByName[reqPrefix]
		if !ok {
			return nil, effMode, &CanonicalError{StatusCode: http.StatusNotFound, Code: "provider_not_found", Message: fmt.Sprintf("unknown provider %q", reqPrefix)}
		}
		t, err := buildDirect(cp, bareModel)
		if err != nil {
			return nil, effMode, err
		}
		return []resolvedTarget{t}, effMode, nil
	}

	// Step 5: Automatic discovery/glob routing strictly within permitted trust zones.
	// IMPORTANT: Never mix enterprise targets and public targets into the same
	// failover slice unless a rule explicitly opts into allow_public_fallback.
	matchDirect := func(zones ...string) []resolvedTarget {
		var matched []resolvedTarget
		for _, cp := range provs {
			if !slices.Contains(zones, cp.trustZone) {
				continue
			}
			if !cp.matchesModel(ctx, bareModel, g.homeDir) {
				continue
			}
			if t, err := buildDirect(cp, bareModel); err == nil {
				matched = append(matched, t)
			}
		}
		return matched
	}

	matchBlockedProvider := func(zones ...string) *configuredProvider {
		for _, cp := range provs {
			if !slices.Contains(zones, cp.trustZone) {
				continue
			}
			if cp.matchesModel(ctx, bareModel, g.homeDir) {
				return cp
			}
		}
		return nil
	}

	switch effMode {
	case api.GatewayMode_GATEWAY_MODE_OFFLINE:
		if local := matchDirect(api.TrustZoneOnDevice); len(local) > 0 {
			return local, effMode, nil
		}
		if blocked := matchBlockedProvider(api.TrustZonePublic, api.TrustZoneEnterprise); blocked != nil {
			return nil, effMode, &CanonicalError{
				StatusCode: http.StatusForbidden,
				Code:       "trust_zone_blocked",
				Message:    fmt.Sprintf("model %q is served by %s provider %q, which is blocked in offline mode", bareModel, blocked.trustZone, blocked.cfg.Name),
			}
		}
		return nil, effMode, &CanonicalError{
			StatusCode: http.StatusNotFound,
			Code:       "model_not_found",
			Message:    fmt.Sprintf("model %q is not available on any on-device provider (offline mode)", bareModel),
		}

	case api.GatewayMode_GATEWAY_MODE_ENTERPRISE:
		// Mesh peers first; then enterprise-approved Vertex/Bedrock/Azure backends if allowed.
		var enterpriseTargets []resolvedTarget
		mt, meshErr := buildMesh(bareModel)
		if meshErr == nil {
			enterpriseTargets = append(enterpriseTargets, mt...)
		}
		enterpriseTargets = append(enterpriseTargets, matchDirect(api.TrustZoneEnterprise)...)
		if len(enterpriseTargets) > 0 {
			return enterpriseTargets, effMode, nil
		}
		if mesh == nil || !mesh.IsConnected() {
			return nil, effMode, &CanonicalError{
				StatusCode: http.StatusServiceUnavailable,
				Code:       "mesh_unavailable",
				Message:    "enterprise mode requires a connected Agent Mesh or approved enterprise backend",
			}
		}
		if ce, ok := meshErr.(*CanonicalError); ok && ce != nil && ce.StatusCode != http.StatusNotFound {
			return nil, effMode, ce
		}
		if blocked := matchBlockedProvider(api.TrustZonePublic); blocked != nil {
			return nil, effMode, &CanonicalError{
				StatusCode: http.StatusForbidden,
				Code:       "trust_zone_blocked",
				Message:    fmt.Sprintf("model %q is served by public provider %q, which is blocked in enterprise mode", bareModel, blocked.cfg.Name),
			}
		}
		return nil, effMode, &CanonicalError{
			StatusCode: http.StatusNotFound,
			Code:       "model_not_found",
			Message:    fmt.Sprintf("model %q is not served by any eligible enterprise provider", bareModel),
		}

	case api.GatewayMode_GATEWAY_MODE_PUBLIC:
		var out []resolvedTarget
		out = append(out, matchDirect(api.TrustZoneOnDevice)...)
		out = append(out, matchDirect(api.TrustZonePublic)...)
		if len(out) > 0 {
			return out, effMode, nil
		}
		if defaultProv != "" {
			if cp, ok := provsByName[defaultProv]; ok && api.ModeAllowsTrustZone(effMode, cp.trustZone) {
				if t, err := buildDirect(cp, bareModel); err == nil {
					return []resolvedTarget{t}, effMode, nil
				}
			}
		}
		return nil, effMode, &CanonicalError{
			StatusCode: http.StatusNotFound,
			Code:       "model_not_found",
			Message:    fmt.Sprintf("no configured public or on-device provider serves model %q", bareModel),
		}

	case api.GatewayMode_GATEWAY_MODE_BOTH:
		// In BOTH mode, pick ONE trust zone cleanly based on preference and model
		// ownership—NEVER silently fail over from enterprise to public!
		if pref == api.RoutePreference_ROUTE_PREFERENCE_PUBLIC_FIRST {
			if pub := matchDirect(api.TrustZoneOnDevice, api.TrustZonePublic); len(pub) > 0 {
				return pub, effMode, nil
			}
			if mt, mErr := buildMesh(bareModel); mErr == nil && len(mt) > 0 {
				return mt, effMode, nil
			}
			if ent := matchDirect(api.TrustZoneEnterprise); len(ent) > 0 {
				return ent, effMode, nil
			}
		} else {
			// enterprise-first default
			if mt, mErr := buildMesh(bareModel); mErr == nil && len(mt) > 0 {
				return mt, effMode, nil
			}
			if ent := matchDirect(api.TrustZoneEnterprise); len(ent) > 0 {
				return ent, effMode, nil
			}
			if pub := matchDirect(api.TrustZoneOnDevice, api.TrustZonePublic); len(pub) > 0 {
				return pub, effMode, nil
			}
		}
		if defaultProv != "" {
			if cp, ok := provsByName[defaultProv]; ok {
				if t, err := buildDirect(cp, bareModel); err == nil {
					return []resolvedTarget{t}, effMode, nil
				}
			}
		}
		return nil, effMode, &CanonicalError{
			StatusCode: http.StatusNotFound,
			Code:       "model_not_found",
			Message:    fmt.Sprintf("no eligible enterprise or public provider serves model %q", bareModel),
		}
	}

	return nil, effMode, &CanonicalError{StatusCode: http.StatusServiceUnavailable, Code: "invalid_mode", Message: "invalid gateway mode"}
}

func parseModelPrefix(raw string, provs map[string]*configuredProvider) (prefix, model string) {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "models/")
	// Support colon prefix ("mesh:qwen3", "anthropic:claude-sonnet-4-6") — URL-safe for Gemini!
	if p, rest, ok := strings.Cut(raw, ":"); ok && rest != "" {
		if p == "mesh" {
			return "mesh", rest
		}
		if _, exists := provs[p]; exists {
			return p, rest
		}
	}
	// Also support slash prefix ("mesh/qwen3", "anthropic/claude-sonnet-4-6") for /model ergonomics.
	if p, rest, ok := strings.Cut(raw, "/"); ok && rest != "" {
		if p == "mesh" {
			return "mesh", rest
		}
		if _, exists := provs[p]; exists {
			return p, rest
		}
	}
	return "", raw
}

func resolveProviderModel(cfg api.GatewayProviderConfig, requested string) string {
	if len(cfg.ModelAliases) > 0 {
		if mapped, ok := cfg.ModelAliases[requested]; ok && mapped != "" {
			return mapped
		}
	}
	if cfg.DefaultModel != "" && len(cfg.Models) > 0 && !matchesAnyGlob(requested, cfg.Models) {
		return cfg.DefaultModel
	}
	if requested == "" && cfg.DefaultModel != "" {
		return cfg.DefaultModel
	}
	return requested
}

func matchesAnyGlob(s string, patterns []string) bool {
	for _, pat := range patterns {
		if pat == s || pat == "*" {
			return true
		}
		if ok, err := path.Match(pat, s); err == nil && ok {
			return true
		}
		if strings.HasSuffix(pat, "*") && strings.HasPrefix(s, strings.TrimSuffix(pat, "*")) {
			return true
		}
	}
	return false
}

func (cp *configuredProvider) matchesModel(ctx context.Context, model, homeDir string) bool {
	if len(cp.cfg.Models) > 0 && matchesAnyGlob(model, cp.cfg.Models) {
		return true
	}
	if _, ok := cp.cfg.ModelAliases[model]; ok {
		return true
	}
	if cp.cfg.DiscoverModels {
		for _, m := range cp.listKnownModels(ctx, homeDir) {
			if m == model {
				return true
			}
		}
	}
	return false
}

func (cp *configuredProvider) listKnownModels(ctx context.Context, homeDir string) []string {
	out := append([]string(nil), cp.cfg.Models...)
	if !cp.cfg.DiscoverModels || cp.cfg.BaseURL == "" {
		return out
	}
	cp.mu.Lock()
	if cp.cachedModels != nil && time.Now().Before(cp.modelsExpires) {
		cached := append([]string(nil), cp.cachedModels...)
		cp.mu.Unlock()
		return mergeUniqueStrings(out, cached)
	}
	cp.mu.Unlock()

	pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	u := strings.TrimRight(cp.cfg.BaseURL, "/")
	if !strings.HasSuffix(u, "/v1") {
		u += "/v1"
	}
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, u+"/models", nil)
	if err != nil {
		return out
	}
	if key, kErr := ResolveProviderAPIKey(cp.cfg, homeDir); kErr == nil && key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := cp.httpClient.Do(req)
	if err != nil {
		return out
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return out
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return out
	}
	discovered := make([]string, 0, len(list.Data))
	for _, m := range list.Data {
		if m.ID != "" {
			discovered = append(discovered, m.ID)
		}
	}
	cp.mu.Lock()
	cp.cachedModels = discovered
	cp.modelsExpires = time.Now().Add(30 * time.Second)
	cp.mu.Unlock()
	return mergeUniqueStrings(out, discovered)
}

func mergeUniqueStrings(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range b {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func mergeRequiredLabels(sets ...map[string]string) map[string]string {
	var out map[string]string
	for _, s := range sets {
		if len(s) == 0 {
			continue
		}
		if out == nil {
			out = make(map[string]string, len(s))
		}
		for k, v := range s {
			out[k] = v
		}
	}
	return out
}

func setTraceHeaders(h http.Header, target resolvedTarget, translated bool, ingressProtocol string) {
	h.Set("X-AgentMesh-Provider", target.name)
	h.Set("X-AgentMesh-Trust-Zone", target.trustZone)
	if translated {
		h.Set("X-AgentMesh-Translated", ingressProtocol+"-to-"+target.cfg.Protocol)
	} else {
		h.Set("X-AgentMesh-Translated", "false")
	}
}
