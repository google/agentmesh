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
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"cloud.google.com/go/auth"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/usage"
	golog "github.com/ipfs/go-log/v2"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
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
	RequestID         string
	SessionID         string
	Client            string
	Principal         string
	ActorNode         string
	MeshRoles         []string
	MeshTask          string
	SessionMode       api.GatewayMode // optional immutable session mode override
	PinnedProvider    string          // optional operator session pin
	PinnedModel       string          // optional operator session pin
	RequiredLabels    map[string]string
	CallerBiscuit     []byte
	PassthroughAuth   string // captured only for public auth=passthrough
	RestrictRemoteMCP bool   // true for ACP child sessions unless operator opts into remote mesh MCP tools
}

type resolvedTarget struct {
	name       string // provider name or "mesh/<peer>/<svc>"
	trustZone  string // private | public | on-device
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
	allowedModes     []string

	mesh   MeshBackend
	cache  *CorrelationCache
	sink   usage.Sink
	pricer *usage.Pricer

	// Shared fallback HTTP clients so requests without a configuredProvider entry
	// reuse connection pools instead of leaking a fresh http.Transport per call.
	fallbackRemotePublic  *http.Client
	fallbackRemotePrivate *http.Client
	fallbackLocalPublic   *http.Client
	fallbackLocalPrivate  *http.Client
}

// Options configures a new Gateway instance.
type Options struct {
	Config           api.GatewayConfig
	LocalEgressFloor map[string]string
	EffectivePolicy  *api.GatewayPolicy
	AllowedModes     []string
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
	pref := api.RoutePreference_ROUTE_PREFERENCE_MESH_FIRST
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

	var clonedFloor map[string]string
	if len(opts.LocalEgressFloor) > 0 {
		clonedFloor = maps.Clone(opts.LocalEgressFloor)
	}
	var clonedPolicy *api.GatewayPolicy
	if opts.EffectivePolicy != nil {
		clonedPolicy = proto.Clone(opts.EffectivePolicy).(*api.GatewayPolicy)
	}

	g := &Gateway{
		mode:                  mode,
		preference:            pref,
		defaultProvider:       opts.Config.DefaultProvider,
		maxBodyBytes:          int64(maxMiB) << 20,
		homeDir:               opts.HomeDir,
		providersByName:       map[string]*configuredProvider{},
		localEgressFloor:      clonedFloor,
		effectivePolicy:       clonedPolicy,
		allowedModes:          append([]string(nil), opts.AllowedModes...),
		mesh:                  opts.Mesh,
		cache:                 NewCorrelationCache(defaultCorrelationCacheSize, defaultCorrelationTTL),
		sink:                  opts.Sink,
		pricer:                pricer,
		fallbackRemotePublic:  HardenedHTTPClient(false, false),
		fallbackRemotePrivate: HardenedHTTPClient(false, true),
		fallbackLocalPublic:   HardenedHTTPClient(true, false),
		fallbackLocalPrivate:  HardenedHTTPClient(true, true),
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

	// Enforce locked_mode and allowed_modes immediately at boot if managed/control-plane policy demands it.
	g.clampModeToPolicyLocked()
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
	if cfg.BaseURL != "" {
		if _, isLoc, err := ValidateUpstreamBaseURL(cfg.BaseURL); err != nil {
			return err
		} else {
			allowLocal = isLoc
		}
	}
	if tz == api.TrustZoneOnDevice && !allowLocal {
		return fmt.Errorf("provider %q: trust_zone on-device requires a loopback base_url", cfg.Name)
	}
	if len(cfg.Labels) > 0 {
		cfg.Labels = maps.Clone(cfg.Labels)
	}
	if len(cfg.ModelAliases) > 0 {
		cfg.ModelAliases = maps.Clone(cfg.ModelAliases)
	}
	cp := &configuredProvider{
		cfg:        cfg,
		trustZone:  tz,
		httpClient: HardenedHTTPClient(allowLocal, tz == api.TrustZonePrivate),
	}
	g.mu.Lock()
	g.providers = append(g.providers, cp)
	nextMap := make(map[string]*configuredProvider, len(g.providersByName)+1)
	maps.Copy(nextMap, g.providersByName)
	nextMap[cfg.Name] = cp
	g.providersByName = nextMap
	g.mu.Unlock()
	return nil
}

// UpdateEffectivePolicy atomically replaces the merged managed + control-plane
// GatewayPolicy and tightens the active default mode if required.
func (g *Gateway) UpdateEffectivePolicy(p *api.GatewayPolicy) {
	var cloned *api.GatewayPolicy
	if p != nil {
		cloned = proto.Clone(p).(*api.GatewayPolicy)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.effectivePolicy = cloned
	g.clampModeToPolicyLocked()
}

// UpdateAllowedModes atomically updates the exact OS ManagedPolicy.AllowedModes
// set enforced alongside locked_mode, clamping the active mode if needed.
func (g *Gateway) UpdateAllowedModes(allowed []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.allowedModes = append([]string(nil), allowed...)
	g.clampModeToPolicyLocked()
}

func (g *Gateway) clampModeToPolicyLocked() {
	locked := g.effectivePolicy.GetLockedMode()
	if api.ModeAllowedByLock(g.mode, locked) && api.ModeAllowedByManagedModes(g.mode, g.allowedModes) {
		return
	}
	next := locked
	if next == api.GatewayMode_GATEWAY_MODE_UNSPECIFIED || !api.ModeAllowedByManagedModes(next, g.allowedModes) {
		next = api.StrictestAllowedMode(g.allowedModes, locked)
	}
	logger.Warnw("[Gateway] policy tightened active mode",
		"from_mode", api.GatewayModeString(g.mode), "to_mode", api.GatewayModeString(next))
	g.mode = next
	usage.SetGatewayModeMetric(g.mode)
	g.clearIncompatiblePinLocked()
}

func (g *Gateway) clearIncompatiblePinLocked() {
	if g.activeProvider == "" {
		return
	}
	if strings.EqualFold(g.activeProvider, "mesh") {
		if !api.ModeAllowsTrustZone(g.mode, api.TrustZonePrivate) {
			logger.Warnw("Clearing incompatible pinned provider after mode change", "provider", g.activeProvider, "mode", api.GatewayModeString(g.mode))
			g.activeProvider = ""
			g.activeModel = ""
		}
		return
	}
	if cp, ok := g.providersByName[g.activeProvider]; ok && !api.ModeAllowsTrustZone(g.mode, cp.trustZone) {
		logger.Warnw("Clearing incompatible pinned provider after mode change", "provider", g.activeProvider, "trust_zone", cp.trustZone, "mode", api.GatewayModeString(g.mode))
		g.activeProvider = ""
		g.activeModel = ""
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

	targetMode := g.mode
	if req.GetMode() != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if locked := g.effectivePolicy.GetLockedMode(); !api.ModeAllowedByLock(req.GetMode(), locked) {
			return fmt.Errorf("mode %q is forbidden by mesh policy (locked to %s)",
				api.GatewayModeString(req.GetMode()), api.GatewayModeString(locked))
		}
		if !api.ModeAllowedByManagedModes(req.GetMode(), g.allowedModes) {
			return fmt.Errorf("mode %q is forbidden by OS managed policy allowed_modes",
				api.GatewayModeString(req.GetMode()))
		}
		targetMode = req.GetMode()
	}

	prov := strings.TrimSpace(req.GetActiveProvider())
	if !req.GetClearOverride() && prov != "" {
		if strings.EqualFold(prov, "mesh") {
			if !api.ModeAllowsTrustZone(targetMode, api.TrustZonePrivate) {
				return fmt.Errorf("provider %q (trust_zone=private) is not permitted in %s mode",
					prov, api.GatewayModeString(targetMode))
			}
			prov = "mesh"
		} else {
			p, ok := g.providersByName[prov]
			if !ok {
				return fmt.Errorf("unknown provider %q", prov)
			}
			if !api.ModeAllowsTrustZone(targetMode, p.trustZone) {
				return fmt.Errorf("provider %q (trust_zone=%s) is not permitted in %s mode",
					prov, p.trustZone, api.GatewayModeString(targetMode))
			}
		}
	}

	if req.GetMode() != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		g.mode = req.GetMode()
		usage.SetGatewayModeMetric(g.mode)
		g.clearIncompatiblePinLocked()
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
	if prov != "" {
		g.activeProvider = prov
		g.activeModel = strings.TrimSpace(req.GetActiveModel())
	} else if req.GetActiveModel() != "" {
		g.activeModel = strings.TrimSpace(req.GetActiveModel())
	}
	return nil
}

// ValidateProviderPin reports whether provider is known and permitted under mode.
func (g *Gateway) ValidateProviderPin(provider string, mode api.GatewayMode) error {
	prov := strings.TrimSpace(provider)
	if prov == "" {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if strings.EqualFold(prov, "mesh") {
		if !api.ModeAllowsTrustZone(mode, api.TrustZonePrivate) {
			return fmt.Errorf("provider %q (trust_zone=private) is not permitted in %s mode",
				prov, api.GatewayModeString(mode))
		}
		return nil
	}
	p, ok := g.providersByName[prov]
	if !ok {
		return fmt.Errorf("unknown provider %q", prov)
	}
	if !api.ModeAllowsTrustZone(mode, p.trustZone) {
		return fmt.Errorf("provider %q (trust_zone=%s) is not permitted in %s mode",
			prov, p.trustZone, api.GatewayModeString(mode))
	}
	if cErr := localProviderOrgPolicyError(p, mode, g.effectivePolicy); cErr != nil {
		return fmt.Errorf("%s", cErr.Message)
	}
	return nil
}

// localProviderOrgPolicyError enforces organization-level ceilings against
// locally configured user YAML providers so self-declared cloud backends or
// YAML labels cannot bypass attested mesh enforcement.
func localProviderOrgPolicyError(cp *configuredProvider, effMode api.GatewayMode, effPolicy *api.GatewayPolicy) *CanonicalError {
	if effPolicy.GetRequireInspectedInference() {
		return &CanonicalError{
			StatusCode: http.StatusForbidden,
			Code:       "inspected_inference_required",
			Message:    "mesh policy requires inference through attested mesh peers only",
		}
	}
	if len(effPolicy.GetMandatoryEgressFloor()) > 0 {
		return &CanonicalError{
			StatusCode: http.StatusForbidden,
			Code:       "mandatory_egress_floor_requires_mesh",
			Message:    fmt.Sprintf("provider %q cannot satisfy organization mandatory_egress_floor; only attested mesh peers are permitted", cp.cfg.Name),
		}
	}
	if effPolicy.GetLockedMode() == api.GatewayMode_GATEWAY_MODE_MESH && effMode == api.GatewayMode_GATEWAY_MODE_MESH {
		return &CanonicalError{
			StatusCode: http.StatusForbidden,
			Code:       "mesh_lock_requires_attested_mesh",
			Message:    fmt.Sprintf("provider %q is blocked under organization locked_mode=mesh; only attested mesh peers are permitted", cp.cfg.Name),
		}
	}
	// Self-declared YAML labels never bypass mesh cryptographic attestation:
	// direct endpoints cannot claim private trust zone in mesh or both modes.
	if cp.cfg.Backend == api.GatewayBackendDirect && (effMode == api.GatewayMode_GATEWAY_MODE_MESH || cp.trustZone == api.TrustZonePrivate) {
		return &CanonicalError{
			StatusCode: http.StatusForbidden,
			Code:       "trust_zone_blocked",
			Message:    fmt.Sprintf("direct provider %q is not permitted in %s trust zone", cp.cfg.Name, cp.trustZone),
		}
	}
	if effPolicy.GetForbidStaticLocalApiKeys() && (cp.cfg.APIKeyPath != "" || cp.cfg.APIKeyEnv != "") && cp.trustZone != api.TrustZoneOnDevice {
		return &CanonicalError{
			StatusCode: http.StatusForbidden,
			Code:       "static_keys_forbidden",
			Message:    fmt.Sprintf("provider %q uses static API keys forbidden by mesh policy", cp.cfg.Name),
		}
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
	if g.effectivePolicy != nil {
		effPolicy = proto.Clone(g.effectivePolicy).(*api.GatewayPolicy)
	}
	activeProv = g.activeProvider
	activeModel = g.activeModel
	provs := append([]*configuredProvider(nil), g.providers...)
	mesh := g.mesh
	g.mu.RUnlock()

	for _, cp := range provs {
		var models []string
		if api.ModeAllowsTrustZone(mode, cp.trustZone) && localProviderOrgPolicyError(cp, mode, effPolicy) == nil {
			models = cp.listKnownModels(ctx, g.homeDir)
		} else {
			models = cp.staticKnownModels()
		}
		healthy := g.providerKeyHealthy(cp)
		var labels map[string]string
		if len(cp.cfg.Labels) > 0 {
			labels = maps.Clone(cp.cfg.Labels)
		}
		providers = append(providers, &api.GatewayProviderStatus{
			Name:      cp.cfg.Name,
			Protocol:  cp.cfg.Protocol,
			Backend:   cp.cfg.Backend,
			TrustZone: cp.trustZone,
			Healthy:   healthy,
			Models:    models,
			Labels:    labels,
		})
	}
	if api.ModeAllowsTrustZone(mode, api.TrustZonePrivate) && mesh != nil && mesh.IsConnected() {
		if mModels, err := mesh.ListModels(ctx); err == nil {
			meshModelCount = len(mModels)
		} else {
			logger.Debugw("Gateway mesh model listing failed during status snapshot", "error", err)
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
// to the caller's trust zone so public sessions never see private topology).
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
	effPolicy := g.effectivePolicy
	allowedModes := append([]string(nil), g.allowedModes...)
	provs := append([]*configuredProvider(nil), g.providers...)
	mesh := g.mesh
	g.mu.RUnlock()

	if locked := effPolicy.GetLockedMode(); locked != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if !api.ModeAllowedByLock(mode, locked) {
			return nil
		}
	}
	if !api.ModeAllowedByManagedModes(mode, allowedModes) {
		return nil
	}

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
	if api.ModeAllowsTrustZone(mode, api.TrustZonePrivate) && mesh != nil && mesh.IsConnected() {
		if mModels, err := mesh.ListModels(ctx); err == nil {
			for _, m := range mModels {
				owner := m.OwnedBy
				if owner == "" {
					owner = "mesh"
				} else if owner != "local" && owner != "mesh" {
					if pid, decErr := peer.Decode(owner); decErr == nil {
						owner = pid.String()
					}
				}
				add(m.ID, owner)
				add("mesh:"+m.ID, owner)
			}
		} else {
			logger.Debugw("Gateway mesh ListModels failed", "error", err)
		}
	}
	for _, cp := range provs {
		if !api.ModeAllowsTrustZone(mode, cp.trustZone) {
			continue
		}
		if localProviderOrgPolicyError(cp, mode, effPolicy) != nil {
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
	allowedModes := append([]string(nil), g.allowedModes...)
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

	// Step 1: Org policy lock ceiling and exact OS allowed_modes set.
	if locked := effPolicy.GetLockedMode(); locked != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if !api.ModeAllowedByLock(effMode, locked) {
			return nil, effMode, &CanonicalError{
				StatusCode: http.StatusForbidden,
				Code:       "gateway_policy_locked",
				Message:    fmt.Sprintf("mode %q blocked by mesh policy (locked to %s)", api.GatewayModeString(effMode), api.GatewayModeString(locked)),
			}
		}
	}
	if !api.ModeAllowedByManagedModes(effMode, allowedModes) {
		return nil, effMode, &CanonicalError{
			StatusCode: http.StatusForbidden,
			Code:       "gateway_policy_locked",
			Message:    fmt.Sprintf("mode %q blocked by OS managed policy allowed_modes", api.GatewayModeString(effMode)),
		}
	}

	reqLabels, labelErr := api.MergeLabelRequirements(meta.RequiredLabels, localFloor, effPolicy.GetMandatoryEgressFloor())
	if labelErr != nil {
		return nil, effMode, &CanonicalError{
			StatusCode: http.StatusForbidden,
			Code:       "egress_floor_conflict",
			Message:    labelErr.Error(),
		}
	}

	// Helper to build a validated configured provider target.
	buildDirect := func(cp *configuredProvider, reqModel string) (resolvedTarget, error) {
		if !api.ModeAllowsTrustZone(effMode, cp.trustZone) {
			return resolvedTarget{}, &CanonicalError{
				StatusCode: http.StatusForbidden,
				Code:       "trust_zone_blocked",
				Message:    fmt.Sprintf("provider %q (%s) is blocked in %s mode", cp.cfg.Name, cp.trustZone, api.GatewayModeString(effMode)),
			}
		}
		if cErr := localProviderOrgPolicyError(cp, effMode, effPolicy); cErr != nil {
			return resolvedTarget{}, cErr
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
				logger.Warnw("Gateway provider credential unavailable", "provider", cp.cfg.Name, "error", kErr)
				return resolvedTarget{}, &CanonicalError{
					StatusCode: http.StatusBadGateway,
					Code:       "provider_credential_unavailable",
					Message:    fmt.Sprintf("provider %q: credential unavailable", cp.cfg.Name),
				}
			}
		}
		finalModel, fromAlias := resolveProviderModel(cp.cfg, reqModel)
		if err := validateModelID(finalModel, cp.cfg.Backend, cp.cfg.Protocol, fromAlias); err != nil {
			return resolvedTarget{}, err
		}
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
		if err := validateModelID(model, api.GatewayBackendMesh, api.GatewayProtocolOpenAIChat, false); err != nil {
			return nil, err
		}
		if !api.ModeAllowsTrustZone(effMode, api.TrustZonePrivate) {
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
				pid, decErr := peer.Decode(mt.PeerID)
				if decErr != nil {
					logger.Warnw("Gateway skipped mesh target with invalid peer ID", "peer_id", mt.PeerID, "service", mt.ServiceName, "error", decErr)
					continue
				}
				canonical := pid.String()
				mt.PeerID = canonical
				short := canonical
				if len(short) > 12 {
					short = short[len(short)-12:]
				}
				name = fmt.Sprintf("mesh/%s/%s", short, mt.ServiceName)
			}
			out = append(out, resolvedTarget{
				name:       name,
				trustZone:  api.TrustZonePrivate,
				routeKind:  "mesh-peer",
				model:      model,
				baseURL:    mt.BaseURL,
				cfg:        api.GatewayProviderConfig{Name: name, Protocol: api.GatewayProtocolOpenAIChat, Backend: api.GatewayBackendMesh, TrustZone: api.TrustZonePrivate},
				meshTarget: &mt,
			})
		}
		if len(out) == 0 {
			return nil, &CanonicalError{
				StatusCode: http.StatusNotFound,
				Code:       "model_not_found",
				Message:    fmt.Sprintf("model %q is not served by any eligible mesh peer", model),
			}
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
		if strings.EqualFold(pinProv, "mesh") {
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
	// IMPORTANT: Never mix private, on-device, and public targets into the same
	// failover slice, and never silently swallow policy/auth denials.
	matchDirect := func(zones ...string) ([]resolvedTarget, *CanonicalError) {
		var matched []resolvedTarget
		var firstDenial *CanonicalError
		for _, cp := range provs {
			if !slices.Contains(zones, cp.trustZone) {
				continue
			}
			var matchedModel bool
			if localProviderOrgPolicyError(cp, effMode, effPolicy) != nil {
				matchedModel = cp.matchesStaticModel(bareModel)
			} else {
				matchedModel = cp.matchesModel(ctx, bareModel, g.homeDir)
			}
			if !matchedModel {
				continue
			}
			t, err := buildDirect(cp, bareModel)
			if err == nil {
				matched = append(matched, t)
				continue
			}
			logger.Debugw("Gateway skipped candidate provider", "provider", cp.cfg.Name, "trust_zone", cp.trustZone, "model", bareModel, "error", err)
			if firstDenial == nil {
				var ce *CanonicalError
				if errors.As(err, &ce) && ce != nil && (ce.StatusCode == http.StatusForbidden || ce.StatusCode == http.StatusBadRequest) {
					firstDenial = ce
				}
			}
		}
		return matched, firstDenial
	}

	matchBlockedProvider := func(zones ...string) *configuredProvider {
		for _, cp := range provs {
			if !slices.Contains(zones, cp.trustZone) {
				continue
			}
			if cp.matchesStaticModel(bareModel) {
				return cp
			}
		}
		return nil
	}

	switch effMode {
	case api.GatewayMode_GATEWAY_MODE_OFFLINE:
		local, localDeny := matchDirect(api.TrustZoneOnDevice)
		if len(local) > 0 {
			return local, effMode, nil
		}
		if localDeny != nil {
			return nil, effMode, localDeny
		}
		if blocked := matchBlockedProvider(api.TrustZonePublic, api.TrustZonePrivate); blocked != nil {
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

	case api.GatewayMode_GATEWAY_MODE_MESH:
		// Mesh peers first; then private cloud Vertex/Bedrock/Azure backends if allowed.
		var privateTargets []resolvedTarget
		mt, meshErr := buildMesh(bareModel)
		if meshErr == nil {
			privateTargets = append(privateTargets, mt...)
		}
		privDirect, privDeny := matchDirect(api.TrustZonePrivate)
		privateTargets = append(privateTargets, privDirect...)
		if len(privateTargets) > 0 {
			return privateTargets, effMode, nil
		}
		var ce *CanonicalError
		if errors.As(meshErr, &ce) && ce != nil && ce.StatusCode != http.StatusNotFound {
			return nil, effMode, ce
		}
		if privDeny != nil {
			return nil, effMode, privDeny
		}
		if mesh == nil || !mesh.IsConnected() {
			return nil, effMode, &CanonicalError{
				StatusCode: http.StatusServiceUnavailable,
				Code:       "mesh_unavailable",
				Message:    "mesh mode requires a connected Agent Mesh or configured private backend",
			}
		}
		if blocked := matchBlockedProvider(api.TrustZonePublic); blocked != nil {
			return nil, effMode, &CanonicalError{
				StatusCode: http.StatusForbidden,
				Code:       "trust_zone_blocked",
				Message:    fmt.Sprintf("model %q is served by public provider %q, which is blocked in mesh mode", bareModel, blocked.cfg.Name),
			}
		}
		return nil, effMode, &CanonicalError{
			StatusCode: http.StatusNotFound,
			Code:       "model_not_found",
			Message:    fmt.Sprintf("model %q is not served by any eligible private provider", bareModel),
		}

	case api.GatewayMode_GATEWAY_MODE_PUBLIC:
		if local, localDeny := matchDirect(api.TrustZoneOnDevice); len(local) > 0 {
			return local, effMode, nil
		} else if localDeny != nil {
			return nil, effMode, localDeny
		}
		if pub, pubDeny := matchDirect(api.TrustZonePublic); len(pub) > 0 {
			return pub, effMode, nil
		} else if pubDeny != nil {
			return nil, effMode, pubDeny
		}
		if defaultProv != "" {
			if cp, ok := provsByName[defaultProv]; ok && api.ModeAllowsTrustZone(effMode, cp.trustZone) {
				t, err := buildDirect(cp, bareModel)
				if err == nil {
					return []resolvedTarget{t}, effMode, nil
				}
				return nil, effMode, err
			}
		}
		return nil, effMode, &CanonicalError{
			StatusCode: http.StatusNotFound,
			Code:       "model_not_found",
			Message:    fmt.Sprintf("no configured public or on-device provider serves model %q", bareModel),
		}

	case api.GatewayMode_GATEWAY_MODE_BOTH:
		// In BOTH mode, pick ONE trust zone cleanly based on preference and model
		// ownership—NEVER silently fail over from private to public on mesh
		// disconnect or authorization/policy denial!
		tryMesh := func() ([]resolvedTarget, *CanonicalError) {
			if mesh == nil || !mesh.IsAttached() {
				// Detached mesh in BOTH mode is not a failure; check local/public providers.
				return nil, nil
			}
			mt, mErr := buildMesh(bareModel)
			if mErr == nil && len(mt) > 0 {
				return mt, nil
			}
			var ce *CanonicalError
			if errors.As(mErr, &ce) && ce != nil && ce.StatusCode == http.StatusNotFound {
				return nil, nil
			}
			// Mesh is attached but disconnected, or denied the caller (403/400/503):
			// fail closed rather than silently leaking prompts to public cloud.
			if mErr != nil {
				return nil, asCanonicalError(mErr)
			}
			return nil, nil
		}

		if pref == api.RoutePreference_ROUTE_PREFERENCE_PUBLIC_FIRST {
			if local, localDeny := matchDirect(api.TrustZoneOnDevice); len(local) > 0 {
				return local, effMode, nil
			} else if localDeny != nil {
				return nil, effMode, localDeny
			}
			if pub, pubDeny := matchDirect(api.TrustZonePublic); len(pub) > 0 {
				return pub, effMode, nil
			} else if pubDeny != nil {
				return nil, effMode, pubDeny
			}
			if mt, fatalErr := tryMesh(); len(mt) > 0 {
				return mt, effMode, nil
			} else if fatalErr != nil {
				return nil, effMode, fatalErr
			}
			if priv, privDeny := matchDirect(api.TrustZonePrivate); len(priv) > 0 {
				return priv, effMode, nil
			} else if privDeny != nil {
				return nil, effMode, privDeny
			}
		} else {
			// mesh-first default
			if mt, fatalErr := tryMesh(); len(mt) > 0 {
				return mt, effMode, nil
			} else if fatalErr != nil {
				return nil, effMode, fatalErr
			}
			if priv, privDeny := matchDirect(api.TrustZonePrivate); len(priv) > 0 {
				return priv, effMode, nil
			} else if privDeny != nil {
				return nil, effMode, privDeny
			}
			if local, localDeny := matchDirect(api.TrustZoneOnDevice); len(local) > 0 {
				return local, effMode, nil
			} else if localDeny != nil {
				return nil, effMode, localDeny
			}
			if pub, pubDeny := matchDirect(api.TrustZonePublic); len(pub) > 0 {
				return pub, effMode, nil
			} else if pubDeny != nil {
				return nil, effMode, pubDeny
			}
		}
		if defaultProv != "" {
			if cp, ok := provsByName[defaultProv]; ok {
				t, err := buildDirect(cp, bareModel)
				if err == nil {
					return []resolvedTarget{t}, effMode, nil
				}
				return nil, effMode, err
			}
		}
		return nil, effMode, &CanonicalError{
			StatusCode: http.StatusNotFound,
			Code:       "model_not_found",
			Message:    fmt.Sprintf("no eligible private or public provider serves model %q", bareModel),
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

func resolveProviderModel(cfg api.GatewayProviderConfig, requested string) (string, bool) {
	if len(cfg.ModelAliases) > 0 {
		if mapped, ok := cfg.ModelAliases[requested]; ok && mapped != "" {
			return mapped, true
		}
	}
	if cfg.DefaultModel != "" && len(cfg.Models) > 0 && !matchesAnyGlob(requested, cfg.Models) {
		return cfg.DefaultModel, true
	}
	if requested == "" && cfg.DefaultModel != "" {
		return cfg.DefaultModel, true
	}
	return requested, false
}

// validateModelID prevents path traversal, query injection, and Vertex/Bedrock
// cross-project resource overrides via untrusted client model strings.
func validateModelID(model, backend, protocol string, fromAlias bool) error {
	if model == "" {
		return &CanonicalError{StatusCode: http.StatusBadRequest, Code: "invalid_model", Message: "model name must not be empty"}
	}
	if !utf8.ValidString(model) {
		return &CanonicalError{StatusCode: http.StatusBadRequest, Code: "invalid_model", Message: "model name must be valid UTF-8"}
	}
	if len(model) > 256 {
		return &CanonicalError{StatusCode: http.StatusBadRequest, Code: "invalid_model", Message: "model name exceeds maximum length"}
	}
	for i := 0; i < len(model); i++ {
		c := model[i]
		if c <= 0x20 || c == 0x7f || c == '?' || c == '#' || c == '&' || c == '%' || c == '\\' {
			return &CanonicalError{StatusCode: http.StatusBadRequest, Code: "invalid_model", Message: "model name contains forbidden characters"}
		}
	}
	if strings.HasPrefix(model, "/") || strings.HasSuffix(model, "/") || strings.Contains(model, "..") || strings.Contains(model, "//") {
		return &CanonicalError{StatusCode: http.StatusBadRequest, Code: "invalid_model", Message: "model name contains invalid path segments"}
	}
	lower := strings.ToLower(model)
	if !fromAlias {
		if strings.HasPrefix(lower, "projects/") || strings.HasPrefix(lower, "publishers/") || strings.HasPrefix(lower, "models/") || strings.HasPrefix(lower, "locations/") {
			return &CanonicalError{StatusCode: http.StatusBadRequest, Code: "invalid_model", Message: "model name must not specify cloud resource path prefixes"}
		}
		if (backend == api.GatewayBackendVertex || backend == api.GatewayBackendBedrock || protocol == api.GatewayProtocolGemini || protocol == api.GatewayProtocolAnthropic) &&
			strings.Contains(model, "/") {
			return &CanonicalError{StatusCode: http.StatusBadRequest, Code: "invalid_model", Message: "model name must not contain '/' for this backend"}
		}
	}
	return nil
}

func matchesAnyGlob(s string, patterns []string) bool {
	if strings.Contains(s, "..") || strings.ContainsAny(s, "?#&%\\ \t\r\n") {
		return false
	}
	for _, pat := range patterns {
		if pat == s {
			return true
		}
		if pat == "*" && !strings.Contains(s, "/") {
			return true
		}
		if ok, err := path.Match(pat, s); err == nil && ok {
			return true
		}
		if strings.HasSuffix(pat, "*") {
			prefix := strings.TrimSuffix(pat, "*")
			if strings.HasPrefix(s, prefix) {
				rest := strings.TrimPrefix(s, prefix)
				if strings.Contains(pat, "/") || !strings.Contains(rest, "/") {
					return true
				}
			}
		}
	}
	return false
}

func (cp *configuredProvider) staticKnownModels() []string {
	return append([]string(nil), cp.cfg.Models...)
}

func (cp *configuredProvider) matchesStaticModel(model string) bool {
	if len(cp.cfg.Models) > 0 && matchesAnyGlob(model, cp.cfg.Models) {
		return true
	}
	_, ok := cp.cfg.ModelAliases[model]
	return ok
}

func (cp *configuredProvider) matchesModel(ctx context.Context, model, homeDir string) bool {
	if cp.matchesStaticModel(model) {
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
		logger.Debugw("Gateway model discovery request build failed", "provider", cp.cfg.Name, "error", err)
		cp.cacheDiscoveryFailure()
		return out
	}
	if cp.cfg.Auth != api.GatewayAuthPassthrough && cp.cfg.Auth != api.GatewayAuthNone &&
		cp.cfg.Auth != api.GatewayAuthADC && cp.cfg.Auth != api.GatewayAuthAWSDefault &&
		cp.cfg.Auth != api.GatewayAuthBorderJWT {
		if key, kErr := ResolveProviderAPIKey(cp.cfg, homeDir); kErr == nil && key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
	}
	resp, err := cp.httpClient.Do(req)
	if err != nil {
		logger.Debugw("Gateway model discovery request failed", "provider", cp.cfg.Name, "error", err)
		cp.cacheDiscoveryFailure()
		return out
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		logger.Debugw("Gateway model discovery returned non-200", "provider", cp.cfg.Name, "status", resp.StatusCode)
		cp.cacheDiscoveryFailure()
		return out
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&list); err != nil {
		logger.Debugw("Gateway model discovery JSON decode failed", "provider", cp.cfg.Name, "error", err)
		cp.cacheDiscoveryFailure()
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

func (cp *configuredProvider) cacheDiscoveryFailure() {
	cp.mu.Lock()
	if cp.cachedModels == nil {
		cp.cachedModels = []string{}
	}
	cp.modelsExpires = time.Now().Add(10 * time.Second)
	cp.mu.Unlock()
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

func setTraceHeaders(h http.Header, target resolvedTarget, translated bool, ingressProtocol string) {
	h.Set("X-AgentMesh-Provider", target.name)
	h.Set("X-AgentMesh-Trust-Zone", target.trustZone)
	if translated {
		h.Set("X-AgentMesh-Translated", ingressProtocol+"-to-"+target.cfg.Protocol)
	} else {
		h.Set("X-AgentMesh-Translated", "false")
	}
}
