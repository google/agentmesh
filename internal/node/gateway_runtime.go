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

package node

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"cloud.google.com/go/auth"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/llmgateway"
	"github.com/google/agentmesh/internal/usage"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	// DefaultOperatorSocketName is the operator-only Unix socket inside the
	// data directory, kept separate from the agent socket and guarded by
	// peer-UID + peer-PID ancestry checks.
	DefaultOperatorSocketName = "operator.sock"

	wrapTokenPrefixLLM   = "amw_llm_"
	wrapTokenPrefixProxy = "amw_proxy_"
	defaultWrapTTL       = 8 * time.Hour
	meshDrainTimeout     = 5 * time.Second
)

type meshSession struct {
	node   *AgentMeshNode
	egress http.Handler
	facade *openAIFacade
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type wrapSession struct {
	id             string
	client         string
	cwd            string
	pid            int
	mode           api.GatewayMode
	pinnedProvider string
	pinnedModel    string
	llmTokenHash   [32]byte
	proxyTokenHash [32]byte
	hasProxyToken  bool
	createdAt      time.Time
	expiresAt      time.Time
}

// GatewayRuntime owns the local-first LLM gateway, usage ledger, capability-scoped
// wrap sessions, operator UI cookies, and a hot-attachable, drainable meshSession.
type GatewayRuntime struct {
	dataDir       string
	homeDir       string
	store         *Store
	nodeConfig    *NodeConfigComplete
	managedPolicy *api.ManagedPolicy

	BoundHTTPAddr           string
	BoundSocketPath         string
	BoundOperatorSocketPath string

	gateway *llmgateway.Gateway
	ledger  *usage.Ledger
	otlp    *usage.OTLPSink
	sink    usage.Sink
	pricer  *usage.Pricer

	attachFn func(ctx context.Context, req *api.GatewayMeshAttachRequest) (*AgentMeshNode, error)

	meshMu sync.RWMutex
	mesh   *meshSession

	sessMu      sync.RWMutex
	sessions    map[string]*wrapSession
	llmTokens   map[[32]byte]*wrapSession
	proxyTokens map[[32]byte]*wrapSession
	wrappedPIDs map[int]int // pid -> refcount

	uiMu      sync.Mutex
	uiCookies map[[32]byte]time.Time
}

// GatewayRuntimeOptions configures NewGatewayRuntime.
type GatewayRuntimeOptions struct {
	DataDir       string
	HomeDir       string
	Store         *Store
	NodeConfig    *NodeConfigComplete
	ManagedPolicy *api.ManagedPolicy
	InitialNode   *AgentMeshNode
	AttachFn      func(ctx context.Context, req *api.GatewayMeshAttachRequest) (*AgentMeshNode, error)
	UsePresets    bool
	ProbeOllama   bool
}

// NewGatewayRuntime initializes the local-first gateway runtime. InitialNode
// may be nil to start in pure public/offline mode with hot mesh attach later.
func NewGatewayRuntime(ctx context.Context, opts GatewayRuntimeOptions) (*GatewayRuntime, error) {
	if opts.HomeDir == "" {
		opts.HomeDir, _ = os.UserHomeDir()
	}
	if opts.NodeConfig == nil {
		opts.NodeConfig = &NodeConfigComplete{}
	}

	gwCfg := opts.NodeConfig.Gateway
	if gwCfg.Mode == "" {
		if opts.InitialNode != nil {
			gwCfg.Mode = "enterprise"
		} else {
			gwCfg.Mode = "public"
		}
	}

	pricer := usage.NewPricer(gwCfg.Usage.Pricing)
	var ledger *usage.Ledger
	if !gwCfg.Usage.Disabled && opts.DataDir != "" {
		var err error
		ledger, err = usage.OpenLedger(opts.DataDir, pricer, gwCfg.Usage.RetentionDays)
		if err != nil {
			return nil, fmt.Errorf("opening usage ledger: %w", err)
		}
	}

	var otlpSink *usage.OTLPSink
	if ep := strings.TrimSpace(gwCfg.Usage.OTLP.Endpoint); ep != "" {
		hdrs := map[string]string{}
		for k, v := range gwCfg.Usage.OTLP.Headers {
			hdrs[k] = v
		}
		otlpSink = usage.NewOTLPSink(ep, hdrs, llmgateway.HardenedHTTPClient(api.IsLoopbackURL(ep), true))
	}
	sink := usage.NewMultiSink(ledger, usage.NewPrometheusSink(), otlpSink)

	var cpPolicy *api.GatewayPolicy
	if opts.InitialNode != nil {
		cpPolicy = opts.InitialNode.GatewayPolicy()
	}
	effPolicy := api.EffectiveGatewayPolicy(opts.ManagedPolicy, cpPolicy)

	rt := &GatewayRuntime{
		dataDir:       opts.DataDir,
		homeDir:       opts.HomeDir,
		store:         opts.Store,
		nodeConfig:    opts.NodeConfig,
		managedPolicy: opts.ManagedPolicy,
		ledger:        ledger,
		otlp:          otlpSink,
		sink:          sink,
		pricer:        pricer,
		attachFn:      opts.AttachFn,
		sessions:      map[string]*wrapSession{},
		llmTokens:     map[[32]byte]*wrapSession{},
		proxyTokens:   map[[32]byte]*wrapSession{},
		wrappedPIDs:   map[int]int{},
		uiCookies:     map[[32]byte]time.Time{},
	}

	gw, err := llmgateway.New(ctx, llmgateway.Options{
		Config:           gwCfg,
		LocalEgressFloor: opts.NodeConfig.EgressRequireLabels,
		EffectivePolicy:  effPolicy,
		HomeDir:          opts.HomeDir,
		Mesh:             rt,
		Sink:             sink,
		Pricer:           pricer,
		UsePresets:       opts.UsePresets,
		ProbeOllama:      opts.ProbeOllama,
	})
	if err != nil {
		_ = sink.Close(context.Background())
		return nil, err
	}
	rt.gateway = gw

	if opts.InitialNode != nil {
		rt.AttachNode(opts.InitialNode, api.GatewayMode_GATEWAY_MODE_UNSPECIFIED)
	}
	return rt, nil
}

// Gateway returns the underlying multi-protocol LLM gateway.
func (rt *GatewayRuntime) Gateway() *llmgateway.Gateway { return rt.gateway }

// Ledger returns the local SQLite usage ledger (may be nil if disabled).
func (rt *GatewayRuntime) Ledger() *usage.Ledger { return rt.ledger }

// EffectivePolicy merges managed OS policy and synced control-plane GatewayPolicy.
func (rt *GatewayRuntime) EffectivePolicy() *api.GatewayPolicy {
	var cp *api.GatewayPolicy
	if ms := rt.acquireMesh(); ms != nil {
		cp = ms.node.GatewayPolicy()
		rt.releaseMesh(ms)
	}
	return api.EffectiveGatewayPolicy(rt.managedPolicy, cp)
}

func (rt *GatewayRuntime) acquireMesh() *meshSession {
	rt.meshMu.RLock()
	ms := rt.mesh
	if ms != nil {
		ms.wg.Add(1)
	}
	rt.meshMu.RUnlock()
	return ms
}

func (rt *GatewayRuntime) releaseMesh(ms *meshSession) {
	if ms != nil {
		ms.wg.Done()
	}
}

// AttachNode installs a live AgentMeshNode into a drainable meshSession and
// refreshes the merged GatewayPolicy. If initialMode is non-zero, it switches
// the default mode (clamped by policy lock).
func (rt *GatewayRuntime) AttachNode(n *AgentMeshNode, initialMode api.GatewayMode) {
	if n == nil {
		return
	}
	if rt.BoundHTTPAddr != "" {
		n.BoundHTTPAddr = rt.BoundHTTPAddr
	}
	if rt.BoundSocketPath != "" {
		n.BoundSocketPath = rt.BoundSocketPath
	}

	_, cancel := context.WithCancel(context.Background())
	egress := createEgressProxy(n)
	facade := newOpenAIFacade(n, egress)
	ms := &meshSession{
		node:   n,
		egress: egress,
		facade: facade,
		cancel: cancel,
	}

	rt.meshMu.Lock()
	old := rt.mesh
	rt.mesh = ms
	rt.meshMu.Unlock()

	if old != nil {
		go rt.drainAndTeardown(old)
	}

	eff := api.EffectiveGatewayPolicy(rt.managedPolicy, n.GatewayPolicy())
	rt.gateway.UpdateEffectivePolicy(eff)
	if initialMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		_ = rt.gateway.SetRoute(&api.SetGatewayRouteRequest{Mode: initialMode})
	}
	peerID := ""
	if n.Host != nil {
		peerID = n.Host.ID().String()
	}
	logger.Infow("Gateway Mesh Attached", "peer_id", peerID, "mode", api.GatewayModeString(rt.gateway.Mode()))
}

// DetachMesh tears down the active meshSession safely after draining in-flight
// calls. Refused when enterprise policy sets forbid_mesh_detach.
func (rt *GatewayRuntime) DetachMesh(ctx context.Context) error {
	if eff := rt.EffectivePolicy(); eff.GetForbidMeshDetach() {
		return errors.New("mesh detach is forbidden by enterprise policy")
	}
	rt.meshMu.Lock()
	old := rt.mesh
	rt.mesh = nil
	rt.meshMu.Unlock()

	rt.gateway.UpdateEffectivePolicy(api.EffectiveGatewayPolicy(rt.managedPolicy, nil))
	if old == nil {
		return nil
	}
	rt.drainAndTeardown(old)
	logger.Info("Gateway Mesh Detached")
	return nil
}

func (rt *GatewayRuntime) drainAndTeardown(ms *meshSession) {
	if ms == nil {
		return
	}
	if ms.cancel != nil {
		ms.cancel()
	}
	done := make(chan struct{})
	go func() {
		ms.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(meshDrainTimeout):
		logger.Warn("[Gateway] timed out draining in-flight mesh requests before teardown")
	}
	if ms.node != nil {
		if err := ms.node.Teardown(); err != nil {
			logger.Warnf("[Gateway] mesh teardown error: %v", err)
		}
	}
}

// Close drains and tears down the mesh session and flushes usage telemetry.
func (rt *GatewayRuntime) Close(ctx context.Context) error {
	rt.meshMu.Lock()
	old := rt.mesh
	rt.mesh = nil
	rt.meshMu.Unlock()
	if old != nil {
		rt.drainAndTeardown(old)
	}
	if rt.sink != nil {
		return rt.sink.Close(ctx)
	}
	return nil
}

// --- llmgateway.MeshBackend implementation ---

func (rt *GatewayRuntime) IsAttached() bool {
	ms := rt.acquireMesh()
	if ms == nil {
		return false
	}
	rt.releaseMesh(ms)
	return true
}

func (rt *GatewayRuntime) IsConnected() bool {
	ms := rt.acquireMesh()
	if ms == nil {
		return false
	}
	defer rt.releaseMesh(ms)
	return ms.node != nil && ms.node.IsConnected()
}

func (rt *GatewayRuntime) ListModels(ctx context.Context) ([]llmgateway.MeshModel, error) {
	ms := rt.acquireMesh()
	if ms == nil {
		return nil, nil
	}
	defer rt.releaseMesh(ms)
	if ms.facade == nil || ms.node == nil || !ms.node.IsConnected() {
		return nil, nil
	}
	view := ms.facade.modelsView(ctx)
	out := make([]llmgateway.MeshModel, 0, len(view))
	for id, providers := range view {
		ownedBy := "local"
		if len(providers) > 0 && providers[0].peerID != "" {
			ownedBy = providers[0].peerID
		}
		out = append(out, llmgateway.MeshModel{ID: id, OwnedBy: ownedBy})
	}
	return out, nil
}

func (rt *GatewayRuntime) ResolveTargets(ctx context.Context, model string, requiredLabels map[string]string, callerBiscuit []byte) ([]llmgateway.MeshTarget, error) {
	ms := rt.acquireMesh()
	if ms == nil || ms.node == nil || !ms.node.IsConnected() {
		if ms != nil {
			rt.releaseMesh(ms)
		}
		return nil, nil
	}
	defer rt.releaseMesh(ms)

	providers := ms.facade.providersFor(ctx, model)
	if len(providers) == 0 {
		return nil, nil
	}
	ranked := ms.facade.rankProviders(providers, requiredLabels)
	if len(ranked) == 0 {
		return nil, &llmgateway.CanonicalError{
			StatusCode: http.StatusServiceUnavailable,
			Code:       "no_eligible_provider",
			Message:    fmt.Sprintf("model %q has no mesh provider satisfying label constraints", model),
		}
	}

	reqCtx := ctx
	if len(callerBiscuit) > 0 {
		reqCtx = WithCallerBiscuit(ctx, callerBiscuit)
	}
	identity := ms.node.GetRequestIdentity(reqCtx)
	if len(identity) == 0 {
		return nil, &llmgateway.CanonicalError{
			StatusCode: http.StatusServiceUnavailable,
			Code:       "missing_node_identity",
			Message:    "node has no mesh identity credential",
		}
	}

	var out []llmgateway.MeshTarget
	for _, p := range ranked {
		if p.peerID == "" {
			// Local mesh inference service.
			if err := ms.facade.authorizeLocal(reqCtx, p.service, http.MethodPost, "/v1/chat/completions"); err != nil {
				continue
			}
			svc, ok := ms.node.services.Get(p.service)
			if !ok || svc.Handler() == nil {
				continue
			}
			localPID := ""
			if ms.node.Host != nil {
				localPID = ms.node.Host.ID().String()
			}
			out = append(out, llmgateway.MeshTarget{
				ServiceName: p.service,
				BaseURL:     "http://local-mesh",
				Labels:      ms.node.labels(),
				Client: &http.Client{
					Transport: &localHandlerRoundTripper{
						handler: svc.Handler(),
						peerID:  localPID,
					},
				},
			})
			continue
		}

		// Remote mesh peer: fail-closed attested Biscuit + label verification BEFORE sending prompt data.
		if err := ms.facade.verifyPeerLabels(ctx, p.peerID, p.service, requiredLabels); err != nil {
			logger.Warnf("[Gateway] mesh peer %s/%s failed label/biscuit verification: %v", p.peerID, p.service, err)
			continue
		}
		pid, decErr := peer.Decode(p.peerID)
		if decErr != nil {
			continue
		}
		out = append(out, llmgateway.MeshTarget{
			PeerID:      p.peerID,
			ServiceName: p.service,
			BaseURL:     fmt.Sprintf("libp2p://%s/%s/%s", p.peerID, api.ServiceTypeStringInference, p.service),
			Labels:      p.labels,
			Client: &http.Client{
				Transport: &meshPeerRoundTripper{
					node:    ms.node,
					pid:     pid,
					biscuit: identity,
					base:    newLibp2pHTTPTransport(ms.node.Host),
				},
			},
		})
	}
	if len(out) == 0 {
		return nil, &llmgateway.CanonicalError{
			StatusCode: http.StatusServiceUnavailable,
			Code:       "no_eligible_provider",
			Message:    fmt.Sprintf("model %q has no mesh provider passing attested label and authorization checks", model),
		}
	}
	return out, nil
}

func (rt *GatewayRuntime) BorderCredentials(ctx context.Context, destination, audience string) (*auth.Credentials, error) {
	ms := rt.acquireMesh()
	if ms == nil || ms.node == nil {
		if ms != nil {
			rt.releaseMesh(ms)
		}
		return nil, errors.New("mesh is not attached for border_jwt credentials")
	}
	defer rt.releaseMesh(ms)
	n := ms.node
	tp := &borderJWTTokenProvider{node: n, destination: destination, audience: audience}
	return auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: tp}), nil
}

type borderJWTTokenProvider struct {
	node        *AgentMeshNode
	destination string
	audience    string
}

func (b *borderJWTTokenProvider) Token(ctx context.Context) (*auth.Token, error) {
	biscuit := b.node.GetRequestIdentity(ctx)
	if len(biscuit) == 0 {
		return nil, errors.New("missing mesh identity for border JWT minting")
	}
	resp, err := b.node.MintBorderJWT(ctx, biscuit, b.destination, b.audience)
	if err != nil {
		return nil, err
	}
	var exp time.Time
	if resp.GetExpireTime().IsValid() {
		exp = resp.GetExpireTime().AsTime()
	}
	return &auth.Token{Value: resp.GetJwt(), Type: "Bearer", Expiry: exp}, nil
}

type meshPeerRoundTripper struct {
	node    *AgentMeshNode
	pid     peer.ID
	biscuit []byte
	base    http.RoundTripper
}

func (m *meshPeerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := network.WithAllowLimitedConn(req.Context(), "gateway-mesh-inference")
	if cond := m.node.Host.Network().Connectedness(m.pid); cond != network.Connected && cond != network.Limited {
		m.node.preparePeerAddrs(ctx, m.pid)
	}
	cloned := req.Clone(ctx)
	cloned.Header.Set(api.HeaderMeshBiscuit, base64.StdEncoding.EncodeToString(m.biscuit))
	cloned.Header.Del("Authorization")
	cloned.Header.Del("Accept-Encoding")
	return m.base.RoundTrip(cloned)
}

type localHandlerRoundTripper struct {
	handler http.Handler
	peerID  string
}

func (l *localHandlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	pr, pw := newPipeResponseWriter()
	cloned := req.Clone(req.Context())
	cloned.RemoteAddr = "127.0.0.1:0"
	if l.peerID != "" {
		cloned.Header.Set(api.HeaderPeerID, l.peerID)
	}
	go func() {
		l.handler.ServeHTTP(pw, cloned)
		pw.finish()
	}()
	return pr.response(), nil
}

// --- Ephemeral Capability-Scoped Wrap Sessions ---

// CreateWrapSession resolves workspace/policy mode and mints capability-scoped
// tokens (amw_llm_ for LLM routes, optional amw_proxy_ for CONNECT/HTTP proxy).
// Plaintext tokens are returned once; only SHA-256 hashes are stored in RAM.
func (rt *GatewayRuntime) CreateWrapSession(req *api.CreateWrapSessionRequest) (*api.CreateWrapSessionResponse, error) {
	effPolicy := rt.EffectivePolicy()

	// Resolve workspace rules: managed OS rules take precedence over user config rules.
	var wsMode api.GatewayMode
	if rt.managedPolicy != nil {
		if r, ok := api.MatchWorkspaceRule(req.GetCwd(), rt.homeDir, rt.managedPolicy.Workspaces); ok {
			if m, err := api.ParseGatewayMode(r.Mode); err == nil {
				wsMode = m
			}
		}
	}
	if wsMode == api.GatewayMode_GATEWAY_MODE_UNSPECIFIED && rt.nodeConfig != nil {
		if r, ok := api.MatchWorkspaceRule(req.GetCwd(), rt.homeDir, rt.nodeConfig.Workspaces); ok {
			if m, err := api.ParseGatewayMode(r.Mode); err == nil {
				wsMode = m
			}
		}
	}

	effMode := rt.gateway.Mode()
	if wsMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		effMode = wsMode
	}
	if req.GetMode() != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		// Workspace enterprise guardrail: reject public override inside an enterprise
		// workspace unless the user explicitly confirmed (allow_public_override).
		if wsMode == api.GatewayMode_GATEWAY_MODE_ENTERPRISE &&
			(req.GetMode() == api.GatewayMode_GATEWAY_MODE_PUBLIC || req.GetMode() == api.GatewayMode_GATEWAY_MODE_BOTH) &&
			!req.GetAllowPublicOverride() {
			return nil, fmt.Errorf("workspace %q is configured as ENTERPRISE; pass --force to override to %s",
				req.GetCwd(), api.GatewayModeString(req.GetMode()))
		}
		effMode = req.GetMode()
	}

	// Hard enterprise org lock ceiling always wins.
	if locked := effPolicy.GetLockedMode(); locked != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if !api.ModeAllowedByLock(effMode, locked) {
			return nil, fmt.Errorf("mode %q is forbidden by enterprise policy (locked to %s)",
				api.GatewayModeString(effMode), api.GatewayModeString(locked))
		}
	}

	ttl := defaultWrapTTL
	if maxTTL := effPolicy.GetMaxSessionTtl(); maxTTL != nil && maxTTL.AsDuration() > 0 && maxTTL.AsDuration() < ttl {
		ttl = maxTTL.AsDuration()
	}

	sessID := "ws_" + randomHex(8)
	llmTok := wrapTokenPrefixLLM + randomHex(32)
	llmHash := sha256.Sum256([]byte(llmTok))

	var proxyTok string
	var proxyHash [32]byte
	if req.GetEnableProxy() {
		proxyTok = wrapTokenPrefixProxy + randomHex(32)
		proxyHash = sha256.Sum256([]byte(proxyTok))
	}

	now := time.Now().UTC()
	ws := &wrapSession{
		id:             sessID,
		client:         strings.TrimSpace(req.GetClient()),
		cwd:            strings.TrimSpace(req.GetCwd()),
		pid:            int(req.GetPid()),
		mode:           effMode,
		pinnedProvider: strings.TrimSpace(req.GetPinnedProvider()),
		pinnedModel:    strings.TrimSpace(req.GetPinnedModel()),
		llmTokenHash:   llmHash,
		proxyTokenHash: proxyHash,
		hasProxyToken:  req.GetEnableProxy(),
		createdAt:      now,
		expiresAt:      now.Add(ttl),
	}

	rt.sessMu.Lock()
	rt.sessions[sessID] = ws
	rt.llmTokens[llmHash] = ws
	if ws.hasProxyToken {
		rt.proxyTokens[proxyHash] = ws
	}
	if ws.pid > 0 {
		rt.wrappedPIDs[ws.pid]++
	}
	rt.sessMu.Unlock()

	logger.Infow("Wrap Session Created",
		"session_id", sessID,
		"client", ws.client,
		"mode", api.GatewayModeString(effMode),
		"proxy_enabled", ws.hasProxyToken,
	)

	return &api.CreateWrapSessionResponse{
		SessionId:     sessID,
		LlmToken:      llmTok,
		ProxyToken:    proxyTok,
		EffectiveMode: effMode,
		ExpireTime:    timestamppb.New(ws.expiresAt),
	}, nil
}

// BindWrapSessionPID associates a launched child PID with an existing wrap
// session so operator.sock rejects requests from the wrapped process and its
// descendants while allowing the wrapper itself to read exit stats.
func (rt *GatewayRuntime) BindWrapSessionPID(sessionID string, pid int) error {
	if sessionID == "" || pid <= 0 {
		return fmt.Errorf("session_id and positive pid are required")
	}
	rt.sessMu.Lock()
	defer rt.sessMu.Unlock()
	ws, ok := rt.sessions[sessionID]
	if !ok {
		return fmt.Errorf("session %q not found", sessionID)
	}
	if ws.pid > 0 {
		if rt.wrappedPIDs[ws.pid] <= 1 {
			delete(rt.wrappedPIDs, ws.pid)
		} else {
			rt.wrappedPIDs[ws.pid]--
		}
	}
	ws.pid = pid
	rt.wrappedPIDs[pid]++
	return nil
}

// RevokeWrapSession deterministically invalidates tokens, unblocks PID tracking,
// and evicts the session's in-memory correlation cache.
func (rt *GatewayRuntime) RevokeWrapSession(sessionID string) {
	if sessionID == "" {
		return
	}
	rt.sessMu.Lock()
	ws, ok := rt.sessions[sessionID]
	if ok {
		delete(rt.sessions, sessionID)
		delete(rt.llmTokens, ws.llmTokenHash)
		if ws.hasProxyToken {
			delete(rt.proxyTokens, ws.proxyTokenHash)
		}
		if ws.pid > 0 {
			if rt.wrappedPIDs[ws.pid] <= 1 {
				delete(rt.wrappedPIDs, ws.pid)
			} else {
				rt.wrappedPIDs[ws.pid]--
			}
		}
	}
	rt.sessMu.Unlock()
	if ok {
		rt.gateway.EvictSession(sessionID)
		logger.Infow("Wrap Session Revoked", "session_id", sessionID)
	}
}

func (rt *GatewayRuntime) lookupLLMToken(raw string) (*wrapSession, bool) {
	if !strings.HasPrefix(raw, wrapTokenPrefixLLM) {
		return nil, false
	}
	h := sha256.Sum256([]byte(raw))
	rt.sessMu.RLock()
	ws, ok := rt.llmTokens[h]
	rt.sessMu.RUnlock()
	if !ok || time.Now().After(ws.expiresAt) {
		return nil, false
	}
	return ws, true
}

func (rt *GatewayRuntime) lookupProxyToken(raw string) (*wrapSession, bool) {
	if !strings.HasPrefix(raw, wrapTokenPrefixProxy) {
		return nil, false
	}
	h := sha256.Sum256([]byte(raw))
	rt.sessMu.RLock()
	ws, ok := rt.proxyTokens[h]
	rt.sessMu.RUnlock()
	if !ok || time.Now().After(ws.expiresAt) {
		return nil, false
	}
	return ws, true
}

func (rt *GatewayRuntime) isWrappedAgentPID(pid int) bool {
	rt.sessMu.RLock()
	if len(rt.wrappedPIDs) == 0 {
		rt.sessMu.RUnlock()
		return false
	}
	blocked := make(map[int]bool, len(rt.wrappedPIDs))
	for p := range rt.wrappedPIDs {
		blocked[p] = true
	}
	rt.sessMu.RUnlock()
	return isDescendantOfAny(pid, blocked)
}

// UpdateSessionRoute updates one active wrap session's mode or provider pin,
// enforcing enterprise policy lock ceilings.
func (rt *GatewayRuntime) UpdateSessionRoute(req *api.SetGatewayRouteRequest) error {
	if req.GetSessionId() == "" {
		return rt.gateway.SetRoute(req)
	}
	effPolicy := rt.EffectivePolicy()
	if req.GetMode() != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if locked := effPolicy.GetLockedMode(); !api.ModeAllowedByLock(req.GetMode(), locked) {
			return fmt.Errorf("mode %q is forbidden by enterprise policy (locked to %s)",
				api.GatewayModeString(req.GetMode()), api.GatewayModeString(locked))
		}
	}
	rt.sessMu.Lock()
	defer rt.sessMu.Unlock()
	ws, ok := rt.sessions[req.GetSessionId()]
	if !ok {
		return fmt.Errorf("session %q not found", req.GetSessionId())
	}
	if req.GetMode() != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		ws.mode = req.GetMode()
	}
	if req.GetClearOverride() {
		ws.pinnedProvider = ""
		ws.pinnedModel = ""
	} else if req.GetActiveProvider() != "" {
		ws.pinnedProvider = strings.TrimSpace(req.GetActiveProvider())
		ws.pinnedModel = strings.TrimSpace(req.GetActiveModel())
	}
	return nil
}

// Status builds a GatewayStatusResponse snapshot for CLI, statusline, and /ui.
func (rt *GatewayRuntime) Status(ctx context.Context) *api.GatewayStatusResponse {
	mode, pref, effPolicy, activeProv, activeModel, provs, meshCount := rt.gateway.StatusSnapshot(ctx)

	var peerID, cpURL string
	var meshAttached, meshConnected bool
	if ms := rt.acquireMesh(); ms != nil {
		meshAttached = true
		if ms.node != nil {
			meshConnected = ms.node.IsConnected()
			if ms.node.Host != nil {
				peerID = ms.node.Host.ID().String()
			}
			if ms.node.Store != nil {
				cpURL, _ = ms.node.Store.LoadControlPlaneURL()
			}
		}
		rt.releaseMesh(ms)
	}

	rt.sessMu.RLock()
	sessions := make([]*api.GatewayWrapSessionInfo, 0, len(rt.sessions))
	now := time.Now()
	for _, ws := range rt.sessions {
		if now.After(ws.expiresAt) {
			continue
		}
		sessions = append(sessions, &api.GatewayWrapSessionInfo{
			SessionId:      ws.id,
			Client:         ws.client,
			Cwd:            ws.cwd,
			Mode:           ws.mode,
			PinnedProvider: ws.pinnedProvider,
			PinnedModel:    ws.pinnedModel,
			CreateTime:     timestamppb.New(ws.createdAt),
			ExpireTime:     timestamppb.New(ws.expiresAt),
		})
	}
	rt.sessMu.RUnlock()

	live := rt.ledger.Live()
	uiURL := ""
	if rt.BoundHTTPAddr != "" {
		uiURL = "http://" + rt.BoundHTTPAddr + "/ui"
	}
	orgLocked := effPolicy != nil && effPolicy.GetLockedMode() != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED

	return &api.GatewayStatusResponse{
		Mode:              mode,
		Preference:        pref,
		OrgLocked:         orgLocked,
		EffectivePolicy:   effPolicy,
		MeshAttached:      meshAttached,
		MeshConnected:     meshConnected,
		PeerId:            peerID,
		ControlPlaneUrl:   cpURL,
		ActiveProvider:    activeProv,
		ActiveModel:       activeModel,
		LastServedBackend: live.LastBackend,
		LastServedModel:   live.LastModel,
		LastRemapped:      live.LastRemapped,
		LastTranslated:    live.LastTranslated,
		Providers:         provs,
		MeshModelCount:    int32(meshCount),
		Sessions:          sessions,
		UiUrl:             uiURL,
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// --- streaming pipe ResponseWriter for in-process local mesh InferenceService calls ---

type pipeResponse struct {
	header   http.Header
	statusCh chan int
	bodyR    *httpPipeReader
}

type httpPipeReader struct {
	ch  chan []byte
	buf []byte
	eof bool
}

func (r *httpPipeReader) Read(p []byte) (int, error) {
	if len(r.buf) == 0 {
		chunk, ok := <-r.ch
		if !ok {
			r.eof = true
			return 0, io.EOF
		}
		r.buf = chunk
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *httpPipeReader) Close() error { return nil }

type pipeResponseWriter struct {
	resp        *pipeResponse
	wroteHeader bool
	closed      bool
	mu          sync.Mutex
}

func newPipeResponseWriter() (*pipeResponse, *pipeResponseWriter) {
	pr := &pipeResponse{
		header:   make(http.Header),
		statusCh: make(chan int, 1),
		bodyR:    &httpPipeReader{ch: make(chan []byte, 32)},
	}
	return pr, &pipeResponseWriter{resp: pr}
}

func (w *pipeResponseWriter) Header() http.Header { return w.resp.header }

func (w *pipeResponseWriter) WriteHeader(code int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.resp.statusCh <- code
}

func (w *pipeResponseWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	cp := append([]byte(nil), p...)
	w.resp.bodyR.ch <- cp
	return len(p), nil
}

func (w *pipeResponseWriter) Flush() {}

func (w *pipeResponseWriter) finish() {
	w.WriteHeader(http.StatusOK)
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.resp.bodyR.ch)
	}
	w.mu.Unlock()
}

func (p *pipeResponse) response() *http.Response {
	code := <-p.statusCh
	return &http.Response{
		StatusCode: code,
		Status:     fmt.Sprintf("%d %s", code, http.StatusText(code)),
		Header:     p.header.Clone(),
		Body:       p.bodyR,
	}
}

// Ensure OperatorSocketPath resolves inside dataDir cleanly.
func DefaultOperatorSocketPath(dataDir string) string {
	return filepath.Join(dataDir, DefaultOperatorSocketName)
}
