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
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"cloud.google.com/go/auth"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/credprovider"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/llmgateway"
	"github.com/google/agentmesh/internal/ratelimit"
	"github.com/google/agentmesh/internal/usage"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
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
	maxOTLPHeadersBytes  = 64 * 1024
)

var (
	// ErrMeshAttachNotConfigured indicates POST /gateway/mesh/attach is disabled.
	ErrMeshAttachNotConfigured = errors.New("mesh attach is not configured on this daemon")
	// ErrMeshAttachForbidden indicates current mesh policy forbids replacing or detaching the mesh.
	ErrMeshAttachForbidden = errors.New("mesh operation is forbidden by mesh policy")
	// ErrGatewayClosed indicates the GatewayRuntime has already been closed.
	ErrGatewayClosed = errors.New("gateway runtime is closed")

	gatewayAuthRejectionsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "agentmesh_gateway_auth_rejections_total",
		Help: "Total gateway authentication and authorization rejections by surface and reason.",
	}, []string{"surface", "reason"})
)

type meshSession struct {
	node      *AgentMeshNode
	egress    http.Handler
	facade    *openAIFacade
	transport http.RoundTripper
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

type wrapSession struct {
	id                string
	client            string
	cwd               string
	pid               int
	wrapperPID        int
	mode              api.GatewayMode
	pinnedProvider    string
	pinnedModel       string
	llmTokenHash      [32]byte
	proxyTokenHash    [32]byte
	hasProxyToken     bool
	restrictRemoteMCP bool
	createdAt         time.Time
	expiresAt         time.Time
}

// wrapSessionSnapshot is an immutable value copy of a wrapSession's routing
// metadata, returned outside sessMu so callers never race with UpdateSessionRoute.
type wrapSessionSnapshot struct {
	id                string
	client            string
	mode              api.GatewayMode
	pinnedProvider    string
	pinnedModel       string
	restrictRemoteMCP bool
}

// GatewayRuntime owns the local-first LLM gateway, usage ledger, capability-scoped
// wrap sessions, operator UI cookies, and a hot-attachable, drainable meshSession.
type GatewayRuntime struct {
	baseCtx    context.Context
	dataDir    string
	homeDir    string
	store      *Store
	nodeConfig *NodeConfigComplete

	policyMu      sync.RWMutex
	managedPolicy *api.ManagedPolicy

	BoundHTTPAddr           string
	BoundTLS                bool
	BoundSocketPath         string
	BoundOperatorSocketPath string

	gateway          *llmgateway.Gateway
	ledger           *usage.Ledger
	otlp             *usage.OTLPSink
	sink             usage.Sink
	pricer           *usage.Pricer
	forwardTransport *http.Transport

	attachFn func(ctx context.Context, req *api.GatewayMeshAttachRequest) (*AgentMeshNode, error)

	attachMu   sync.Mutex
	closed     bool
	meshMu     sync.RWMutex
	mesh       *meshSession
	teardownWG sync.WaitGroup

	sessMu        sync.RWMutex
	sessions      map[string]*wrapSession
	llmTokens     map[[32]byte]*wrapSession
	proxyTokens   map[[32]byte]*wrapSession
	wrappedPIDs   map[int]int // pid -> refcount
	wrapperPIDs   map[int]int // wrapper/subreaper pid -> refcount (strict descendants blocked)
	spawnInFlight int         // count of children between cmd.Start and BindPID

	uiCachesOnce sync.Once
	uiHandoffs   *ratelimit.TTLCache[[32]byte, struct{}]
	uiCookies    *ratelimit.TTLCache[[32]byte, struct{}]

	acpCtrlMu sync.RWMutex
	acpCtrl   ACPController

	metricsOnce     sync.Once
	metricsRegistry *prometheus.Registry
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
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.HomeDir == "" {
		opts.HomeDir, _ = os.UserHomeDir()
	}
	if opts.NodeConfig == nil {
		opts.NodeConfig = &NodeConfigComplete{}
	}

	gwCfg := opts.NodeConfig.Gateway
	if gwCfg.Mode == "" {
		if opts.InitialNode != nil {
			gwCfg.Mode = "mesh"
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
			// Degrade gracefully rather than bricking daemon startup if disk is
			// read-only or usage.db cannot be created.
			logger.Errorw("[Gateway] Usage ledger unavailable; continuing without SQLite persistence", "error", err)
			ledger = nil
		}
	}

	var otlpSink *usage.OTLPSink
	if ep := strings.TrimSpace(gwCfg.Usage.OTLP.Endpoint); ep != "" {
		if _, _, err := llmgateway.ValidateUpstreamBaseURL(ep); err != nil {
			if ledger != nil {
				_ = ledger.Close(context.Background())
			}
			return nil, fmt.Errorf("invalid gateway.usage.otlp.endpoint: %w", err)
		}
		hdrs := map[string]string{}
		for k, v := range gwCfg.Usage.OTLP.Headers {
			hdrs[k] = v
		}
		if hp := strings.TrimSpace(gwCfg.Usage.OTLP.HeadersPath); hp != "" {
			fileHdrs, err := loadOTLPHeadersFile(hp, opts.HomeDir)
			if err != nil {
				if ledger != nil {
					_ = ledger.Close(context.Background())
				}
				return nil, fmt.Errorf("loading gateway.usage.otlp.headers_path: %w", err)
			}
			for k, v := range fileHdrs {
				hdrs[k] = v
			}
		}
		caPath := strings.TrimSpace(gwCfg.Usage.OTLP.CACertPath)
		if strings.HasPrefix(caPath, "~/") && opts.HomeDir != "" {
			caPath = filepath.Join(opts.HomeDir, strings.TrimPrefix(caPath, "~/"))
		}
		otlpClient, err := usage.NewOTLPHTTPClient(api.IsLoopbackURL(ep), caPath)
		if err != nil {
			if ledger != nil {
				_ = ledger.Close(context.Background())
			}
			return nil, fmt.Errorf("configuring gateway.usage.otlp client: %w", err)
		}
		otlpSink = usage.NewOTLPSink(ep, hdrs, otlpClient)
	}
	sink := usage.NewMultiSink(ledger, usage.NewPrometheusSink(), otlpSink)

	var cpPolicy *api.GatewayPolicy
	if opts.InitialNode != nil {
		cpPolicy = opts.InitialNode.GatewayPolicy()
	}
	effPolicy := api.EffectiveGatewayPolicy(opts.ManagedPolicy, cpPolicy)

	forwardTransport := &http.Transport{
		DialContext: func(dialCtx context.Context, _, addr string) (net.Conn, error) {
			return dialSafeEgressTCP(dialCtx, addr, false)
		},
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	if tlsCfg, err := fipsmode.TLSConfig(nil); err == nil {
		forwardTransport.TLSClientConfig = tlsCfg
	}
	rt := &GatewayRuntime{
		baseCtx:          ctx,
		dataDir:          opts.DataDir,
		homeDir:          opts.HomeDir,
		store:            opts.Store,
		nodeConfig:       opts.NodeConfig,
		managedPolicy:    opts.ManagedPolicy,
		ledger:           ledger,
		otlp:             otlpSink,
		sink:             sink,
		pricer:           pricer,
		forwardTransport: forwardTransport,
		attachFn:         opts.AttachFn,
		sessions:         map[string]*wrapSession{},
		llmTokens:        map[[32]byte]*wrapSession{},
		proxyTokens:      map[[32]byte]*wrapSession{},
		wrappedPIDs:      map[int]int{},
		wrapperPIDs:      map[int]int{},
	}
	rt.ensureUICaches()

	var allowedModes []string
	if opts.ManagedPolicy != nil {
		allowedModes = opts.ManagedPolicy.AllowedModes
	}
	gw, err := llmgateway.New(ctx, llmgateway.Options{
		Config:           gwCfg,
		LocalEgressFloor: opts.NodeConfig.EgressRequireLabels,
		EffectivePolicy:  effPolicy,
		AllowedModes:     allowedModes,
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

func loadOTLPHeadersFile(rawPath, homeDir string) (map[string]string, error) {
	p := strings.TrimSpace(rawPath)
	if strings.HasPrefix(p, "~/") && homeDir != "" {
		p = filepath.Join(homeDir, strings.TrimPrefix(p, "~/"))
	}
	f, err := os.Open(p) // #nosec G304 -- operator-configured OTLP headers path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	out := make(map[string]string)
	scanner := bufio.NewScanner(io.LimitReader(f, maxOTLPHeadersBytes))
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var k, v string
		if idx := strings.IndexAny(line, ":="); idx > 0 {
			k = strings.TrimSpace(line[:idx])
			v = strings.TrimSpace(line[idx+1:])
		} else {
			return nil, fmt.Errorf("%s:%d: expected 'Header: Value' or 'Header=Value'", p, lineNo)
		}
		if k == "" {
			return nil, fmt.Errorf("%s:%d: empty header name", p, lineNo)
		}
		out[k] = v
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Gateway returns the underlying multi-protocol LLM gateway.
func (rt *GatewayRuntime) Gateway() *llmgateway.Gateway { return rt.gateway }

// Ledger returns the local SQLite usage ledger (may be nil if disabled).
func (rt *GatewayRuntime) Ledger() *usage.Ledger { return rt.ledger }

func (rt *GatewayRuntime) getManagedPolicy() *api.ManagedPolicy {
	rt.policyMu.RLock()
	defer rt.policyMu.RUnlock()
	return rt.managedPolicy
}

// SetManagedPolicy updates the OS managed policy safely and refreshes the
// gateway's effective policy immediately.
func (rt *GatewayRuntime) SetManagedPolicy(mp *api.ManagedPolicy) {
	rt.policyMu.Lock()
	rt.managedPolicy = mp
	rt.policyMu.Unlock()
	if ms := rt.acquireMesh(); ms != nil {
		if ms.node != nil {
			ms.node.SetManagedPolicy(mp)
		}
		rt.releaseMesh(ms)
	}
	if rt.gateway != nil {
		var allowedModes []string
		if mp != nil {
			allowedModes = mp.AllowedModes
		}
		rt.gateway.UpdateAllowedModes(allowedModes)
		rt.gateway.UpdateEffectivePolicy(rt.EffectivePolicy())
	}
}

func dialableLocalAddr(addr string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return addr
	}
	switch host {
	case "", "0.0.0.0":
		return net.JoinHostPort("127.0.0.1", port)
	case "::":
		return net.JoinHostPort("::1", port)
	default:
		return addr
	}
}

func (rt *GatewayRuntime) uiBaseURL() string {
	if rt.BoundHTTPAddr == "" {
		return ""
	}
	scheme := "http"
	if rt.BoundTLS {
		scheme = "https"
	}
	return scheme + "://" + dialableLocalAddr(rt.BoundHTTPAddr) + "/ui"
}

// EffectivePolicy merges managed OS policy and synced control-plane GatewayPolicy.
func (rt *GatewayRuntime) EffectivePolicy() *api.GatewayPolicy {
	var cp *api.GatewayPolicy
	if ms := rt.acquireMesh(); ms != nil {
		if ms.node != nil {
			cp = ms.node.GatewayPolicy()
		}
		rt.releaseMesh(ms)
	}
	return api.EffectiveGatewayPolicy(rt.getManagedPolicy(), cp)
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
	rt.attachNodeWithCancel(n, initialMode, nil)
}

func (rt *GatewayRuntime) attachNodeWithCancel(n *AgentMeshNode, initialMode api.GatewayMode, cancel context.CancelFunc) {
	if n == nil {
		if cancel != nil {
			cancel()
		}
		return
	}
	if rt.BoundHTTPAddr != "" {
		n.BoundHTTPAddr = rt.BoundHTTPAddr
	}
	if rt.BoundSocketPath != "" {
		n.BoundSocketPath = rt.BoundSocketPath
	}
	n.SetManagedPolicy(rt.getManagedPolicy())

	if cancel == nil {
		_, cancel = context.WithCancel(context.Background())
	}
	egress := createEgressProxy(n)
	facade := newOpenAIFacade(n, egress)
	var transport http.RoundTripper
	if n.Host != nil {
		transport = &libp2pSplitTransport{
			node:   n,
			base:   n.Host,
			shared: newLibp2pHTTPTransport(&taintGuardedHost{Host: n.Host, node: n}),
		}
	}
	ms := &meshSession{
		node:      n,
		egress:    egress,
		facade:    facade,
		transport: transport,
		cancel:    cancel,
	}

	// Propagate dynamic control-plane GatewayPolicy updates live into the gateway.
	n.SetOnGatewayPolicyChange(func(_ *api.GatewayPolicy) {
		rt.gateway.UpdateEffectivePolicy(rt.EffectivePolicy())
	})

	rt.meshMu.Lock()
	old := rt.mesh
	rt.mesh = ms
	rt.meshMu.Unlock()

	if old != nil {
		rt.teardownWG.Add(1)
		go func(prev *meshSession) {
			defer rt.teardownWG.Done()
			rt.drainAndTeardown(prev)
		}(old)
	}

	eff := api.EffectiveGatewayPolicy(rt.getManagedPolicy(), n.GatewayPolicy())
	rt.gateway.UpdateEffectivePolicy(eff)
	if initialMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if err := rt.gateway.SetRoute(&api.SetGatewayRouteRequest{Mode: initialMode}); err != nil {
			logger.Warnw("Gateway Initial Mode Clamped by Policy",
				"requested_mode", api.GatewayModeString(initialMode),
				"effective_mode", api.GatewayModeString(rt.gateway.Mode()),
				"error", err.Error(),
			)
		}
	}
	peerID := ""
	if n.Host != nil {
		peerID = n.Host.ID().String()
	}
	logger.Infow("Gateway Mesh Attached", "peer_id", peerID, "mode", api.GatewayModeString(rt.gateway.Mode()))
	if ctrl := rt.getACPController(); ctrl != nil {
		ctrl.AttachToNode(n)
	}
}

// HotAttach serializes mesh attachment with DetachMesh, enforces forbid_mesh_detach
// when a mesh is already attached, and ties the attached node's lifecycle context
// to the meshSession so DetachMesh cancels its renewal loop cleanly.
func (rt *GatewayRuntime) HotAttach(reqCtx context.Context, req *api.GatewayMeshAttachRequest) error {
	if rt.attachFn == nil {
		return ErrMeshAttachNotConfigured
	}
	rt.attachMu.Lock()
	defer rt.attachMu.Unlock()

	if rt.closed {
		return ErrGatewayClosed
	}

	if rt.IsAttached() {
		if eff := rt.EffectivePolicy(); eff.GetForbidMeshDetach() {
			return fmt.Errorf("%w: cannot replace attached mesh when forbid_mesh_detach is set", ErrMeshAttachForbidden)
		}
	}
	if mp := rt.getManagedPolicy(); mp != nil && strings.TrimSpace(mp.ControlPlaneURL) != "" {
		targetCP := strings.TrimSpace(req.GetControlPlaneUrl())
		if targetCP == "" && rt.store != nil {
			targetCP, _ = rt.store.LoadControlPlaneURL()
		}
		if !api.ControlPlaneURLMatches(targetCP, mp.ControlPlaneURL) {
			return fmt.Errorf("%w: control plane %q does not match OS managed policy control_plane_url %q",
				ErrMeshAttachForbidden, targetCP, mp.ControlPlaneURL)
		}
	}

	parentCtx := rt.baseCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	sessCtx, sessCancel := context.WithCancel(parentCtx)
	stopReqCancel := context.AfterFunc(reqCtx, sessCancel)

	n, err := rt.attachFn(sessCtx, req)
	if !stopReqCancel() {
		// reqCtx fired before attachFn returned.
		if n != nil {
			_ = n.Teardown()
		}
		sessCancel()
		if err != nil {
			return err
		}
		return reqCtx.Err()
	}
	if err != nil {
		sessCancel()
		return err
	}

	initialMode := req.GetInitialMode()
	if initialMode == api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		initialMode = api.GatewayMode_GATEWAY_MODE_MESH
	}
	rt.attachNodeWithCancel(n, initialMode, sessCancel)
	return nil
}

// DetachMesh tears down the active meshSession safely after draining in-flight
// calls. Refused when mesh policy sets forbid_mesh_detach.
func (rt *GatewayRuntime) DetachMesh(_ context.Context) error {
	rt.attachMu.Lock()
	defer rt.attachMu.Unlock()

	if rt.closed {
		return ErrGatewayClosed
	}

	if eff := rt.EffectivePolicy(); eff.GetForbidMeshDetach() {
		return fmt.Errorf("%w: mesh detach is forbidden by mesh policy", ErrMeshAttachForbidden)
	}
	rt.meshMu.Lock()
	old := rt.mesh
	rt.mesh = nil
	rt.meshMu.Unlock()

	rt.gateway.UpdateEffectivePolicy(api.EffectiveGatewayPolicy(rt.getManagedPolicy(), nil))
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
	if ms.node != nil {
		ms.node.SetOnGatewayPolicyChange(nil)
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
			logger.Warnw("[Gateway] Mesh teardown error", "error", err)
		}
	}
}

// Close drains and tears down the mesh session and flushes usage telemetry.
func (rt *GatewayRuntime) Close(ctx context.Context) error {
	if ctrl := rt.getACPController(); ctrl != nil {
		_ = ctrl.Close()
	}
	rt.attachMu.Lock()
	rt.closed = true
	rt.meshMu.Lock()
	old := rt.mesh
	rt.mesh = nil
	rt.meshMu.Unlock()
	rt.attachMu.Unlock()
	if old != nil {
		rt.drainAndTeardown(old)
	}
	rt.teardownWG.Wait()
	if rt.forwardTransport != nil {
		rt.forwardTransport.CloseIdleConnections()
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
			if pid, err := peer.Decode(providers[0].peerID); err == nil {
				ownedBy = pid.String()
			} else {
				logger.Warnw("Gateway Skipped Invalid Mesh Model Owner PeerID", "model", id, "peer_id", providers[0].peerID, "error", err.Error())
			}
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
	identity := ms.node.GetOutboundRequestIdentity(reqCtx)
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
			svc, ok := ms.node.services.Get(p.service)
			if !ok || svc.Handler() == nil {
				logger.Warnw("Gateway Skipped Unavailable Local Mesh Inference Service", "service", p.service, "model", model)
				continue
			}
			localPID := ""
			if ms.node.Host != nil {
				localPID = ms.node.Host.ID().String()
			}
			out = append(out, llmgateway.MeshTarget{
				ServiceName: p.service,
				BaseURL:     "http://local-mesh",
				Labels:      ms.node.attestedLabels(),
				Client: &http.Client{
					Transport: &localHandlerRoundTripper{
						rt:            rt,
						serviceName:   p.service,
						peerID:        localPID,
						callerBiscuit: callerBiscuit,
					},
					CheckRedirect: func(*http.Request, []*http.Request) error {
						return http.ErrUseLastResponse
					},
				},
			})
			continue
		}

		// Canonicalize PeerID at the boundary before verification, addressing, or logging.
		pid, decErr := peer.Decode(p.peerID)
		if decErr != nil {
			logger.Warnw("Gateway Skipped Invalid Mesh PeerID", "peer_id", p.peerID, "service", p.service, "error", decErr.Error())
			continue
		}
		canonical := pid.String()

		// Remote mesh peer: fail-closed attested Biscuit + label verification BEFORE sending prompt data.
		if err := ms.facade.verifyPeerLabels(ctx, canonical, p.service, requiredLabels); err != nil {
			logger.Warnw("[Gateway] Mesh peer failed label/biscuit verification", "peer_id", canonical, "service", p.service, "error", err)
			continue
		}
		out = append(out, llmgateway.MeshTarget{
			PeerID:      canonical,
			ServiceName: p.service,
			BaseURL:     fmt.Sprintf("libp2p://%s/%s/%s", canonical, api.ServiceTypeStringInference, p.service),
			Labels:      p.labels,
			Client: &http.Client{
				Transport: &meshPeerRoundTripper{
					rt:            rt,
					pid:           pid,
					serviceName:   p.service,
					callerBiscuit: callerBiscuit,
					biscuit:       identity,
				},
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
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

func (rt *GatewayRuntime) BorderCredentials(_ context.Context, destination, audience string) (*auth.Credentials, error) {
	if !rt.IsAttached() {
		return nil, errors.New("mesh is not attached for border_jwt credentials")
	}
	tp := &borderJWTTokenProvider{rt: rt, destination: destination, audience: audience}
	return auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: tp}), nil
}

type borderJWTTokenProvider struct {
	rt          *GatewayRuntime
	destination string
	audience    string
}

func (b *borderJWTTokenProvider) Token(ctx context.Context) (*auth.Token, error) {
	ms := b.rt.acquireMesh()
	if ms == nil || ms.node == nil {
		if ms != nil {
			b.rt.releaseMesh(ms)
		}
		return nil, errors.New("mesh is not attached for border_jwt credentials")
	}
	defer b.rt.releaseMesh(ms)
	if ms.node.IsRestoreFrozen() {
		return nil, ErrRestoreGateFrozen
	}

	es := findFederatedEgressService(ms.node, b.destination)
	if es == nil {
		return nil, fmt.Errorf("border_jwt for %q requires an assigned egress://%s destination configured with an oidc_federation credential broker", b.destination, b.destination)
	}

	destName := es.info.GetName()
	target := api.EgressServicePrefix + destName
	flowRoles, _ := ms.node.GetServiceFlowMetadata(target)
	for _, r := range es.info.GetFlowRoles() {
		if r != api.FlowRole_FLOW_ROLE_UNSPECIFIED && !slices.Contains(flowRoles, r) {
			flowRoles = append(flowRoles, r)
		}
	}
	flowRoles = defaultEgressFlowRoles(flowRoles)
	allowedScopes := []string{target, destName}
	if localPID, pErr := ms.node.localPeerID(); pErr == nil && localPID != "" {
		allowedScopes = append([]string{target + "@" + localPID.String()}, allowedScopes...)
	}
	payloadDigest, consumedNonces := declassifiedPayloadFromContext(ctx)

	biscuit, domainID, hasLocalDomain, idErr := ms.node.outboundBiscuitForTarget(ctx, target, flowRoles, allowedScopes, payloadDigest)
	if idErr != nil {
		if errors.Is(idErr, identity.ErrNotABiscuit) {
			biscuit = ms.node.GetRequestIdentity(ctx)
		} else {
			return nil, fmt.Errorf("border_jwt for %q blocked: %w", destName, idErr)
		}
	}
	if len(biscuit) == 0 {
		return nil, errors.New("missing mesh identity for border JWT minting")
	}

	// Enforce monotonic enclave taint floor and chronological TAR/declassify
	// chain BEFORE consulting the cloud credential broker cache so a tainted
	// domain or replayed tp_declassify Biscuit can never obtain a cached cloud
	// access token.
	if ms.node.hasTrustedControlPlaneKeys() {
		claims, vErr := ms.node.VerifyLocalBiscuit(biscuit)
		if vErr != nil {
			return nil, fmt.Errorf("border_jwt for %q blocked: %w", destName, vErr)
		}
		var enclaveFloor *identity.TaintFloor
		if hasLocalDomain {
			enclaveFloor = ms.node.taintCtrl.Floor(domainID)
		}
		if enclaveFloor != nil || (claims.Parsed != nil && (len(claims.Parsed.TaskRules) > 0 || len(claims.Parsed.ThirdPartyBlocks) > 0)) {
			authz, aErr := claims.NewAuthorizer(ms.node.BiscuitTimeout)
			if aErr != nil {
				return nil, fmt.Errorf("border_jwt for %q authorizer: %w", destName, aErr)
			}
			evalRes, tErr := identity.EvaluateTaskAndTaintChain(claims.Parsed, identity.TaintEvaluationRequest{
				TaskRequest: api.TaskRequestContext{
					ServiceType: api.ServiceTypeStringEgress,
					ServiceName: destName,
				},
				DestinationOnly:       true,
				TargetFlowRoles:       flowRoles,
				TargetScope:           target,
				AllowedTargetScopes:   allowedScopes,
				PayloadSHA256:         payloadDigest,
				EnclaveFloor:          enclaveFloor,
				DeclassifyNonceCache:  ms.node.getDeclassifyNonceCache(),
				PreCheckOnly:          true,
				AllowedConsumedNonces: consumedNonces,
				Authorizer:            authz,
				Now:                   time.Now(),
			})
			if tErr != nil {
				return nil, fmt.Errorf("border_jwt for %q blocked: %w", destName, tErr)
			}
			if hasLocalDomain && len(flowRoles) > 0 && (evalRes == nil || !evalRes.UsedDeclassify) {
				if cErr := ms.node.taintCtrl.CheckOutboundFlow(domainID, flowRoles); cErr != nil {
					return nil, fmt.Errorf("border_jwt for %q blocked: %w", destName, cErr)
				}
			}
		} else if hasLocalDomain && len(flowRoles) > 0 {
			if cErr := ms.node.taintCtrl.CheckOutboundFlow(domainID, flowRoles); cErr != nil {
				return nil, fmt.Errorf("border_jwt for %q blocked: %w", destName, cErr)
			}
		}
	} else if hasLocalDomain && len(flowRoles) > 0 {
		if cErr := ms.node.taintCtrl.CheckOutboundFlow(domainID, flowRoles); cErr != nil {
			return nil, fmt.Errorf("border_jwt for %q blocked: %w", destName, cErr)
		}
	}

	callCtx := WithCallerBiscuit(ctx, biscuit)
	tok, exp, _, err := es.exchangeToken(callCtx)
	if err != nil {
		return nil, err
	}
	if tok == "" {
		return nil, fmt.Errorf("egress credential broker for %q returned an empty access token", es.info.GetName())
	}
	return &auth.Token{Value: tok, Type: "Bearer", Expiry: exp}, nil
}

func findFederatedEgressService(node *AgentMeshNode, destination string) *EgressService {
	if node == nil || node.services == nil {
		return nil
	}
	dest := api.NormalizeMeshHost(destination)
	if dest == "" {
		return nil
	}
	candidates := []string{dest}
	if strings.HasSuffix(dest, "-aiplatform.googleapis.com") {
		candidates = append(candidates, "aiplatform.googleapis.com")
	}
	for _, cand := range candidates {
		svc, ok := node.services.GetTyped(api.ServiceType_SERVICE_TYPE_EGRESS, cand)
		if !ok {
			continue
		}
		es, ok := svc.(*EgressService)
		if !ok || es == nil || es.exchanger == nil || es.isStaticSecret {
			continue
		}
		if _, isAWS := es.exchanger.(*credprovider.AWSAssumeRoleExchanger); isAWS {
			continue
		}
		return es
	}
	return nil
}

type releaseOnCloseBody struct {
	io.ReadCloser
	once    sync.Once
	onClose func()
}

func newReleaseOnCloseBody(rc io.ReadCloser, onClose func()) io.ReadCloser {
	if rc == nil {
		if onClose != nil {
			onClose()
		}
		return http.NoBody
	}
	return &releaseOnCloseBody{ReadCloser: rc, onClose: onClose}
}

func (b *releaseOnCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(func() {
		if b.onClose != nil {
			b.onClose()
		}
	})
	return err
}

type meshPeerRoundTripper struct {
	rt            *GatewayRuntime
	pid           peer.ID
	serviceName   string
	callerBiscuit []byte
	biscuit       []byte
}

func (m *meshPeerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	ms := m.rt.acquireMesh()
	if ms == nil || ms.node == nil || ms.node.Host == nil || ms.transport == nil {
		if ms != nil {
			m.rt.releaseMesh(ms)
		}
		return nil, errors.New("mesh detached before remote inference request")
	}
	if ms.node.IsRestoreFrozen() {
		m.rt.releaseMesh(ms)
		return nil, ErrRestoreGateFrozen
	}
	if req.URL == nil || req.URL.Host != m.pid.String() {
		m.rt.releaseMesh(ms)
		host := ""
		if req.URL != nil {
			host = req.URL.Host
		}
		return nil, fmt.Errorf("refusing cross-peer request to %q (expected %s)", host, m.pid.String())
	}
	authCtx := req.Context()
	if len(m.callerBiscuit) > 0 {
		authCtx = WithCallerBiscuit(authCtx, m.callerBiscuit)
	}
	var domainID uint64
	hasLocalDomain := false
	if attr, ok := CallerAttributionFromContext(authCtx); ok && attr.TaintDomainID != 0 {
		domainID = attr.TaintDomainID
		hasLocalDomain = true
	}
	target := api.CanonicalServiceKey(api.InferenceServicePrefix + m.serviceName)
	var flowRoles []api.FlowRole
	var taintLabels []string
	if hasLocalDomain && m.serviceName != "" {
		var mErr error
		flowRoles, taintLabels, mErr = ms.node.ensureRemoteServiceFlowMetadata(authCtx, m.pid, api.ServiceTypeStringInference, target)
		if mErr != nil {
			m.rt.releaseMesh(ms)
			return nil, fmt.Errorf("remote mesh service %q flow metadata unavailable on %s: %w", m.serviceName, m.pid, mErr)
		}
	} else if m.serviceName != "" {
		flowRoles, taintLabels = ms.node.GetServiceFlowMetadataForPeer(m.pid, target)
	}
	allowedScopes := []string{target + "@" + m.pid.String(), target}
	wireBiscuit, targetDomainID, targetHasDomain, idErr := ms.node.outboundBiscuitForTarget(authCtx, target, flowRoles, allowedScopes, nil)
	if idErr != nil {
		m.rt.releaseMesh(ms)
		return nil, fmt.Errorf("remote mesh service %q blocked: %w", m.serviceName, idErr)
	}
	if len(wireBiscuit) == 0 {
		wireBiscuit = m.biscuit
	}
	if targetHasDomain {
		domainID = targetDomainID
		hasLocalDomain = true
	}

	// Enforce local chronological TAR / taint evaluation BEFORE opening a
	// remote stream even when hasLocalDomain == false (e.g. an already-tainted
	// Task Biscuit arriving over TCP/mTLS or on non-Linux hosts).
	if len(wireBiscuit) > 0 && ms.node.hasTrustedControlPlaneKeys() {
		claims, vErr := ms.node.VerifyLocalBiscuit(wireBiscuit)
		if vErr != nil {
			m.rt.releaseMesh(ms)
			return nil, fmt.Errorf("remote mesh service %q blocked: %w", m.serviceName, vErr)
		}
		hasTAROrTP := claims.Parsed != nil && (len(claims.Parsed.TaskRules) > 0 || len(claims.Parsed.ThirdPartyBlocks) > 0)
		if !hasLocalDomain && hasTAROrTP && m.serviceName != "" && len(flowRoles) == 0 {
			var mErr error
			flowRoles, taintLabels, mErr = ms.node.ensureRemoteServiceFlowMetadata(authCtx, m.pid, api.ServiceTypeStringInference, target)
			if mErr != nil {
				m.rt.releaseMesh(ms)
				return nil, fmt.Errorf("remote mesh service %q flow metadata unavailable on %s: %w", m.serviceName, m.pid, mErr)
			}
		}
		var enclaveFloor *identity.TaintFloor
		if hasLocalDomain {
			enclaveFloor = ms.node.taintCtrl.Floor(domainID)
		}
		if enclaveFloor != nil || hasTAROrTP {
			authz, aErr := claims.NewAuthorizer(ms.node.BiscuitTimeout)
			if aErr != nil {
				m.rt.releaseMesh(ms)
				return nil, fmt.Errorf("remote mesh service %q authorizer: %w", m.serviceName, aErr)
			}
			taskPath := req.URL.Path
			if m.serviceName != "" {
				prefix := "/" + api.ServiceTypeStringInference + "/" + m.serviceName
				if taskPath == prefix {
					taskPath = "/"
				} else if strings.HasPrefix(taskPath, prefix+"/") {
					taskPath = strings.TrimPrefix(taskPath, prefix)
				}
			}
			if _, tErr := identity.EvaluateTaskAndTaintChain(claims.Parsed, identity.TaintEvaluationRequest{
				TaskRequest: api.TaskRequestContext{
					ServiceType: api.ServiceTypeStringInference,
					ServiceName: m.serviceName,
					Method:      req.Method,
					Path:        taskPath,
				},
				TargetFlowRoles:      flowRoles,
				TargetScope:          target,
				AllowedTargetScopes:  allowedScopes,
				EnclaveFloor:         enclaveFloor,
				DeclassifyNonceCache: ms.node.getDeclassifyNonceCache(),
				PreCheckOnly:         true,
				Authorizer:           authz,
				Now:                  time.Now(),
			}); tErr != nil {
				m.rt.releaseMesh(ms)
				return nil, fmt.Errorf("remote mesh service %q blocked: %w", m.serviceName, tErr)
			}
		}
	}

	localPID, _ := ms.node.localPeerID()
	streamTags, tagErr := ms.node.streamTagsForBiscuit(wireBiscuit, m.pid)
	if tagErr != nil {
		if len(wireBiscuit) > 0 && ms.node.hasTrustedControlPlaneKeys() {
			m.rt.releaseMesh(ms)
			return nil, fmt.Errorf("remote mesh service %q blocked: %w", m.serviceName, tagErr)
		}
		var fallbackPeers []string
		if localPID != "" {
			fallbackPeers = append(fallbackPeers, localPID.String())
		}
		if m.pid != "" && !slices.Contains(fallbackPeers, m.pid.String()) {
			fallbackPeers = append(fallbackPeers, m.pid.String())
		}
		streamTags = tokenCacheTags{PeerIDs: fallbackPeers}
	}
	authStartedAt := time.Now()
	callCtx, callCancel := context.WithCancel(network.WithAllowLimitedConn(authCtx, "gateway-mesh-inference"))
	var unreg func()
	if hasLocalDomain && len(flowRoles) > 0 {
		var flowErr error
		unreg, flowErr = ms.node.taintCtrl.BeginOutboundFlow(domainID, flowRoles, &ms.node.activeStreams, streamTags, callCancel)
		if flowErr != nil {
			callCancel()
			m.rt.releaseMesh(ms)
			return nil, fmt.Errorf("remote mesh service %q blocked by taint barrier: %w", m.serviceName, flowErr)
		}
	} else {
		unreg = ms.node.activeStreams.Register(streamTags, callCancel)
	}
	cleanup := func() {
		unreg()
		callCancel()
		m.rt.releaseMesh(ms)
	}
	if ms.node.IsRestoreFrozen() || ms.node.isTokenCacheTagsRevoked(streamTags, authStartedAt, time.Now()) {
		cleanup()
		return nil, fmt.Errorf("remote mesh service %q blocked: credential revoked or restore gate frozen", m.serviceName)
	}
	callCtx = withOutboundFlowMeta(callCtx, outboundFlowMeta{
		node:           ms.node,
		domainID:       domainID,
		hasLocalDomain: hasLocalDomain,
		flowRoles:      flowRoles,
		taintLabels:    taintLabels,
		tags:           streamTags,
	})
	if cond := ms.node.Host.Network().Connectedness(m.pid); cond != network.Connected && cond != network.Limited {
		ms.node.preparePeerAddrs(callCtx, m.pid)
	}
	cloned := req.Clone(callCtx)
	if hasLocalDomain && len(flowRoles) > 0 && cloned.Body != nil && cloned.Body != http.NoBody {
		cloned.Body = &taintGuardedReadCloser{
			ReadCloser: cloned.Body,
			ctrl:       &ms.node.taintCtrl,
			domainID:   domainID,
			flowRoles:  flowRoles,
		}
	}
	cloned.Header.Set(api.HeaderMeshBiscuit, base64.StdEncoding.EncodeToString(wireBiscuit))
	cloned.Header.Del("Authorization")
	cloned.Header.Del("Accept-Encoding")
	resp, err := ms.transport.RoundTrip(cloned)
	if err != nil {
		cleanup()
		return nil, err
	}
	// Note: ms.transport wraps taintGuardedHost -> taintGuardedStream, whose
	// Read already executed OnInboundDataBeforeDelivery synchronously before
	// returning byte 0 of resp headers from RoundTrip.
	resp.Body = newReleaseOnCloseBody(resp.Body, cleanup)
	return resp, nil
}

type localHandlerRoundTripper struct {
	rt            *GatewayRuntime
	serviceName   string
	peerID        string
	callerBiscuit []byte
}

func (l *localHandlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	ms := l.rt.acquireMesh()
	if ms == nil || ms.node == nil || ms.node.services == nil {
		if ms != nil {
			l.rt.releaseMesh(ms)
		}
		return nil, errors.New("mesh detached before local inference call")
	}
	if ms.node.IsRestoreFrozen() {
		l.rt.releaseMesh(ms)
		return nil, ErrRestoreGateFrozen
	}
	if ms.facade == nil || ms.facade.authorizeLocal == nil {
		l.rt.releaseMesh(ms)
		return nil, fmt.Errorf("local mesh service %q authorization unavailable", l.serviceName)
	}
	authCtx := req.Context()
	if len(l.callerBiscuit) > 0 {
		authCtx = WithCallerBiscuit(authCtx, l.callerBiscuit)
	}
	authStartedAt := time.Now()
	if err := ms.facade.authorizeLocal(authCtx, l.serviceName, req.Method, req.URL.Path); err != nil {
		l.rt.releaseMesh(ms)
		return nil, fmt.Errorf("local mesh service %q unauthorized for %s %s: %w", l.serviceName, req.Method, req.URL.Path, err)
	}
	svc, ok := ms.node.services.Get(l.serviceName)
	if !ok || svc.Handler() == nil {
		l.rt.releaseMesh(ms)
		return nil, fmt.Errorf("local mesh service %q is no longer available", l.serviceName)
	}
	var flowRoles []api.FlowRole
	var taintLabels []string
	if svc.Info() != nil {
		target := api.CanonicalServiceKey(api.InferenceServicePrefix + l.serviceName)
		flowRoles, taintLabels = ms.node.GetServiceFlowMetadata(target)
		for _, role := range svc.Info().GetFlowRoles() {
			if role != api.FlowRole_FLOW_ROLE_UNSPECIFIED && !slices.Contains(flowRoles, role) {
				flowRoles = append(flowRoles, role)
			}
		}
		for _, lbl := range svc.Info().GetTaintLabels() {
			if lbl != "" && !slices.Contains(taintLabels, lbl) {
				taintLabels = append(taintLabels, lbl)
			}
		}
	}
	var domainID uint64
	hasLocalDomain := false
	if attr, ok := CallerAttributionFromContext(authCtx); ok && attr.TaintDomainID != 0 {
		domainID = attr.TaintDomainID
		hasLocalDomain = true
	}
	tok := l.callerBiscuit
	if len(tok) == 0 {
		tok = ms.node.GetOutboundRequestIdentity(authCtx)
	}
	localPID, _ := ms.node.localPeerID()
	streamTags, tagErr := ms.node.streamTagsForBiscuit(tok, localPID)
	if tagErr != nil {
		if len(tok) > 0 && ms.node.hasTrustedControlPlaneKeys() {
			l.rt.releaseMesh(ms)
			return nil, fmt.Errorf("local mesh service %q blocked: %w", l.serviceName, tagErr)
		}
		if localPID != "" {
			streamTags = tokenCacheTags{PeerIDs: []string{localPID.String()}}
		}
	}
	callCtx, callCancel := context.WithCancel(authCtx)
	var unreg func()
	if hasLocalDomain && len(flowRoles) > 0 {
		var flowErr error
		unreg, flowErr = ms.node.taintCtrl.BeginOutboundFlow(domainID, flowRoles, &ms.node.activeStreams, streamTags, callCancel)
		if flowErr != nil {
			callCancel()
			l.rt.releaseMesh(ms)
			return nil, fmt.Errorf("local mesh service %q blocked by taint barrier: %w", l.serviceName, flowErr)
		}
	} else {
		unreg = ms.node.activeStreams.Register(streamTags, callCancel)
	}
	cleanup := func() {
		unreg()
		callCancel()
		l.rt.releaseMesh(ms)
	}
	if ms.node.IsRestoreFrozen() || ms.node.isTokenCacheTagsRevoked(streamTags, authStartedAt, time.Now()) {
		cleanup()
		return nil, fmt.Errorf("local mesh service %q blocked: credential revoked or restore gate frozen", l.serviceName)
	}
	callCtx = withOutboundFlowMeta(callCtx, outboundFlowMeta{
		node:           ms.node,
		domainID:       domainID,
		hasLocalDomain: hasLocalDomain,
		flowRoles:      flowRoles,
		taintLabels:    taintLabels,
		tags:           streamTags,
	})
	handler := svc.Handler()
	if hasLocalDomain && hasTaintTriggerRole(flowRoles) {
		baseHandler := handler
		handler = http.HandlerFunc(func(hw http.ResponseWriter, hr *http.Request) {
			bw := &taintBarrierResponseWriter{
				w:         hw,
				ctrl:      &ms.node.taintCtrl,
				streams:   &ms.node.activeStreams,
				opts:      ms.node.inboundVerifyOptions(),
				domainID:  domainID,
				srcRoles:  flowRoles,
				srcLabels: taintLabels,
			}
			baseHandler.ServeHTTP(bw, hr)
			bw.EnsureBarrierAfterHandler()
		})
	}
	callReq := req.WithContext(callCtx)
	if hasLocalDomain && len(flowRoles) > 0 && callReq.Body != nil && callReq.Body != http.NoBody {
		callReq.Body = &taintGuardedReadCloser{
			ReadCloser: callReq.Body,
			ctrl:       &ms.node.taintCtrl,
			domainID:   domainID,
			flowRoles:  flowRoles,
		}
	}
	return runLocalHandlerRoundTrip(callReq, handler, l.peerID, cleanup)
}

func runLocalHandlerRoundTrip(req *http.Request, handler http.Handler, peerID string, onClose func()) (*http.Response, error) {
	pr, pw := newPipeResponseWriter()
	cloned := req.Clone(req.Context())
	cloned.RemoteAddr = "127.0.0.1:0"
	if peerID != "" {
		cloned.Header.Set(api.HeaderPeerID, peerID)
	}
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					pw.abort(http.ErrAbortHandler)
					return
				}
				pw.abort(fmt.Errorf("local mesh handler panic: %v", rec))
				return
			}
			pw.finish()
		}()
		handler.ServeHTTP(pw, cloned)
	}()
	resp, err := pr.response(req.Context())
	if err != nil {
		_ = pr.bodyR.Close()
		if onClose != nil {
			onClose()
		}
		return nil, err
	}
	resp.Body = newReleaseOnCloseBody(resp.Body, onClose)
	return resp, nil
}

// --- Ephemeral Capability-Scoped Wrap Sessions ---

func (rt *GatewayRuntime) workspaceRuleForCWD(cwd string, mp *api.ManagedPolicy) (rule api.WorkspaceRule, wsMode api.GatewayMode, managed bool) {
	if mp != nil {
		if r, ok := api.MatchWorkspaceRule(cwd, rt.homeDir, mp.Workspaces); ok {
			if m, err := api.ParseGatewayMode(r.Mode); err == nil {
				return r, m, true
			}
		}
	}
	if rt.nodeConfig != nil {
		if r, ok := api.MatchWorkspaceRule(cwd, rt.homeDir, rt.nodeConfig.Workspaces); ok {
			if m, err := api.ParseGatewayMode(r.Mode); err == nil {
				return r, m, false
			}
		}
	}
	return api.WorkspaceRule{}, api.GatewayMode_GATEWAY_MODE_UNSPECIFIED, false
}

func (rt *GatewayRuntime) verifyWorkspaceMeshBinding(cwd string, rule api.WorkspaceRule, effMode api.GatewayMode) error {
	expectedMesh := strings.TrimSpace(rule.Mesh)
	if expectedMesh == "" || effMode == api.GatewayMode_GATEWAY_MODE_OFFLINE {
		return nil
	}
	if !rt.IsAttached() {
		return fmt.Errorf("workspace %q requires mesh %q, but no mesh is attached", cwd, expectedMesh)
	}
	actualCP := rt.ControlPlaneURL()
	if !api.MeshHostMatches(actualCP, expectedMesh) {
		return fmt.Errorf("workspace %q requires mesh %q (currently attached to %q)", cwd, expectedMesh, actualCP)
	}
	return nil
}

// SetACPController installs an optional decoupled ACP operator controller
// (wired by cmd/agentmesh-node) and notifies it immediately if a mesh node is
// already attached.
func (rt *GatewayRuntime) SetACPController(ctrl ACPController) {
	rt.acpCtrlMu.Lock()
	rt.acpCtrl = ctrl
	rt.acpCtrlMu.Unlock()
	if ctrl != nil {
		if ms := rt.acquireMesh(); ms != nil {
			if ms.node != nil {
				ctrl.AttachToNode(ms.node)
			}
			rt.releaseMesh(ms)
		}
	}
}

func (rt *GatewayRuntime) getACPController() ACPController {
	rt.acpCtrlMu.RLock()
	ctrl := rt.acpCtrl
	rt.acpCtrlMu.RUnlock()
	return ctrl
}

// BeginWrapSpawn gates operator.sock requests during the brief window between
// child cmd.Start() and BindWrapSessionPID() so a newly spawned child process
// cannot race operator.sock before its PID is bound.
func (rt *GatewayRuntime) BeginWrapSpawn() func() {
	rt.sessMu.Lock()
	rt.spawnInFlight++
	rt.sessMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			rt.sessMu.Lock()
			if rt.spawnInFlight > 0 {
				rt.spawnInFlight--
			}
			rt.sessMu.Unlock()
		})
	}
}

func (rt *GatewayRuntime) hasSpawnInFlight() bool {
	rt.sessMu.RLock()
	v := rt.spawnInFlight > 0
	rt.sessMu.RUnlock()
	return v
}

// GatewayBaseURL returns the bound local HTTP/HTTPS gateway URL (empty if unbound).
func (rt *GatewayRuntime) GatewayBaseURL() string {
	if rt.BoundHTTPAddr == "" {
		return ""
	}
	scheme := "http"
	if rt.BoundTLS {
		scheme = "https"
	}
	return scheme + "://" + dialableLocalAddr(rt.BoundHTTPAddr)
}

// DataDir returns the runtime's local state directory.
func (rt *GatewayRuntime) DataDir() string { return rt.dataDir }

// HomeDir returns the runtime's resolved user home directory.
func (rt *GatewayRuntime) HomeDir() string { return rt.homeDir }

// NodeConfig returns the loaded static node configuration (may be nil).
func (rt *GatewayRuntime) NodeConfig() *NodeConfigComplete { return rt.nodeConfig }

// GatewayMode returns the daemon's current default gateway trust-zone mode.
func (rt *GatewayRuntime) GatewayMode() api.GatewayMode { return rt.gateway.Mode() }

// ActiveNode acquires a lease on the currently attached mesh node (if any).
// Callers must invoke the returned release callback when finished.
func (rt *GatewayRuntime) ActiveNode() (*AgentMeshNode, func()) {
	ms := rt.acquireMesh()
	if ms == nil {
		return nil, func() {}
	}
	return ms.node, func() { rt.releaseMesh(ms) }
}

// ControlPlaneURL returns the persisted control-plane URL from the attached
// node or local store (empty if unjoined).
func (rt *GatewayRuntime) ControlPlaneURL() string {
	if ms := rt.acquireMesh(); ms != nil {
		var u string
		if ms.node != nil && ms.node.Store != nil {
			u, _ = ms.node.Store.LoadControlPlaneURL()
		}
		rt.releaseMesh(ms)
		if u != "" {
			return u
		}
	}
	if rt.store != nil {
		u, _ := rt.store.LoadControlPlaneURL()
		return u
	}
	return ""
}

// WrapSessionRoute returns the current effective mode and pinned provider/model
// for a live wrap session.
func (rt *GatewayRuntime) WrapSessionRoute(wrapSessionID string) (api.GatewayMode, string, string, bool) {
	rt.sessMu.RLock()
	defer rt.sessMu.RUnlock()
	ws, ok := rt.sessions[wrapSessionID]
	if !ok {
		return api.GatewayMode_GATEWAY_MODE_UNSPECIFIED, "", "", false
	}
	return ws.mode, ws.pinnedProvider, ws.pinnedModel, true
}

// QueryUsage queries local gateway usage statistics scoped to the active trust zone.
func (rt *GatewayRuntime) QueryUsage(ctx context.Context, window string) (*api.GatewayStatsResponse, error) {
	if rt.ledger == nil {
		return &api.GatewayStatsResponse{}, nil
	}
	dur := 24 * time.Hour
	if raw := strings.TrimSpace(window); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
			dur = parsed
		}
	}
	now := time.Now().UTC()
	effMode := rt.EffectiveModeForCaller(api.GatewayMode_GATEWAY_MODE_UNSPECIFIED)
	filter := usage.QueryFilter{
		Start:   now.Add(-dur),
		End:     now,
		GroupBy: "provider",
	}
	switch effMode {
	case api.GatewayMode_GATEWAY_MODE_PUBLIC:
		filter.TrustZone = api.TrustZonePublic
	case api.GatewayMode_GATEWAY_MODE_MESH:
		filter.TrustZone = api.TrustZonePrivate
	case api.GatewayMode_GATEWAY_MODE_OFFLINE:
		filter.TrustZone = api.TrustZoneOnDevice
	}
	return rt.ledger.QueryStats(ctx, filter)
}

// CreateWrapSession resolves workspace/policy mode and mints capability-scoped
// tokens (amw_llm_ for LLM routes, optional amw_proxy_ for CONNECT/HTTP proxy).
// Plaintext tokens are returned once; only SHA-256 hashes are stored in RAM.
func (rt *GatewayRuntime) CreateWrapSession(req *api.CreateWrapSessionRequest) (*api.CreateWrapSessionResponse, error) {
	return rt.CreateWrapSessionWithWrapperPID(req, 0)
}

// CreateWrapSessionWithWrapperPID mints a wrap session and records the caller's
// wrapper/subreaper PID so strict descendants of that wrapper are blocked on
// operator.sock and agentmesh.sock from process creation (closing the window
// before BindWrapSessionPID and catching Linux PR_SET_CHILD_SUBREAPER reparents)
// while keeping the wrapper process itself authorized.
func (rt *GatewayRuntime) CreateWrapSessionWithWrapperPID(req *api.CreateWrapSessionRequest, wrapperPID int) (*api.CreateWrapSessionResponse, error) {
	effPolicy := rt.EffectivePolicy()
	mp := rt.getManagedPolicy()

	// Resolve workspace rules: root-owned managed OS rules take precedence over
	// user config rules and cannot be loosened with --force.
	wsRule, wsMode, managedWorkspace := rt.workspaceRuleForCWD(req.GetCwd(), mp)

	effMode := rt.gateway.Mode()
	if wsMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		effMode = wsMode
	}
	if req.GetMode() != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if managedWorkspace && !api.ModeAllowedByLock(req.GetMode(), wsMode) {
			return nil, fmt.Errorf("workspace %q is locked to %s by OS managed policy and cannot be overridden to %s",
				req.GetCwd(), api.GatewayModeString(wsMode), api.GatewayModeString(req.GetMode()))
		}
		// User workspace private/offline guardrail: reject loosening unless --force is set.
		if (wsMode == api.GatewayMode_GATEWAY_MODE_MESH || wsMode == api.GatewayMode_GATEWAY_MODE_OFFLINE) &&
			!api.ModeAllowedByLock(req.GetMode(), wsMode) &&
			!req.GetAllowPublicOverride() {
			return nil, fmt.Errorf("workspace %q is configured as %s; pass --force to override to %s",
				req.GetCwd(), strings.ToUpper(api.GatewayModeString(wsMode)), api.GatewayModeString(req.GetMode()))
		}
		effMode = req.GetMode()
	}

	// Hard mesh/managed policy lock ceiling always wins.
	if locked := effPolicy.GetLockedMode(); locked != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if !api.ModeAllowedByLock(effMode, locked) {
			return nil, fmt.Errorf("mode %q is forbidden by mesh policy (locked to %s)",
				api.GatewayModeString(effMode), api.GatewayModeString(locked))
		}
	}
	if mp != nil && !api.ModeAllowedByManagedModes(effMode, mp.AllowedModes) {
		return nil, fmt.Errorf("mode %q is forbidden by OS managed policy allowed_modes",
			api.GatewayModeString(effMode))
	}
	if err := rt.verifyWorkspaceMeshBinding(req.GetCwd(), wsRule, effMode); err != nil {
		return nil, err
	}

	pinnedProv := strings.TrimSpace(req.GetPinnedProvider())
	pinnedModel := strings.TrimSpace(req.GetPinnedModel())
	if pinnedProv != "" {
		if err := rt.gateway.ValidateProviderPin(pinnedProv, effMode); err != nil {
			return nil, err
		}
	}

	ttl := defaultWrapTTL
	now := time.Now().UTC()
	if maxTTL := effPolicy.GetMaxSessionTtl(); maxTTL != nil && maxTTL.IsValid() && maxTTL.AsDuration() > 0 && maxTTL.AsDuration() < ttl {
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

	ws := &wrapSession{
		id:                sessID,
		client:            strings.TrimSpace(req.GetClient()),
		cwd:               strings.TrimSpace(req.GetCwd()),
		pid:               int(req.GetPid()),
		wrapperPID:        wrapperPID,
		mode:              effMode,
		pinnedProvider:    pinnedProv,
		pinnedModel:       pinnedModel,
		llmTokenHash:      llmHash,
		proxyTokenHash:    proxyHash,
		hasProxyToken:     req.GetEnableProxy(),
		restrictRemoteMCP: req.GetRestrictRemoteMcp(),
		createdAt:         now,
		expiresAt:         now.Add(ttl),
	}

	rt.sessMu.Lock()
	evicted := rt.purgeExpiredSessionsLocked(now)
	rt.sessions[sessID] = ws
	rt.llmTokens[llmHash] = ws
	if ws.hasProxyToken {
		rt.proxyTokens[proxyHash] = ws
	}
	if ws.pid > 0 {
		rt.wrappedPIDs[ws.pid]++
	}
	if ws.wrapperPID > 0 {
		rt.wrapperPIDs[ws.wrapperPID]++
	}
	rt.sessMu.Unlock()

	for _, id := range evicted {
		rt.gateway.EvictSession(id)
	}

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

func (rt *GatewayRuntime) purgeExpiredSessionsLocked(now time.Time) []string {
	var evicted []string
	for id, ws := range rt.sessions {
		if now.After(ws.expiresAt) {
			delete(rt.sessions, id)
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
			if ws.wrapperPID > 0 {
				if rt.wrapperPIDs[ws.wrapperPID] <= 1 {
					delete(rt.wrapperPIDs, ws.wrapperPID)
				} else {
					rt.wrapperPIDs[ws.wrapperPID]--
				}
			}
			evicted = append(evicted, id)
		}
	}
	return evicted
}

// BindWrapSessionPID associates a launched child PID with an existing wrap
// session so operator.sock rejects requests from the wrapped process and its
// descendants while allowing the wrapper itself to read exit stats.
func (rt *GatewayRuntime) BindWrapSessionPID(sessionID string, pid int) error {
	if sessionID == "" || pid <= 0 {
		return fmt.Errorf("session_id and positive pid are required")
	}
	now := time.Now().UTC()
	rt.sessMu.Lock()
	evicted := rt.purgeExpiredSessionsLocked(now)
	ws, ok := rt.sessions[sessionID]
	if !ok {
		rt.sessMu.Unlock()
		for _, id := range evicted {
			rt.gateway.EvictSession(id)
		}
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
	rt.sessMu.Unlock()
	for _, id := range evicted {
		rt.gateway.EvictSession(id)
	}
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
		if ws.wrapperPID > 0 {
			if rt.wrapperPIDs[ws.wrapperPID] <= 1 {
				delete(rt.wrapperPIDs, ws.wrapperPID)
			} else {
				rt.wrapperPIDs[ws.wrapperPID]--
			}
		}
	}
	rt.sessMu.Unlock()
	if ok {
		rt.gateway.EvictSession(sessionID)
		logger.Infow("Wrap Session Revoked", "session_id", sessionID)
	}
}

func (rt *GatewayRuntime) lookupLLMToken(raw string) (wrapSessionSnapshot, bool) {
	if !strings.HasPrefix(raw, wrapTokenPrefixLLM) {
		return wrapSessionSnapshot{}, false
	}
	h := sha256.Sum256([]byte(raw))
	now := time.Now().UTC()
	rt.sessMu.Lock()
	ws, ok := rt.llmTokens[h]
	if !ok {
		rt.sessMu.Unlock()
		return wrapSessionSnapshot{}, false
	}
	if now.After(ws.expiresAt) {
		expiredID := ws.id
		rt.sessMu.Unlock()
		rt.RevokeWrapSession(expiredID)
		return wrapSessionSnapshot{}, false
	}
	snap := wrapSessionSnapshot{
		id:                ws.id,
		client:            ws.client,
		mode:              ws.mode,
		pinnedProvider:    ws.pinnedProvider,
		pinnedModel:       ws.pinnedModel,
		restrictRemoteMCP: ws.restrictRemoteMCP,
	}
	rt.sessMu.Unlock()
	return snap, true
}

func (rt *GatewayRuntime) lookupProxyToken(raw string) (wrapSessionSnapshot, bool) {
	if !strings.HasPrefix(raw, wrapTokenPrefixProxy) {
		return wrapSessionSnapshot{}, false
	}
	h := sha256.Sum256([]byte(raw))
	now := time.Now().UTC()
	rt.sessMu.Lock()
	ws, ok := rt.proxyTokens[h]
	if !ok {
		rt.sessMu.Unlock()
		return wrapSessionSnapshot{}, false
	}
	if now.After(ws.expiresAt) {
		expiredID := ws.id
		rt.sessMu.Unlock()
		rt.RevokeWrapSession(expiredID)
		return wrapSessionSnapshot{}, false
	}
	snap := wrapSessionSnapshot{
		id:                ws.id,
		client:            ws.client,
		mode:              ws.mode,
		pinnedProvider:    ws.pinnedProvider,
		pinnedModel:       ws.pinnedModel,
		restrictRemoteMCP: ws.restrictRemoteMCP,
	}
	rt.sessMu.Unlock()
	return snap, true
}

func (rt *GatewayRuntime) isWrappedAgentPID(pid int) bool {
	rt.sessMu.RLock()
	if len(rt.wrappedPIDs) == 0 && len(rt.wrapperPIDs) == 0 {
		rt.sessMu.RUnlock()
		return false
	}
	blocked := make(map[int]bool, len(rt.wrappedPIDs))
	for p := range rt.wrappedPIDs {
		blocked[p] = true
	}
	wrappers := make(map[int]bool, len(rt.wrapperPIDs))
	for p := range rt.wrapperPIDs {
		wrappers[p] = true
	}
	rt.sessMu.RUnlock()
	return isDescendantOfAny(pid, blocked, wrappers)
}

func (rt *GatewayRuntime) isWrappedAgentRequest(r *http.Request) bool {
	if !fromLocalSocket(r) {
		return false
	}
	rt.sessMu.RLock()
	spawnInFlight := rt.spawnInFlight > 0
	hasWrapped := spawnInFlight || len(rt.wrappedPIDs) > 0 || len(rt.wrapperPIDs) > 0
	rt.sessMu.RUnlock()
	if !hasWrapped {
		return false
	}
	if spawnInFlight {
		return true
	}
	creds, ok := r.Context().Value(operatorPeerContextKey{}).(operatorPeerCreds)
	if !ok || !creds.ok || creds.pid <= 0 {
		return true // fail closed when wrapped agents exist and peer PID is unavailable
	}
	return rt.isWrappedAgentPID(creds.pid)
}

// UpdateSessionRoute updates one active wrap session's mode or provider pin,
// enforcing mesh and managed policy lock ceilings.
func (rt *GatewayRuntime) UpdateSessionRoute(req *api.SetGatewayRouteRequest) error {
	mp := rt.getManagedPolicy()
	if req.GetMode() != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED && mp != nil {
		if !api.ModeAllowedByManagedModes(req.GetMode(), mp.AllowedModes) {
			return fmt.Errorf("mode %q is forbidden by OS managed policy allowed_modes",
				api.GatewayModeString(req.GetMode()))
		}
	}
	if req.GetSessionId() == "" {
		return rt.gateway.SetRoute(req)
	}
	effPolicy := rt.EffectivePolicy()
	if req.GetMode() != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if locked := effPolicy.GetLockedMode(); !api.ModeAllowedByLock(req.GetMode(), locked) {
			return fmt.Errorf("mode %q is forbidden by mesh policy (locked to %s)",
				api.GatewayModeString(req.GetMode()), api.GatewayModeString(locked))
		}
	}

	now := time.Now().UTC()
	rt.sessMu.Lock()
	evicted := rt.purgeExpiredSessionsLocked(now)
	ws, ok := rt.sessions[req.GetSessionId()]
	if !ok {
		rt.sessMu.Unlock()
		for _, id := range evicted {
			rt.gateway.EvictSession(id)
		}
		return fmt.Errorf("session %q not found", req.GetSessionId())
	}

	newMode := ws.mode
	if req.GetMode() != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		// Re-evaluate OS managed and user workspace trust-zone rules against ws.cwd
		// so a mid-session route switch (e.g. /mode public) can never escape a
		// mesh- or offline-locked repository.
		if wsRule, wsMode, managedWS := rt.workspaceRuleForCWD(ws.cwd, mp); wsMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
			if managedWS && !api.ModeAllowedByLock(req.GetMode(), wsMode) {
				rt.sessMu.Unlock()
				for _, id := range evicted {
					rt.gateway.EvictSession(id)
				}
				return fmt.Errorf("workspace %q is locked to %s by OS managed policy and cannot be overridden to %s",
					ws.cwd, api.GatewayModeString(wsMode), api.GatewayModeString(req.GetMode()))
			}
			if (wsMode == api.GatewayMode_GATEWAY_MODE_MESH || wsMode == api.GatewayMode_GATEWAY_MODE_OFFLINE) &&
				!api.ModeAllowedByLock(req.GetMode(), wsMode) {
				rt.sessMu.Unlock()
				for _, id := range evicted {
					rt.gateway.EvictSession(id)
				}
				return fmt.Errorf("workspace %q is locked to %s and cannot be loosened to %s",
					ws.cwd, api.GatewayModeString(wsMode), api.GatewayModeString(req.GetMode()))
			}
			if err := rt.verifyWorkspaceMeshBinding(ws.cwd, wsRule, req.GetMode()); err != nil {
				rt.sessMu.Unlock()
				for _, id := range evicted {
					rt.gateway.EvictSession(id)
				}
				return err
			}
		}
		newMode = req.GetMode()
	}
	prov := strings.TrimSpace(req.GetActiveProvider())
	if !req.GetClearOverride() && prov != "" {
		if err := rt.gateway.ValidateProviderPin(prov, newMode); err != nil {
			rt.sessMu.Unlock()
			for _, id := range evicted {
				rt.gateway.EvictSession(id)
			}
			return err
		}
	}

	ws.mode = newMode
	if req.GetClearOverride() {
		ws.pinnedProvider = ""
		ws.pinnedModel = ""
	} else if prov != "" {
		ws.pinnedProvider = prov
		ws.pinnedModel = strings.TrimSpace(req.GetActiveModel())
	} else if req.GetActiveModel() != "" {
		ws.pinnedModel = strings.TrimSpace(req.GetActiveModel())
	} else if ws.pinnedProvider != "" && rt.gateway.ValidateProviderPin(ws.pinnedProvider, newMode) != nil {
		ws.pinnedProvider = ""
		ws.pinnedModel = ""
	}
	rt.sessMu.Unlock()

	for _, id := range evicted {
		rt.gateway.EvictSession(id)
	}
	return nil
}

// Status builds a GatewayStatusResponse snapshot for CLI, statusline, and /ui.
func (rt *GatewayRuntime) Status(ctx context.Context) *api.GatewayStatusResponse {
	effPolicy := rt.EffectivePolicy()
	rt.gateway.UpdateEffectivePolicy(effPolicy)
	mode, pref, _, activeProv, activeModel, provs, meshCount := rt.gateway.StatusSnapshot(ctx)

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
	now := time.Now().UTC()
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
	mp := rt.getManagedPolicy()
	orgLocked := (effPolicy != nil && effPolicy.GetLockedMode() != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED) ||
		(mp != nil && len(mp.AllowedModes) > 0)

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
		UiUrl:             rt.uiBaseURL(),
	}
}

// ScopedStatus builds a trust-zone-scrubbed GatewayStatusResponse safe for
// untrusted agent surfaces (MCP get_gateway_status and /gateway/session-status).
func (rt *GatewayRuntime) ScopedStatus(ctx context.Context, effMode api.GatewayMode, sessionID, pinnedProv, pinnedModel string) *api.GatewayStatusResponse {
	st := rt.Status(ctx)
	allowPrivate := api.ModeAllowsTrustZone(effMode, api.TrustZonePrivate)

	// Never expose other wrap sessions' workspaces or operator UI URL on agent surfaces.
	st.Sessions = nil
	st.UiUrl = ""
	st.Mode = effMode

	if !allowPrivate {
		st.PeerId = ""
		st.ControlPlaneUrl = ""
		st.MeshAttached = false
		st.MeshConnected = false
		st.MeshModelCount = 0
		st.EffectivePolicy = nil
		st.LastServedBackend = ""
		st.LastServedModel = ""
		st.LastRemapped = false
		st.LastTranslated = false
	}

	if sessionID != "" {
		st.ActiveProvider = pinnedProv
		st.ActiveModel = pinnedModel
		// Scope LastServed* strictly to this session's recent events.
		st.LastServedBackend = ""
		st.LastServedModel = ""
		st.LastRemapped = false
		st.LastTranslated = false
		for _, ev := range rt.ledger.RecentEvents(100, "") {
			if ev.GetSessionId() == sessionID && api.ModeAllowsTrustZone(effMode, ev.GetTrustZone()) {
				st.LastServedBackend = ev.GetProvider()
				st.LastServedModel = ev.GetServedModel()
				if st.LastServedModel == "" {
					st.LastServedModel = ev.GetRequestedModel()
				}
				st.LastRemapped = ev.GetServedModel() != "" && ev.GetRequestedModel() != "" && ev.GetServedModel() != ev.GetRequestedModel()
				st.LastTranslated = ev.GetTranslated()
				break
			}
		}
	} else if !allowPrivate && st.ActiveProvider != "" {
		if rt.gateway.ValidateProviderPin(st.ActiveProvider, effMode) != nil {
			st.ActiveProvider = ""
			st.ActiveModel = ""
		}
	}

	filteredProvs := make([]*api.GatewayProviderStatus, 0, len(st.Providers))
	for _, p := range st.Providers {
		if api.ModeAllowsTrustZone(effMode, p.TrustZone) {
			filteredProvs = append(filteredProvs, p)
		}
	}
	st.Providers = filteredProvs
	return st
}

// EffectiveModeForCaller resolves the effective mode for a caller's session,
// clamped fail-closed against any active locked_mode.
func (rt *GatewayRuntime) EffectiveModeForCaller(sessionMode api.GatewayMode) api.GatewayMode {
	effMode := rt.gateway.Mode()
	if sessionMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		effMode = sessionMode
	}
	if locked := rt.EffectivePolicy().GetLockedMode(); locked != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if !api.ModeAllowedByLock(effMode, locked) {
			return locked
		}
	}
	return effMode
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		panic(fmt.Sprintf("crypto/rand failure: %v", err))
	}
	return hex.EncodeToString(b)
}

// --- per-runtime Prometheus state collector ---

type gatewayStateCollector struct {
	rt               *GatewayRuntime
	meshAttachedDesc *prometheus.Desc
	wrapSessionsDesc *prometheus.Desc
	wrappedPIDsDesc  *prometheus.Desc
	uiSessionsDesc   *prometheus.Desc
}

func newGatewayStateCollector(rt *GatewayRuntime) *gatewayStateCollector {
	return &gatewayStateCollector{
		rt: rt,
		meshAttachedDesc: prometheus.NewDesc(
			"agentmesh_gateway_mesh_attached",
			"Whether the local gateway runtime currently has an attached Agent Mesh session (1=attached, 0=detached).",
			nil, nil,
		),
		wrapSessionsDesc: prometheus.NewDesc(
			"agentmesh_gateway_wrap_sessions",
			"Current number of active capability-scoped wrap sessions.",
			nil, nil,
		),
		wrappedPIDsDesc: prometheus.NewDesc(
			"agentmesh_gateway_wrapped_pids",
			"Current number of tracked wrapped agent PIDs blocked from operator.sock.",
			nil, nil,
		),
		uiSessionsDesc: prometheus.NewDesc(
			"agentmesh_gateway_ui_sessions",
			"Current number of active operator UI sessions.",
			nil, nil,
		),
	}
}

func (c *gatewayStateCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.meshAttachedDesc
	ch <- c.wrapSessionsDesc
	ch <- c.wrappedPIDsDesc
	ch <- c.uiSessionsDesc
}

func (c *gatewayStateCollector) Collect(ch chan<- prometheus.Metric) {
	attached := 0.0
	if c.rt.IsAttached() {
		attached = 1.0
	}
	ch <- prometheus.MustNewConstMetric(c.meshAttachedDesc, prometheus.GaugeValue, attached)

	now := time.Now().UTC()
	c.rt.sessMu.RLock()
	activeSess := 0
	for _, ws := range c.rt.sessions {
		if !now.After(ws.expiresAt) {
			activeSess++
		}
	}
	pidCount := len(c.rt.wrappedPIDs)
	c.rt.sessMu.RUnlock()
	ch <- prometheus.MustNewConstMetric(c.wrapSessionsDesc, prometheus.GaugeValue, float64(activeSess))
	ch <- prometheus.MustNewConstMetric(c.wrappedPIDsDesc, prometheus.GaugeValue, float64(pidCount))

	c.rt.ensureUICaches()
	c.rt.uiCookies.PruneAt(now)
	uiCount := c.rt.uiCookies.Len()
	ch <- prometheus.MustNewConstMetric(c.uiSessionsDesc, prometheus.GaugeValue, float64(uiCount))
}

func (rt *GatewayRuntime) metricsGatherer() prometheus.Gatherer {
	rt.metricsOnce.Do(func() {
		rt.metricsRegistry = prometheus.NewRegistry()
		rt.metricsRegistry.MustRegister(newGatewayStateCollector(rt))
	})
	return rt.metricsRegistry
}

// --- streaming pipe ResponseWriter for in-process local mesh InferenceService calls ---

type pipeResponse struct {
	header     http.Header
	snapHeader http.Header
	statusCh   chan int
	errCh      chan error
	bodyR      *io.PipeReader
}

type pipeResponseWriter struct {
	resp        *pipeResponse
	bodyW       *io.PipeWriter
	wroteHeader bool
	closed      bool
	mu          sync.Mutex
}

func newPipeResponseWriter() (*pipeResponse, *pipeResponseWriter) {
	bodyR, bodyW := io.Pipe()
	pr := &pipeResponse{
		header:   make(http.Header),
		statusCh: make(chan int, 1),
		errCh:    make(chan error, 1),
		bodyR:    bodyR,
	}
	return pr, &pipeResponseWriter{resp: pr, bodyW: bodyW}
}

func (w *pipeResponseWriter) Header() http.Header { return w.resp.header }

func (w *pipeResponseWriter) WriteHeader(code int) {
	if isInterimStatus(code) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.wroteHeader || w.closed {
		return
	}
	w.wroteHeader = true
	w.resp.snapHeader = w.resp.header.Clone()
	w.resp.statusCh <- code
}

func (w *pipeResponseWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.bodyW.Write(p)
}

func (w *pipeResponseWriter) Flush() {}

func (w *pipeResponseWriter) abort(err error) {
	w.mu.Lock()
	alreadyWrote := w.wroteHeader
	alreadyClosed := w.closed
	w.closed = true
	w.mu.Unlock()
	if !alreadyWrote {
		select {
		case w.resp.errCh <- err:
		default:
		}
	}
	if !alreadyClosed {
		_ = w.bodyW.CloseWithError(err)
	}
}

func (w *pipeResponseWriter) finish() {
	w.WriteHeader(http.StatusOK)
	w.mu.Lock()
	alreadyClosed := w.closed
	w.closed = true
	w.mu.Unlock()
	if !alreadyClosed {
		_ = w.bodyW.Close()
	}
}

func (p *pipeResponse) response(ctx context.Context) (*http.Response, error) {
	select {
	case code := <-p.statusCh:
		hdr := p.snapHeader
		if hdr == nil {
			hdr = make(http.Header)
		}
		return &http.Response{
			StatusCode: code,
			Status:     fmt.Sprintf("%d %s", code, http.StatusText(code)),
			Header:     hdr,
			Body:       p.bodyR,
		}, nil
	case err := <-p.errCh:
		return nil, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// DefaultOperatorSocketPath resolves operator.sock inside dataDir cleanly.
func DefaultOperatorSocketPath(dataDir string) string {
	return filepath.Join(dataDir, DefaultOperatorSocketName)
}
