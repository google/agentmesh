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
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/acp"
	"github.com/google/agentmesh/internal/usage"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/proto"
)

// ACPService implements Service for native SERVICE_TYPE_ACP remote coding-agent
// supervision, serving both /mesh/acp/1.0.0 bidirectional protobuf streams and
// /libp2p-http HTTP+SSE fallback requests inside the mesh only.
type ACPService struct {
	info       *api.ServiceInfo
	supervisor *acp.Supervisor
	handler    http.Handler
}

var _ Service = (*ACPService)(nil)

// NewACPService wraps an initialized ACP Supervisor as a mesh Service.
func NewACPService(sup *acp.Supervisor, description string) *ACPService {
	if description == "" {
		description = "Agent Client Protocol (ACP) coding-agent supervisor"
	}
	return &ACPService{
		info: &api.ServiceInfo{
			Type:        api.ServiceType_SERVICE_TYPE_ACP,
			Name:        sup.ServiceName(),
			Description: description,
		},
		supervisor: sup,
		handler:    sup.Handler(),
	}
}

func (s *ACPService) Info() *api.ServiceInfo      { return s.info }
func (s *ACPService) Init(context.Context) error  { return nil }
func (s *ACPService) Handler() http.Handler       { return s.handler }
func (s *ACPService) Supervisor() *acp.Supervisor { return s.supervisor }

// ExternalIngressAllowed enforces redundant defense-in-depth refusing external
// HTTP ingress exposure for ACP services.
func (s *ACPService) ExternalIngressAllowed() bool { return false }

// Teardown is invoked by ServiceRegistry.TeardownAll() when a mesh node detaches
// or re-attaches; the supervisor's lifetime is owned by GatewayRuntime so live
// coding agents survive DetachMesh / HotAttach uninterrupted. Call Close() to
// terminate the supervisor and its child processes.
func (s *ACPService) Teardown() error { return nil }

// Close permanently shuts down the underlying ACP supervisor and its child processes.
func (s *ACPService) Close() error {
	if s.supervisor != nil {
		return s.supervisor.Close()
	}
	return nil
}

// HandleStream serves an authenticated /mesh/acp/1.0.0 libp2p stream.
func (s *ACPService) HandleStream(stream network.Stream, reqCtx RequestContext, checkRevoked func() error) {
	caller := acp.CallerIdentity{
		PeerID:       reqCtx.PeerID.String(),
		User:         reqCtx.User,
		Email:        reqCtx.Email,
		Roles:        slices.Clone(reqCtx.Roles),
		Claims:       reqCtx.Claims,
		ExpiresAt:    reqCtx.EffectiveExp,
		CheckRevoked: checkRevoked,
	}
	s.supervisor.HandleStream(context.Background(), stream, caller)
}

// RegisterServiceInstance registers a pre-built Service (such as an ACPService)
// into the node's service registry and announces it to the mesh directory.
func (n *AgentMeshNode) RegisterServiceInstance(ctx context.Context, svc Service) error {
	if n.services == nil {
		return fmt.Errorf("service registry not initialized")
	}
	return n.services.Register(ctx, svc)
}

// DialACPStream verifies targetPeer's identity and publish grant, opens a
// /mesh/acp/1.0.0 stream, completes the AuthFrame/AuthResponse handshake, and
// returns the authenticated bidirectional stream ready for ACPStreamClientFrame
// / ACPStreamServerFrame varint protobuf framing.
func (n *AgentMeshNode) DialACPStream(ctx context.Context, targetPeer peer.ID, targetService string, requiredLabels map[string]string) (network.Stream, error) {
	if err := n.VerifyProvider(ctx, targetPeer, requiredLabels, targetService); err != nil {
		return nil, err
	}

	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	dialCtx = network.WithAllowLimitedConn(dialCtx, "acp")
	defer cancel()

	s, err := n.Host.NewStream(dialCtx, targetPeer, api.ACPProtocolID)
	if err != nil {
		return nil, fmt.Errorf("opening ACP stream to %s: %w", targetPeer, err)
	}

	biscuitBytes := n.GetRequestIdentity(ctx)
	if len(biscuitBytes) == 0 && n.Store != nil {
		biscuitBytes, err = n.Store.LoadIdentity()
		if err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("loading identity biscuit: %w", err)
		}
	}
	if len(biscuitBytes) == 0 {
		_ = s.Close()
		return nil, fmt.Errorf("empty identity biscuit")
	}

	authBytes, err := proto.Marshal(&api.AuthFrame{
		Biscuit:       biscuitBytes,
		TargetService: targetService,
	})
	if err != nil {
		_ = s.Close()
		return nil, err
	}

	_ = s.SetDeadline(time.Now().Add(10 * time.Second))
	writer := msgio.NewVarintWriter(s)
	if err := writer.WriteMsg(authBytes); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("writing ACP auth frame: %w", err)
	}

	reader := msgio.NewVarintReaderSize(s, 64*1024)
	msg, err := reader.ReadMsg()
	if err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("reading ACP auth response: %w", err)
	}
	var resp api.AuthResponse
	uErr := proto.Unmarshal(msg, &resp)
	reader.ReleaseMsg(msg)
	if uErr != nil {
		_ = s.Close()
		return nil, fmt.Errorf("decoding ACP auth response: %w", uErr)
	}
	if !resp.Success {
		_ = s.Close()
		return nil, fmt.Errorf("%w: %s", ErrAuthRejected, resp.Error)
	}
	_ = s.SetDeadline(time.Time{})
	return s, nil
}

// --- GatewayRuntime ACP integration ---

type gatewayACPHook struct {
	rt *GatewayRuntime
}

var _ acp.GatewayHook = (*gatewayACPHook)(nil)

func (h *gatewayACPHook) CreateSession(_ context.Context, client, cwd string, mode api.GatewayMode, pinnedProvider, pinnedModel string, allowRemoteMCPTools bool) (*acp.GatewaySession, error) {
	// Never allow a remote ACP CreateSession request to loosen a daemon globally
	// operating in mesh or offline mode.
	daemonMode := h.rt.gateway.Mode()
	if mode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED &&
		(daemonMode == api.GatewayMode_GATEWAY_MODE_MESH || daemonMode == api.GatewayMode_GATEWAY_MODE_OFFLINE) &&
		!api.ModeAllowedByLock(mode, daemonMode) {
		return nil, fmt.Errorf("requested gateway mode %s cannot loosen daemon mode %s",
			api.GatewayModeString(mode), api.GatewayModeString(daemonMode))
	}

	enableProxy := h.rt.nodeConfig != nil && h.rt.nodeConfig.Gateway.EgressProxy.Enabled
	resp, err := h.rt.createWrapSessionWithOptions(&api.CreateWrapSessionRequest{
		Client:         client,
		Cwd:            cwd,
		Mode:           mode,
		PinnedProvider: pinnedProvider,
		PinnedModel:    pinnedModel,
		EnableProxy:    enableProxy,
	}, !allowRemoteMCPTools, true)
	if err != nil {
		return nil, err
	}
	return &acp.GatewaySession{
		WrapSessionID: resp.GetSessionId(),
		LLMToken:      resp.GetLlmToken(),
		ProxyToken:    resp.GetProxyToken(),
		GatewayURL:    h.rt.GatewayBaseURL(),
		EffectiveMode: resp.GetEffectiveMode(),
	}, nil
}

func (h *gatewayACPHook) BeginSpawn() func() {
	return h.rt.beginWrapSpawn()
}

func (h *gatewayACPHook) BindPID(wrapSessionID string, pid int) error {
	return h.rt.BindWrapSessionPID(wrapSessionID, pid)
}

func (h *gatewayACPHook) UpdateRoute(wrapSessionID string, mode api.GatewayMode, provider, model string, clearOverride bool) (api.GatewayMode, string, string, error) {
	if err := h.rt.UpdateSessionRoute(&api.SetGatewayRouteRequest{
		SessionId:      wrapSessionID,
		Mode:           mode,
		ActiveProvider: provider,
		ActiveModel:    model,
		ClearOverride:  clearOverride,
	}); err != nil {
		return api.GatewayMode_GATEWAY_MODE_UNSPECIFIED, "", "", err
	}
	h.rt.sessMu.RLock()
	ws, ok := h.rt.sessions[wrapSessionID]
	var effMode api.GatewayMode
	var effProv, effModel string
	if ok {
		effMode = ws.mode
		effProv = ws.pinnedProvider
		effModel = ws.pinnedModel
	}
	h.rt.sessMu.RUnlock()
	return effMode, effProv, effModel, nil
}

func (h *gatewayACPHook) RevokeSession(wrapSessionID string) {
	h.rt.RevokeWrapSession(wrapSessionID)
}

func (h *gatewayACPHook) GatewayInfo(ctx context.Context) (api.GatewayMode, []string, []string) {
	st := h.rt.Status(ctx)
	providers := make([]string, 0, len(st.GetProviders()))
	for _, p := range st.GetProviders() {
		providers = append(providers, p.GetName())
	}
	sort.Strings(providers)

	var meshModels []string
	if models, err := h.rt.ListModels(ctx); err == nil {
		for _, m := range models {
			meshModels = append(meshModels, m.ID)
		}
		sort.Strings(meshModels)
	}
	return st.GetMode(), providers, meshModels
}

func (h *gatewayACPHook) GatewayUsage(ctx context.Context, window string) (*api.GatewayStatsResponse, error) {
	if h.rt.ledger == nil {
		return &api.GatewayStatsResponse{}, nil
	}
	dur := 24 * time.Hour
	if raw := strings.TrimSpace(window); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
			dur = parsed
		}
	}
	now := time.Now().UTC()
	effMode := h.rt.EffectiveModeForCaller(api.GatewayMode_GATEWAY_MODE_UNSPECIFIED)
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
	return h.rt.ledger.QueryStats(ctx, filter)
}

func (h *gatewayACPHook) BuildEnv(baseEnv []string, client, gwURL, wrapSessionID, llmToken, proxyToken string) []string {
	var extraScrub []string
	if h.rt.nodeConfig != nil {
		for _, prov := range h.rt.nodeConfig.Gateway.Providers {
			if k := strings.TrimSpace(prov.APIKeyEnv); k != "" {
				extraScrub = append(extraScrub, k)
			}
		}
	}
	return BuildWrapEnvWithExtraScrub(baseEnv, client, gwURL, wrapSessionID, llmToken, proxyToken, false, extraScrub)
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
	return scheme + "://" + rt.BoundHTTPAddr
}

// RegisterACPService constructs and registers an ACPService on the runtime
// (and on the attached mesh node, if present).
func (rt *GatewayRuntime) RegisterACPService(ctx context.Context, cfg api.ACPConfig, agentFilter []string) (*ACPService, error) {
	return rt.registerACPService(ctx, cfg, agentFilter, true)
}

func (rt *GatewayRuntime) registerACPService(ctx context.Context, cfg api.ACPConfig, agentFilter []string, allowReplace bool) (*ACPService, error) {
	if err := api.ValidateACPConfig(cfg); err != nil {
		return nil, err
	}

	rt.acpMu.Lock()
	if rt.acpStore == nil {
		store, err := acp.OpenStore(rt.dataDir, cfg.MaxEventsPerSession)
		if err != nil {
			rt.acpMu.Unlock()
			return nil, err
		}
		_ = store.MarkActiveSessionsExited()
		rt.acpStore = store
	}
	sharedStore := rt.acpStore
	rt.acpMu.Unlock()

	var peerID, ownerEmail, ownerUser string
	if ms := rt.acquireMesh(); ms != nil {
		if ms.node != nil {
			if ms.node.Host != nil {
				peerID = ms.node.Host.ID().String()
			}
			if idBytes := ms.node.GetIdentity(); len(idBytes) > 0 {
				if claims, err := ms.node.VerifyLocalBiscuit(idBytes); err != nil {
					logger.Warnw("ACP failed to extract host owner claims from local Biscuit; owner binding stays fail-closed until refresh",
						"error", err.Error())
				} else if claims != nil {
					ownerEmail = claims.Email
					ownerUser = claims.User
				}
			}
		}
		rt.releaseMesh(ms)
	}

	sup, err := acp.NewSupervisor(acp.SupervisorOptions{
		ServiceName: cfg.ServiceName,
		PeerID:      peerID,
		HomeDir:     rt.homeDir,
		DataDir:     rt.dataDir,
		Config:      cfg,
		OwnerEmail:  ownerEmail,
		OwnerUser:   ownerUser,
		OwnerPeerID: peerID,
		Gateway:     &gatewayACPHook{rt: rt},
		AgentFilter: agentFilter,
		Store:       sharedStore,
	})
	if err != nil {
		return nil, err
	}
	svc := NewACPService(sup, "")
	svcName := svc.Info().GetName()

	rt.acpMu.Lock()
	if old, exists := rt.acpServices[svcName]; exists && old != svc {
		if !allowReplace {
			rt.acpMu.Unlock()
			_ = svc.Close()
			return nil, fmt.Errorf("ACP service %q is already running on this node; pass --name to choose another service name", svcName)
		}
	}
	rt.acpMu.Unlock()

	if ms := rt.acquireMesh(); ms != nil {
		var regErr error
		if ms.node != nil && ms.node.services != nil {
			regErr = ms.node.RegisterServiceInstance(ctx, svc)
		}
		rt.releaseMesh(ms)
		if regErr != nil {
			_ = svc.Close()
			return nil, regErr
		}
	}

	rt.acpMu.Lock()
	if old, exists := rt.acpServices[svcName]; exists && old != svc {
		_ = old.Close()
	}
	rt.acpServices[svcName] = svc
	rt.acpMu.Unlock()

	return svc, nil
}

// UnregisterACPService tears down and removes a named ACPService.
func (rt *GatewayRuntime) UnregisterACPService(ctx context.Context, name string) error {
	rt.acpMu.Lock()
	svc, ok := rt.acpServices[name]
	delete(rt.acpServices, name)
	rt.acpMu.Unlock()

	if !ok {
		return nil
	}
	if ms := rt.acquireMesh(); ms != nil {
		if ms.node != nil && ms.node.services != nil {
			_ = ms.node.UnregisterService(ctx, name)
		}
		rt.releaseMesh(ms)
	}
	return svc.Close()
}

// ACPStatus returns all registered ACP services and their session summaries.
func (rt *GatewayRuntime) ACPStatus(ctx context.Context) *api.ACPStatusResponse {
	rt.acpMu.RLock()
	names := make([]string, 0, len(rt.acpServices))
	for name := range rt.acpServices {
		names = append(names, name)
	}
	sort.Strings(names)
	svcs := make([]*ACPService, 0, len(names))
	for _, name := range names {
		svcs = append(svcs, rt.acpServices[name])
	}
	rt.acpMu.RUnlock()

	infos := make([]*api.ACPServiceInfoResponse, 0, len(svcs))
	for _, svc := range svcs {
		infos = append(infos, svc.Supervisor().ServiceInfo(ctx))
	}
	return &api.ACPStatusResponse{
		Enabled:  len(infos) > 0 || (rt.nodeConfig != nil && rt.nodeConfig.ACP.Enabled),
		Services: infos,
	}
}

// ACPPair mints a pairing deep link (and optional one-time pair_code) for a
// registered ACP service on this daemon.
func (rt *GatewayRuntime) ACPPair(ctx context.Context, req *api.ACPPairRequest) (*api.ACPPairResponse, error) {
	rt.acpMu.RLock()
	var svc *ACPService
	if name := strings.TrimSpace(req.GetServiceName()); name != "" {
		svc = rt.acpServices[name]
	} else {
		names := make([]string, 0, len(rt.acpServices))
		for k := range rt.acpServices {
			names = append(names, k)
		}
		sort.Strings(names)
		if len(names) > 0 {
			svc = rt.acpServices[names[0]]
		}
	}
	rt.acpMu.RUnlock()

	if svc == nil {
		return nil, fmt.Errorf("no ACP service is running on this node (enable acp: in agentmesh-node.yaml or run 'agentmesh-node acp serve')")
	}

	cpURL := ""
	if ms := rt.acquireMesh(); ms != nil {
		if ms.node != nil && ms.node.Store != nil {
			cpURL, _ = ms.node.Store.LoadControlPlaneURL()
		}
		rt.releaseMesh(ms)
	} else if rt.store != nil {
		cpURL, _ = rt.store.LoadControlPlaneURL()
	}

	return svc.Supervisor().FormatPairResponse(req, cpURL)
}

// ACPServe dynamically registers an ad-hoc directory-scoped ACP service on the
// running daemon (used by `agentmesh-node acp serve`).
func (rt *GatewayRuntime) ACPServe(ctx context.Context, req *api.ACPServeRequest) (*api.ACPServeResponse, error) {
	dir := strings.TrimSpace(req.GetDir())
	if dir == "" {
		return nil, fmt.Errorf("dir is required")
	}
	cfg := api.ACPConfig{
		Enabled:             true,
		ServiceName:         strings.TrimSpace(req.GetServiceName()),
		AllowedRoots:        []string{dir},
		RequirePairCode:     req.GetRequirePairCode(),
		AllowRemoteMCPTools: req.GetAllowRemoteMcpTools(),
		Notifications: api.ACPNotificationsConfig{
			NtfyURL:       strings.TrimSpace(req.GetNtfyUrl()),
			NtfyTokenPath: strings.TrimSpace(req.GetNtfyTokenPath()),
		},
	}
	if req.GetGatewayMode() != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		cfg.DefaultGatewayMode = api.GatewayModeString(req.GetGatewayMode())
	}
	if rt.nodeConfig != nil {
		// Inherit custom agent definitions, principal narrowing, webapp URL, and default notifications.
		cfg.Agents = rt.nodeConfig.ACP.Agents
		cfg.AllowedPrincipals = rt.nodeConfig.ACP.AllowedPrincipals
		cfg.WebAppURL = rt.nodeConfig.ACP.WebAppURL
		if cfg.Notifications.NtfyURL == "" {
			cfg.Notifications = rt.nodeConfig.ACP.Notifications
		}
	}
	// If the caller explicitly requested specific --agent IDs, fail fast when none are detected.
	if len(req.GetAgents()) > 0 {
		detected := acp.FilterAgents(acp.DetectAgents(cfg, nil), req.GetAgents())
		var available []string
		for _, a := range detected {
			if a.Detected {
				available = append(available, a.ID)
			}
		}
		if len(available) == 0 {
			return nil, fmt.Errorf("requested agent(s) %v are not installed on PATH (install agy, claude-agent-acp, codex-acp, or gemini, or configure acp.agents)", req.GetAgents())
		}
	}

	svc, err := rt.registerACPService(ctx, cfg, req.GetAgents(), false)
	if err != nil {
		return nil, err
	}
	info := svc.Supervisor().ServiceInfo(ctx)
	return &api.ACPServeResponse{
		ServiceName: info.GetServiceName(),
		PeerId:      info.GetPeerId(),
		Info:        info,
	}, nil
}

func (rt *GatewayRuntime) attachACPServicesToNode(n *AgentMeshNode) {
	if n == nil {
		return
	}
	var peerID, ownerEmail, ownerUser string
	if n.Host != nil {
		peerID = n.Host.ID().String()
	}
	if idBytes := n.GetIdentity(); len(idBytes) > 0 {
		if claims, err := n.VerifyLocalBiscuit(idBytes); err != nil {
			logger.Warnw("ACP failed to extract host owner claims on node attach; owner binding stays fail-closed until refresh",
				"error", err.Error())
		} else if claims != nil {
			ownerEmail = claims.Email
			ownerUser = claims.User
		}
	}

	// Re-register any already-running ACP services onto the new mesh node.
	rt.acpMu.RLock()
	existing := make([]*ACPService, 0, len(rt.acpServices))
	for _, svc := range rt.acpServices {
		existing = append(existing, svc)
	}
	rt.acpMu.RUnlock()

	for _, svc := range existing {
		svc.Supervisor().SetPeerID(peerID)
		svc.Supervisor().SetOwner(ownerEmail, ownerUser)
		if n.services != nil {
			if err := n.RegisterServiceInstance(rt.baseCtx, svc); err != nil {
				logger.Warnw("Failed to register ACP service on mesh node", "service", svc.Info().GetName(), "error", err.Error())
			}
		}
	}

	// If acp.enabled is configured in node config and not yet started, start it now.
	if rt.nodeConfig != nil && rt.nodeConfig.ACP.Enabled {
		rt.acpMu.RLock()
		hasAny := len(rt.acpServices) > 0
		rt.acpMu.RUnlock()
		if !hasAny {
			if _, err := rt.RegisterACPService(rt.baseCtx, rt.nodeConfig.ACP, nil); err != nil {
				logger.Warnw("Failed to initialize configured daemon ACP service", "error", err.Error())
			}
		}
	} else if rt.nodeConfig != nil && len(rt.nodeConfig.ACP.AllowedRoots) > 0 {
		logger.Infow("ACP allowed_roots configured but acp.enabled is false; set acp.enabled: true to advertise ACP daemon service")
	}
}

func (rt *GatewayRuntime) closeACPServices() {
	rt.acpMu.Lock()
	svcs := make([]*ACPService, 0, len(rt.acpServices))
	for k, svc := range rt.acpServices {
		svcs = append(svcs, svc)
		delete(rt.acpServices, k)
	}
	store := rt.acpStore
	rt.acpStore = nil
	rt.acpMu.Unlock()

	for _, svc := range svcs {
		_ = svc.Close()
	}
	if store != nil {
		_ = store.Close()
	}
}
