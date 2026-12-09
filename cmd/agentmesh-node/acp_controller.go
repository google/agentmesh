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

package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/acp"
	"github.com/google/agentmesh/internal/node"
)

type managedACPService struct {
	sup *acp.Supervisor
	svc *node.InProcessACPService
}

// acpController implements node.ACPController in cmd/agentmesh-node so that
// internal/node remains a pure pass-through transport with zero internal/acp
// imports, while keeping single-binary, single-daemon, direct GatewayRuntime
// integration for supervised coding agents.
type acpController struct {
	rt       *node.GatewayRuntime
	lookPath func(string) (string, error) // optional override for tests

	mu       sync.RWMutex
	store    *acp.Store
	services map[string]*managedACPService
	order    []string
	closed   bool
}

var _ node.ACPController = (*acpController)(nil)

func newACPController(rt *node.GatewayRuntime) (*acpController, error) {
	c := &acpController{
		rt:       rt,
		services: make(map[string]*managedACPService),
	}
	if rt != nil && rt.NodeConfig() != nil && rt.NodeConfig().ACP.Enabled {
		if err := c.initDefaultSupervisorLocked(rt.NodeConfig().ACP); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *acpController) ensureStoreLocked(maxEvents int) (*acp.Store, error) {
	if c.store != nil {
		return c.store, nil
	}
	if maxEvents <= 0 {
		maxEvents = api.DefaultACPMaxEventsPerSession
	}
	dataDir := ""
	if c.rt != nil {
		dataDir = c.rt.DataDir()
	}
	st, err := acp.OpenStore(dataDir, maxEvents)
	if err != nil {
		return nil, err
	}
	if err := st.MarkActiveSessionsExited(); err != nil {
		logger.Warnw("ACP failed to reconcile stale sessions on startup", "error", err)
	}
	c.store = st
	return st, nil
}

func (c *acpController) initDefaultSupervisorLocked(cfg api.ACPConfig) error {
	if err := api.ValidateACPConfig(cfg); err != nil {
		return fmt.Errorf("invalid acp config: %w", err)
	}
	// Inherit daemon trust-zone mode as default/ceiling if acp.default_gateway_mode is unset.
	if strings.TrimSpace(cfg.DefaultGatewayMode) == "" && c.rt != nil {
		if m := c.rt.GatewayMode(); m != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
			cfg.DefaultGatewayMode = api.GatewayModeString(m)
		}
	}
	st, err := c.ensureStoreLocked(cfg.MaxEventsPerSession)
	if err != nil {
		return err
	}
	sup, err := acp.NewSupervisor(acp.SupervisorOptions{
		HomeDir:         c.rt.HomeDir(),
		DataDir:         c.rt.DataDir(),
		Config:          cfg,
		Gateway:         newRuntimeGatewayHook(c.rt),
		LookPath:        c.lookPath,
		Store:           st,
		CallerExtractor: extractVerifiedNodeCaller,
	})
	if err != nil {
		return err
	}
	svc := node.NewInProcessACPService(
		sup.ServiceName(),
		"Agent Client Protocol (ACP) coding-agent supervisor",
		sup.Handler(),
		sup.Close,
	)
	c.services[sup.ServiceName()] = &managedACPService{sup: sup, svc: svc}
	c.order = append(c.order, sup.ServiceName())
	return nil
}

func (c *acpController) AttachToNode(n *node.AgentMeshNode) {
	if n == nil {
		return
	}
	peerID := ""
	if n.Host != nil {
		peerID = n.Host.ID().String()
	}
	ownerEmail, ownerUser := extractNodeOwnerClaims(n)

	c.mu.RLock()
	list := make([]*managedACPService, 0, len(c.order))
	for _, name := range c.order {
		if m, ok := c.services[name]; ok {
			list = append(list, m)
		}
	}
	c.mu.RUnlock()

	for _, m := range list {
		m.sup.SetPeerID(peerID)
		m.sup.SetOwner(ownerEmail, ownerUser)
		if n.Services() != nil {
			if existing, ok := n.Services().GetTyped(api.ServiceType_SERVICE_TYPE_ACP, m.sup.ServiceName()); ok && existing == m.svc {
				continue
			}
			if err := n.Services().Register(context.Background(), m.svc); err != nil {
				logger.Warnw("ACP failed to register service on mesh node", "service", m.sup.ServiceName(), "error", err)
			}
		}
	}
}

func (c *acpController) Status(_ context.Context) *api.ACPStatusResponse {
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := &api.ACPStatusResponse{
		Enabled:  len(c.services) > 0 || (c.rt != nil && c.rt.NodeConfig() != nil && c.rt.NodeConfig().ACP.Enabled),
		Services: make([]*api.ACPOperatorServiceInfo, 0, len(c.order)),
	}
	for _, name := range c.order {
		if m, ok := c.services[name]; ok {
			out.Services = append(out.Services, m.sup.OperatorServiceInfo())
		}
	}
	return out
}

func (c *acpController) HasService(name string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.services[name]
	return ok
}

func (c *acpController) Serve(ctx context.Context, req *api.ACPServeRequest) (*api.ACPServeResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("serve request is required")
	}
	rawDir := strings.TrimSpace(req.GetDir())
	if rawDir == "" {
		return nil, fmt.Errorf("dir is required")
	}
	absDir, err := filepath.Abs(rawDir)
	if err != nil {
		return nil, fmt.Errorf("resolving dir: %w", err)
	}
	fi, err := os.Stat(absDir)
	if err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("dir %q must be an existing directory", absDir)
	}

	svcName := strings.TrimSpace(req.GetServiceName())
	if svcName == "" {
		svcName = api.SanitizeACPServiceName(filepath.Base(absDir))
	}
	if err := api.ValidateServiceFormat(api.ACPServicePrefix + svcName); err != nil {
		return nil, fmt.Errorf("invalid service_name %q: %w", svcName, err)
	}

	// Enforce daemon trust-zone ceiling for ad-hoc `acp serve`.
	daemonMode := c.rt.GatewayMode()
	effMode := req.GetGatewayMode()
	if effMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED && daemonMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if !api.ModeAllowedByLock(effMode, daemonMode) {
			return nil, fmt.Errorf("requested gateway mode %s is forbidden by daemon mode %s",
				api.GatewayModeString(effMode), api.GatewayModeString(daemonMode))
		}
	} else if effMode == api.GatewayMode_GATEWAY_MODE_UNSPECIFIED && daemonMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		effMode = daemonMode
	}

	var baseCfg api.ACPConfig
	if c.rt.NodeConfig() != nil {
		baseCfg = c.rt.NodeConfig().ACP
	}
	cfg := api.ACPConfig{
		Enabled:             true,
		ServiceName:         svcName,
		AllowedRoots:        []string{absDir},
		AllowedPrincipals:   slices.Clone(baseCfg.AllowedPrincipals),
		AutoDetectAgents:    baseCfg.AutoDetectAgents,
		Agents:              slices.Clone(baseCfg.Agents),
		WebAppURL:           baseCfg.WebAppURL,
		MaxSessions:         baseCfg.MaxSessions,
		MaxEventsPerSession: baseCfg.MaxEventsPerSession,
		RequirePairCode:     baseCfg.RequirePairCode || req.GetRequirePairCode(),
		AllowRemoteMCPTools: req.GetAllowRemoteMcpTools(),
		Notifications: api.ACPNotificationsConfig{
			NtfyURL:       strings.TrimSpace(req.GetNtfyUrl()),
			NtfyTokenPath: strings.TrimSpace(req.GetNtfyTokenPath()),
			MinInterval:   baseCfg.Notifications.MinInterval,
		},
	}
	if effMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		cfg.DefaultGatewayMode = api.GatewayModeString(effMode)
	}
	if err := api.ValidateACPConfig(cfg); err != nil {
		return nil, err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, fmt.Errorf("ACP controller is closed")
	}
	if _, exists := c.services[svcName]; exists {
		c.mu.Unlock()
		return nil, fmt.Errorf("ACP service %q is already registered on this node", svcName)
	}
	st, err := c.ensureStoreLocked(cfg.MaxEventsPerSession)
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	sup, err := acp.NewSupervisor(acp.SupervisorOptions{
		ServiceName:     svcName,
		HomeDir:         c.rt.HomeDir(),
		DataDir:         c.rt.DataDir(),
		Config:          cfg,
		Gateway:         newRuntimeGatewayHook(c.rt),
		LookPath:        c.lookPath,
		AgentFilter:     req.GetAgents(),
		Store:           st,
		CallerExtractor: extractVerifiedNodeCaller,
	})
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	svc := node.NewInProcessACPService(
		svcName,
		"Directory-scoped ACP coding-agent supervisor",
		sup.Handler(),
		sup.Close,
	)
	m := &managedACPService{sup: sup, svc: svc}
	c.services[svcName] = m
	c.order = append(c.order, svcName)
	c.mu.Unlock()

	// Attach immediately if the daemon is currently joined to a mesh.
	if n, release := c.rt.ActiveNode(); n != nil {
		defer release()
		peerID := ""
		if n.Host != nil {
			peerID = n.Host.ID().String()
		}
		email, user := extractNodeOwnerClaims(n)
		sup.SetPeerID(peerID)
		sup.SetOwner(email, user)
		if n.Services() != nil {
			if err := n.Services().Register(ctx, svc); err != nil {
				_ = c.Unregister(context.Background(), svcName)
				return nil, fmt.Errorf("registering ACP service %q on mesh: %w", svcName, err)
			}
		}
	}

	return &api.ACPServeResponse{
		ServiceName: svcName,
		PeerId:      sup.PeerID(),
		Info:        sup.OperatorServiceInfo(),
	}, nil
}

func (c *acpController) Unregister(ctx context.Context, name string) error {
	c.mu.Lock()
	m, ok := c.services[name]
	store := c.store
	if ok {
		delete(c.services, name)
		c.order = slices.DeleteFunc(c.order, func(s string) bool { return s == name })
	}
	c.mu.Unlock()
	if !ok {
		return nil
	}

	if c.rt != nil {
		if n, release := c.rt.ActiveNode(); n != nil {
			if n.Services() != nil {
				if existing, exists := n.Services().GetTyped(api.ServiceType_SERVICE_TYPE_ACP, name); exists && existing == m.svc {
					_ = n.Services().Unregister(ctx, name)
				}
			}
			release()
		}
	}
	err := m.svc.Close()
	if store != nil {
		_ = store.DeletePairedPeersForService(name)
	}
	return err
}

func (c *acpController) Pair(_ context.Context, req *api.ACPPairRequest) (*api.ACPPairResponse, error) {
	c.mu.RLock()
	var target *managedACPService
	wantName := strings.TrimSpace(req.GetServiceName())
	if wantName != "" {
		target = c.services[wantName]
	} else if len(c.order) > 0 {
		target = c.services[c.order[0]]
	}
	c.mu.RUnlock()

	if target == nil {
		if wantName != "" {
			return nil, fmt.Errorf("ACP service %q is not registered on this node", wantName)
		}
		return nil, fmt.Errorf("no ACP service is active on this node (enable acp.enabled: true or run 'agentmesh-node acp serve --dir .')")
	}
	return target.sup.FormatPairResponse(req, c.rt.ControlPlaneURL())
}

func (c *acpController) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	list := make([]*managedACPService, 0, len(c.services))
	for _, m := range c.services {
		list = append(list, m)
	}
	c.services = make(map[string]*managedACPService)
	c.order = nil
	st := c.store
	c.store = nil
	c.mu.Unlock()

	var firstErr error
	for _, m := range list {
		if err := m.svc.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if st != nil {
		if err := st.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func extractVerifiedNodeCaller(r *http.Request) (acp.CallerIdentity, bool) {
	vc, ok := node.VerifiedCallerFromContext(r.Context())
	if !ok {
		return acp.CallerIdentity{}, false
	}
	return acp.CallerIdentity{
		PeerID:       vc.PeerID,
		NodePeerID:   vc.NodePeerID,
		User:         vc.User,
		Email:        vc.Email,
		Roles:        slices.Clone(vc.Roles),
		Claims:       vc.Claims,
		ExpiresAt:    vc.ExpiresAt,
		CheckRevoked: vc.CheckRevoked,
	}, true
}

func extractNodeOwnerClaims(n *node.AgentMeshNode) (email, user string) {
	if n == nil || n.Store == nil {
		return "", ""
	}
	raw, err := n.Store.LoadIdentity()
	if err != nil || len(raw) == 0 {
		return "", ""
	}
	claims, err := n.VerifyLocalBiscuit(raw)
	if err != nil || claims == nil {
		return "", ""
	}
	return strings.TrimSpace(claims.Email), strings.TrimSpace(claims.User)
}

type runtimeGatewayHook struct {
	rt *node.GatewayRuntime
}

func newRuntimeGatewayHook(rt *node.GatewayRuntime) acp.GatewayHook {
	if rt == nil {
		return nil
	}
	return &runtimeGatewayHook{rt: rt}
}

func (h *runtimeGatewayHook) CreateSession(_ context.Context, client, cwd string, mode api.GatewayMode, pinnedProvider, pinnedModel string, allowRemoteMCPTools bool) (*acp.GatewaySession, error) {
	resp, err := h.rt.CreateWrapSessionWithWrapperPID(&api.CreateWrapSessionRequest{
		Client:            client,
		Cwd:               cwd,
		Mode:              mode,
		PinnedProvider:    pinnedProvider,
		PinnedModel:       pinnedModel,
		RestrictRemoteMcp: !allowRemoteMCPTools,
	}, os.Getpid())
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

func (h *runtimeGatewayHook) BeginSpawn() func() {
	return h.rt.BeginWrapSpawn()
}

func (h *runtimeGatewayHook) BindPID(wrapSessionID string, pid int) error {
	return h.rt.BindWrapSessionPID(wrapSessionID, pid)
}

func (h *runtimeGatewayHook) UpdateRoute(wrapSessionID string, mode api.GatewayMode, provider, model string, clearOverride bool) (api.GatewayMode, string, string, error) {
	if err := h.rt.UpdateSessionRoute(&api.SetGatewayRouteRequest{
		SessionId:      wrapSessionID,
		Mode:           mode,
		ActiveProvider: provider,
		ActiveModel:    model,
		ClearOverride:  clearOverride,
	}); err != nil {
		return api.GatewayMode_GATEWAY_MODE_UNSPECIFIED, "", "", err
	}
	effMode, effProv, effModel, ok := h.rt.WrapSessionRoute(wrapSessionID)
	if !ok {
		return mode, provider, model, nil
	}
	return effMode, effProv, effModel, nil
}

func (h *runtimeGatewayHook) RevokeSession(wrapSessionID string) {
	h.rt.RevokeWrapSession(wrapSessionID)
}

func (h *runtimeGatewayHook) GatewayInfo(ctx context.Context) (api.GatewayMode, []string, []string) {
	st := h.rt.Status(ctx)
	providers := make([]string, 0, len(st.GetProviders()))
	for _, p := range st.GetProviders() {
		if name := strings.TrimSpace(p.GetName()); name != "" {
			providers = append(providers, name)
		}
	}
	var meshModels []string
	if gw := h.rt.Gateway(); gw != nil {
		for _, m := range gw.ListVisibleModels(ctx, st.GetMode()) {
			if strings.TrimSpace(m) != "" {
				meshModels = append(meshModels, m)
			}
		}
	}
	return st.GetMode(), providers, meshModels
}

func (h *runtimeGatewayHook) GatewayUsage(ctx context.Context, window string) (*api.GatewayStatsResponse, error) {
	return h.rt.QueryUsage(ctx, window)
}

func (h *runtimeGatewayHook) BuildEnv(baseEnv []string, client, gwURL, wrapSessionID, llmToken, proxyToken string) []string {
	var extraScrub []string
	if cfg := h.rt.NodeConfig(); cfg != nil {
		for _, p := range cfg.Gateway.Providers {
			if k := strings.TrimSpace(p.APIKeyEnv); k != "" {
				extraScrub = append(extraScrub, k)
			}
		}
	}
	return node.BuildWrapEnvWithExtraScrub(baseEnv, client, gwURL, wrapSessionID, llmToken, proxyToken, false, extraScrub)
}
