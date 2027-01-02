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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

const (
	// modelRegistryTTL bounds how stale the mesh-wide model view can be.
	modelRegistryTTL = 30 * time.Second
	// remoteModelProbeTimeout bounds a single provider /v1/models probe.
	remoteModelProbeTimeout = 10 * time.Second
	// remoteProbeConcurrency bounds parallel provider probes during refresh.
	remoteProbeConcurrency = 10
	// maxInferenceBodyBytes caps buffered completion request bodies.
	maxInferenceBodyBytes = 16 << 20 // 16 MiB
)

// modelLister is implemented by local services that can report served models.
type modelLister interface {
	Models(ctx context.Context) ([]string, error)
}

// modelProvider locates one service able to serve a model.
// An empty peerID means the service runs on this node. labels and active
// are known only for gossip-observed providers; zero values mean unknown.
type modelProvider struct {
	peerID  string
	service string
	labels  map[string]string
	active  uint32
}

// openAIFacade exposes an OpenAI-compatible surface on the sidecar
// (/v1/models, /v1/chat/completions, /v1/completions): point any OpenAI SDK
// at the sidecar and the facade resolves the requested model to a local or
// mesh provider, preferring local. Function fields are seams so unit tests
// can fake discovery and probing.
type openAIFacade struct {
	node          *AgentMeshNode
	forward       http.Handler // egress proxy handling /mesh/<peer>/<type>/<name>/...
	localPeerID   func() string
	localServices func() []Service
	discover      func(ctx context.Context) ([]*api.DiscoveredProvider, error)
	remoteModels  func(ctx context.Context, peerID, srvName string) ([]string, error)
	// Gossip seams (may be nil): fresh provider knowledge without a probe,
	// and interest registration so announcements start flowing for a model.
	viewProviders  func(model string) []modelProvider
	ensureInterest func(model string)
	// Scorer seams (may be nil): revocation check and this node's labels.
	isRevoked   func(peerID string) bool
	localLabels func() map[string]string
	// peerLabels resolves a peer's gossip-observed labels for providers
	// discovered via the registry probe, which carries no labels.
	peerLabels func(peerID string) map[string]string
	// egressFloor (may be nil) is the operator's egress floor. Remotes are
	// held to it by the label gate, on attested facts; a local service has no
	// biscuit and no gate, so ranking is the only place its floor can be
	// applied at all.
	egressFloor          func() map[string]string
	effectiveEgressFloor func() (map[string]string, error)
	// Label gate seam (may be nil = enforcement unavailable, fail closed
	// when a requirement exists): verifies the provider's
	// control-plane-attested labels before any request data is sent
	// (see labels_gate.go).
	verifyPeerLabels func(ctx context.Context, peerID, service string, required map[string]string) error
	authorizeLocal   func(ctx context.Context, serviceName, method, path string) error

	ttl       time.Duration
	mu        sync.Mutex
	refreshMu sync.Mutex
	models    map[string][]modelProvider
	expires   time.Time

	backoffMu sync.Mutex
	backoff   map[string]time.Time
}

func newOpenAIFacade(node *AgentMeshNode, egress http.Handler) *openAIFacade {
	client := &http.Client{
		Transport: newLibp2pHTTPTransport(node.Host),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &openAIFacade{
		node:        node,
		forward:     egress,
		ttl:         modelRegistryTTL,
		localPeerID: func() string { return node.Host.ID().String() },
		localServices: func() []Service {
			var out []Service
			for _, info := range node.ListLocalServices(api.ServiceType_SERVICE_TYPE_INFERENCE) {
				if svc, ok := node.services.Get(info.GetName()); ok {
					out = append(out, svc)
				}
			}
			return out
		},
		discover: func(ctx context.Context) ([]*api.DiscoveredProvider, error) {
			return node.DiscoverRemoteServices(ctx, api.ServiceType_SERVICE_TYPE_INFERENCE, "")
		},
		remoteModels: func(ctx context.Context, peerID, srvName string) ([]string, error) {
			return fetchRemoteModels(ctx, node, client, peerID, srvName)
		},
		isRevoked: func(peerID string) bool {
			return node.revocations.IsPeerBanned(peerID)
		},
		localLabels:          node.attestedLabels,
		effectiveEgressFloor: node.effectiveEgressFloor,
		verifyPeerLabels: func(ctx context.Context, peerID, service string, required map[string]string) error {
			pid, err := peer.Decode(peerID)
			if err != nil {
				return fmt.Errorf("invalid peer ID %q: %w", peerID, err)
			}
			return node.VerifyProvider(ctx, pid, required, api.ServiceTypeStringInference+"://"+service)
		},
		authorizeLocal: func(ctx context.Context, serviceName, method, path string) error {
			target := api.CanonicalServiceKey(api.InferenceServicePrefix + serviceName)
			flowRoles, _ := node.GetServiceFlowMetadata(target)
			if node.services != nil {
				if svc, ok := node.services.GetTyped(api.ServiceType_SERVICE_TYPE_INFERENCE, serviceName); ok && svc != nil && svc.Info() != nil {
					for _, r := range svc.Info().GetFlowRoles() {
						if r != api.FlowRole_FLOW_ROLE_UNSPECIFIED && !slices.Contains(flowRoles, r) {
							flowRoles = append(flowRoles, r)
						}
					}
				}
			}
			var domainID uint64
			hasLocalDomain := false
			if attr, ok := CallerAttributionFromContext(ctx); ok && attr.TaintDomainID != 0 {
				domainID = attr.TaintDomainID
				hasLocalDomain = true
			}
			if hasLocalDomain && len(flowRoles) > 0 {
				if err := node.taintCtrl.CheckOutboundFlow(domainID, flowRoles); err != nil {
					return err
				}
			}
			callerBiscuit := CallerBiscuitFromContext(ctx)
			if len(callerBiscuit) == 0 {
				if !hasLocalDomain || !node.hasTrustedControlPlaneKeys() {
					return nil
				}
				var idErr error
				callerBiscuit, _, _, idErr = node.outboundBiscuitForContext(ctx)
				if idErr != nil || len(callerBiscuit) == 0 {
					return fmt.Errorf("missing sealed identity for local inference authorization: %w", idErr)
				}
			}
			pid, _ := node.localPeerID()
			reqCtx := RequestContext{
				PeerID:          pid,
				Protocol:        "local-api",
				Target:          target,
				HTTP:            &HTTPRequestFacts{Method: method, Path: path},
				Local:           true,
				TargetFlowRoles: flowRoles,
			}
			if hasLocalDomain {
				reqCtx.TaintDomainID = domainID
			}
			return node.VerifyBiscuitToken(callerBiscuit, reqCtx)
		},
	}
}

// fetchRemoteModels probes a remote provider's backend /v1/models through its
// libp2p ingress on a clean non-workload context, authenticating with a sealed
// copy of this node's own standing biscuit (never an unsealed biscuit or a
// caller workload's attributed context).
func fetchRemoteModels(ctx context.Context, node *AgentMeshNode, client *http.Client, peerID, srvName string) ([]string, error) {
	pid, err := peer.Decode(peerID)
	if err != nil {
		return nil, fmt.Errorf("invalid peer ID %q: %w", peerID, err)
	}
	target := api.ServiceTypeStringInference + "://" + srvName
	if err := api.ValidateServiceFormat(target); err != nil {
		return nil, fmt.Errorf("invalid service name %q: %w", srvName, err)
	}
	floor, floorErr := node.effectiveEgressFloor()
	if floorErr != nil {
		return nil, floorErr
	}
	rawID := node.GetIdentity()
	if len(rawID) == 0 && node.Store != nil {
		rawID, _ = node.Store.LoadIdentity()
	}
	if len(rawID) == 0 {
		return nil, fmt.Errorf("missing node identity")
	}
	sealedID, err := identity.SealBiscuitCopy(rawID)
	if err != nil {
		return nil, fmt.Errorf("seal node identity for model probe: %w", err)
	}
	probeCtx, cancel := context.WithTimeout(network.WithAllowLimitedConn(context.Background(), "openai-facade"), remoteModelProbeTimeout)
	stopAfter := context.AfterFunc(ctx, cancel)
	defer func() {
		stopAfter()
		cancel()
	}()
	if cond := node.Host.Network().Connectedness(pid); cond != network.Connected && cond != network.Limited {
		node.preparePeerAddrs(probeCtx, pid)
	}
	if err := node.VerifyProvider(probeCtx, pid, floor, target); err != nil {
		return nil, err
	}
	u := fmt.Sprintf("libp2p://%s/%s/%s/v1/models", pid.String(), api.ServiceTypeStringInference, srvName)
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(api.HeaderMeshBiscuit, base64.StdEncoding.EncodeToString(sealedID))
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("provider %s/%s returned status %d for /v1/models", pid.String(), srvName, resp.StatusCode)
	}
	return decodeModelIDs(resp.Body)
}

// providersFor resolves a model to its providers: registry first (locals
// preferred), then the gossip view (fresh knowledge without a mesh-wide
// probe), then one forced registry refresh so newly appeared providers are
// usable before the TTL lapses. Interest is registered so announcements for
// this model start flowing.
func (f *openAIFacade) providersFor(ctx context.Context, model string) []modelProvider {
	if f.ensureInterest != nil {
		f.ensureInterest(model)
	}
	f.mu.Lock()
	stale := f.staleLocked()
	providers := f.models[model]
	f.mu.Unlock()
	refreshed := false
	if stale {
		f.refresh(ctx, false)
		refreshed = true
		f.mu.Lock()
		providers = f.models[model]
		f.mu.Unlock()
	}
	if len(providers) > 0 {
		return providers
	}

	if f.viewProviders != nil {
		if providers := f.viewProviders(model); len(providers) > 0 {
			return providers
		}
	}

	if !refreshed {
		f.refresh(ctx, true)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.models[model]
}

// modelsView returns the current model registry, refreshing when stale. The
// returned map is a snapshot: refreshes swap the pointer, never mutate.
func (f *openAIFacade) modelsView(ctx context.Context) map[string][]modelProvider {
	f.mu.Lock()
	stale := f.staleLocked()
	models := f.models
	f.mu.Unlock()
	if stale {
		f.refresh(ctx, false)
		f.mu.Lock()
		models = f.models
		f.mu.Unlock()
	}
	return models
}

// staleLocked reports whether the view needs a refresh. Empty views are never
// cached: providers may appear at any moment and discovery stays bounded.
func (f *openAIFacade) staleLocked() bool {
	return len(f.models) == 0 || time.Now().After(f.expires)
}

func (f *openAIFacade) refresh(ctx context.Context, force bool) {
	f.refreshMu.Lock()
	defer f.refreshMu.Unlock()
	if !force {
		f.mu.Lock()
		stale := f.staleLocked()
		f.mu.Unlock()
		if !stale {
			return
		}
	}
	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), remoteModelProbeTimeout)
	defer cancel()
	models := f.collectModels(refreshCtx)
	f.mu.Lock()
	f.models = models
	f.expires = time.Now().Add(f.ttl)
	f.mu.Unlock()
}

// collectModels aggregates model IDs from local services (first, so they are
// preferred) and mesh providers. Failed probes drop the provider with a log
// line rather than failing the whole view.
func (f *openAIFacade) collectModels(ctx context.Context) map[string][]modelProvider {
	models := map[string][]modelProvider{}
	for _, svc := range f.localServices() {
		lister, ok := svc.(modelLister)
		if !ok {
			continue
		}
		ids, err := lister.Models(ctx)
		if err != nil {
			logger.Warnw("[OpenAIFacade] Local model probe failed", "service", svc.Info().GetName(), "error", err)
			continue
		}
		for _, id := range ids {
			models[id] = append(models[id], modelProvider{service: svc.Info().GetName()})
		}
	}

	providers, err := f.discover(ctx)
	if err != nil {
		logger.Warnw("[OpenAIFacade] Mesh discovery failed", "error", err)
		return models
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, remoteProbeConcurrency)
	for _, p := range providers {
		wg.Add(1)
		go func(peerID, srvName string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			ids, err := f.remoteModels(ctx, peerID, srvName)
			if err != nil {
				logger.Warnw("[OpenAIFacade] Model probe failed", "peer_id", peerID, "service", srvName, "error", err)
				return
			}
			mu.Lock()
			for _, id := range ids {
				models[id] = append(models[id], modelProvider{peerID: peerID, service: srvName})
			}
			mu.Unlock()
		}(p.GetPeerId(), p.GetSrvName())
	}
	wg.Wait()
	return models
}

// facadeRR spreads load across equally ranked remote providers.
var facadeRR atomic.Uint64

func (f *openAIFacade) handleModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is supported")
		return
	}
	type openAIModel struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		Created int64  `json:"created"`
		OwnedBy string `json:"owned_by"`
	}
	view := f.modelsView(r.Context())
	data := make([]openAIModel, 0, len(view))
	for id, providers := range view {
		ownedBy := "local"
		if providers[0].peerID != "" {
			ownedBy = providers[0].peerID
		}
		data = append(data, openAIModel{ID: id, Object: "model", OwnedBy: ownedBy})
	}
	sort.Slice(data, func(i, j int) bool { return data[i].ID < data[j].ID })

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data}); err != nil {
		logger.Errorw("[OpenAIFacade] Failed to encode models response", "error", err)
	}
}

func (f *openAIFacade) handleCompletions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is supported")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxInferenceBodyBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeOpenAIError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds limit")
			return
		}
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", "failed to read request body")
		return
	}
	var req struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	if req.Model == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", "missing required field: model")
		return
	}

	requiredLabels, err := parseRequiredLabels(r.Header.Get(api.HeaderMeshRequiredLabels))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	providers := f.providersFor(r.Context(), req.Model)
	if len(providers) == 0 {
		writeOpenAIError(w, http.StatusNotFound, "model_not_found",
			fmt.Sprintf("model %q is not served by any provider on the mesh", req.Model))
		return
	}

	ranked := f.rankProviders(providers, requiredLabels)
	if len(ranked) == 0 {
		recordFacadeRejection(reasonNoEligible)
		writeOpenAIError(w, http.StatusServiceUnavailable, "no_eligible_provider",
			fmt.Sprintf("model %q has no provider satisfying the request constraints", req.Model))
		return
	}

	// The gate already stripped the credential it consumed; a surviving
	// Authorization header is the destination backend's own credential and
	// passes through, mirroring the egress path. X-Mesh-Authentication is
	// local-only, and the label requirement is an instruction to this
	// sidecar, not to the provider.
	r.Header.Del(api.HeaderMeshAuthentication)
	r.Header.Del(api.HeaderMeshRequiredLabels)

	const maxForwardAttempts = 3
	const maxLabelVerifySkips = 16
	attempts := 0
	labelSkips := 0
	for _, p := range ranked {
		if attempts >= maxForwardAttempts {
			break
		}
		logger.Debugw("[OpenAIFacade] Forwarding to provider",
			"model", req.Model,
			"attempt", attempts+1,
			"max_attempts", maxForwardAttempts,
			"peer_id", p.peerID,
			"service", p.service,
			"eligible", len(ranked))

		attempt := r.Clone(r.Context())
		attempt.Body = io.NopCloser(bytes.NewReader(body))
		attempt.ContentLength = int64(len(body))
		aw := newAttemptWriter(w)

		if p.peerID == "" {
			attempts++
			f.serveLocal(aw, attempt, p.service)
		} else {
			// Every provider is verified before the request body leaves this
			// node: a discovered peer is only a provider once it has shown a
			// control-plane-signed biscuit bound to it. The caller's label
			// requirement and the operator's floor are extra checks on that
			// same token (VerifyPeerLabels ANDs both).
			if f.verifyPeerLabels == nil {
				recordFacadeRejection(reasonLabelUnattested)
				writeOpenAIError(w, http.StatusServiceUnavailable, "label_unattested",
					"provider verification is unavailable on this node")
				return
			}
			// No backoff on failure: the verdict is requirement-scoped,
			// the provider stays eligible for unconstrained requests.
			if err := f.verifyPeerLabels(r.Context(), p.peerID, p.service, requiredLabels); err != nil {
				// With no caller requirement what failed is the floor or the
				// peer's own identity; attribute it so the operator can tell
				// their floor apart from a caller's requirement.
				if len(requiredLabels) == 0 {
					recordFacadeRejection(reasonEgressFloorMismatch)
				} else {
					recordFacadeRejection(reasonLabelUnattested)
				}
				logger.Warnw("[OpenAIFacade] Provider failed verification; trying next",
					"peer_id", p.peerID,
					"service", p.service,
					"required_labels", api.FormatLabels(requiredLabels),
					"egress_floor", api.FormatLabels(f.floor()),
					"error", err)
				labelSkips++
				if labelSkips >= maxLabelVerifySkips {
					break
				}
				continue
			}
			attempts++
			attempt.URL.Path = fmt.Sprintf("/mesh/%s/%s/%s%s", p.peerID, api.ServiceTypeStringInference, p.service, r.URL.Path)
			attempt.URL.RawPath = ""
			f.forward.ServeHTTP(aw, attempt)
		}
		if !aw.retryable {
			return // response delivered (success or non-retryable error)
		}
		recordFacadeRetry()
		f.recordBackoff(p)
		logger.Warnw("[OpenAIFacade] Provider returned a retryable status; trying next",
			"peer_id", p.peerID,
			"service", p.service,
			"status", aw.status,
			"model", req.Model)
	}
	recordFacadeRejection(reasonAttemptsExceeded)
	writeOpenAIError(w, http.StatusServiceUnavailable, "no_available_provider",
		fmt.Sprintf("all providers for model %q are currently unavailable", req.Model))
}

func (f *openAIFacade) serveLocal(w http.ResponseWriter, r *http.Request, serviceName string) {
	if f.authorizeLocal == nil {
		writeOpenAIError(w, http.StatusServiceUnavailable, "authorization_unavailable",
			"local authorization is unavailable on this node")
		return
	}
	if err := f.authorizeLocal(r.Context(), serviceName, r.Method, r.URL.Path); err != nil {
		writeOpenAIError(w, http.StatusForbidden, "permission_denied", fmt.Sprintf("authorization failed: %v", err))
		return
	}
	for _, svc := range f.localServices() {
		if svc.Info().GetName() != serviceName || svc.Handler() == nil {
			continue
		}
		// Attribute locally served tokens to this node in usage metrics.
		if id := f.localPeerID(); id != "" {
			r.Header.Set(api.HeaderPeerID, id)
		}
		// Merge authoritative service flow metadata with ServiceInfo, register
		// every local inference stream in activeStreams with full credential
		// revocation tags, attach outboundFlowMeta so InferenceService wraps
		// upstream sockets in taintGuardedConn, and wrap responses in
		// taintBarrierResponseWriter when the local service carries FlowRoles.
		if f.node != nil && svc.Info() != nil {
			target := api.CanonicalServiceKey(api.InferenceServicePrefix + serviceName)
			flowRoles, taintLabels := f.node.GetServiceFlowMetadata(target)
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
			var domainID uint64
			hasLocalDomain := false
			if attr, ok := CallerAttributionFromContext(r.Context()); ok && attr.TaintDomainID != 0 {
				domainID = attr.TaintDomainID
				hasLocalDomain = true
			}
			tok := f.node.GetOutboundRequestIdentity(r.Context())
			localPID, _ := f.node.localPeerID()
			streamTags, tagErr := f.node.streamTagsForBiscuit(tok, localPID)
			if tagErr != nil {
				if len(tok) == 0 || !f.node.hasTrustedControlPlaneKeys() {
					if localPID != "" {
						streamTags = tokenCacheTags{PeerIDs: []string{localPID.String()}}
					}
				} else {
					writeOpenAIError(w, http.StatusForbidden, "permission_denied", fmt.Sprintf("credential rejected: %v", tagErr))
					return
				}
			}
			reqStreamCtx, cleanupStream, revoked, flowErr := f.node.registerHTTPFlowStream(w, r, streamTags, domainID, hasLocalDomain, flowRoles, false, 0, time.Now())
			if flowErr != nil || revoked {
				writeOpenAIError(w, http.StatusForbidden, "permission_denied", "authorization denied by taint or revocation policy")
				return
			}
			defer cleanupStream()
			reqStreamCtx = withOutboundFlowMeta(reqStreamCtx, outboundFlowMeta{
				node:           f.node,
				domainID:       domainID,
				hasLocalDomain: hasLocalDomain,
				flowRoles:      flowRoles,
				taintLabels:    taintLabels,
				tags:           streamTags,
			})
			r = r.WithContext(reqStreamCtx)
			if hasLocalDomain && len(flowRoles) > 0 && r.Body != nil && r.Body != http.NoBody {
				r.Body = &taintGuardedReadCloser{
					ReadCloser: r.Body,
					ctrl:       &f.node.taintCtrl,
					domainID:   domainID,
					flowRoles:  flowRoles,
				}
			}
			if hasLocalDomain && hasTaintTriggerRole(flowRoles) {
				bw := &taintBarrierResponseWriter{
					w:         w,
					ctrl:      &f.node.taintCtrl,
					streams:   &f.node.activeStreams,
					opts:      f.node.inboundVerifyOptions(),
					domainID:  domainID,
					srcRoles:  flowRoles,
					srcLabels: taintLabels,
				}
				svc.Handler().ServeHTTP(bw, r)
				bw.EnsureBarrierAfterHandler()
				return
			}
		}
		svc.Handler().ServeHTTP(w, r)
		return
	}
	writeOpenAIError(w, http.StatusServiceUnavailable, "service_unavailable",
		fmt.Sprintf("local service %q is no longer available", serviceName))
}

// writeOpenAIError emits an OpenAI-style error body so SDKs surface it cleanly.
func writeOpenAIError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	err := json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{"message": msg, "type": "invalid_request_error", "code": code},
	})
	if err != nil {
		logger.Errorw("[OpenAIFacade] Failed to encode error response", "error", err)
	}
}
