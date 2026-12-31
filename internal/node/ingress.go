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
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	gostream "github.com/libp2p/go-libp2p-gostream"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const (
	externalIngressOutcomeAllow           = "allow"
	externalIngressOutcomeDeny            = "deny"
	externalIngressOutcomeUnauthenticated = "unauthenticated"
	externalIngressOutcomeNotFound        = "not_found"
	externalIngressOutcomeRateLimited     = "rate_limited"
	externalIngressOutcomeInvalid         = "invalid"
	// externalIngressOutcomeUndecided is an authorizer that stopped at a run
	// limit before it reached a verdict; the request is neither allowed nor
	// denied.
	externalIngressOutcomeUndecided = "undecided"
)

var externalIngressRequestsTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "agentmesh_node_external_ingress_requests_total",
		Help: "External HTTP ingress requests received from enrolled routers over /mesh/ingress/1.0.0, by auth mode and outcome",
	},
	[]string{"mode", "outcome"},
)

func init() {
	for _, mode := range []string{api.IngressAuthModeStringEdge, api.IngressAuthModeStringPassthrough, "unknown"} {
		for _, outcome := range []string{
			externalIngressOutcomeAllow,
			externalIngressOutcomeDeny,
			externalIngressOutcomeUnauthenticated,
			externalIngressOutcomeNotFound,
			externalIngressOutcomeRateLimited,
			externalIngressOutcomeInvalid,
			externalIngressOutcomeUndecided,
		} {
			externalIngressRequestsTotal.WithLabelValues(mode, outcome)
		}
	}
}

// routerIngressURLs returns the sorted, deduplicated public ingress base URLs
// advertised by routers in this node's catalog.
func (n *AgentMeshNode) routerIngressURLs() []string {
	cands := n.routerCandidates()
	seen := make(map[string]bool, len(cands))
	var out []string
	for _, c := range cands {
		u := strings.TrimSuffix(strings.TrimSpace(c.IngressURL), "/")
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// RouterIngressURLs returns the sorted, deduplicated public ingress base URLs
// advertised by routers in this node's catalog.
func (n *AgentMeshNode) RouterIngressURLs() []string {
	return n.routerIngressURLs()
}

// PreferredRouterIngressURL returns the preferred public ingress base URL for
// this node, preferring a router the node is currently attached to before
// falling back to any router in the catalog that advertises an ingress_url.
func (n *AgentMeshNode) PreferredRouterIngressURL() string {
	var attachedURLs []string
	for _, c := range n.routerCandidates() {
		u := strings.TrimSuffix(strings.TrimSpace(c.IngressURL), "/")
		if u == "" || !n.isAttached(c.ID) {
			continue
		}
		if !slices.Contains(attachedURLs, u) {
			attachedURLs = append(attachedURLs, u)
		}
	}
	if len(attachedURLs) > 0 {
		sort.Strings(attachedURLs)
		return attachedURLs[0]
	}
	if urls := n.routerIngressURLs(); len(urls) > 0 {
		return urls[0]
	}
	return ""
}

// logIngressURLs logs the public HTTP ingress URLs for a registered service
// whenever routers in the catalog advertise an ingress_url.
func (n *AgentMeshNode) logIngressURLs(info *api.ServiceInfo) {
	if info == nil || info.GetIngress() == nil {
		return
	}
	typeStr, err := api.ServiceTypeToString(info.GetType())
	if err != nil {
		return
	}
	modeStr, err := api.IngressAuthModeToString(api.EffectiveIngressAuthMode(info.GetIngress()))
	if err != nil {
		modeStr = api.IngressAuthModeStringEdge
	}
	pid, err := n.localPeerID()
	if err != nil || pid == "" {
		return
	}
	urls := n.routerIngressURLs()
	if len(urls) == 0 {
		logger.Infow("[Ingress] Service configured for ingress; no router currently advertises an ingress_url", "target", typeStr+"://"+info.GetName(), "mode", modeStr)
		return
	}
	for _, base := range urls {
		logger.Infow("[Ingress] Public ingress URL", "target", typeStr+"://"+info.GetName(), "mode", modeStr, "url", base+"/"+pid.String()+"/"+typeStr+"/"+info.GetName())
	}
}

// StartExternalIngressServer starts the HTTP-over-libp2p server on
// api.IngressProtocolID (/mesh/ingress/1.0.0) that receives external HTTP
// requests forwarded by enrolled routers. The listener is built on routerHost,
// so a stream from any peer that did not authenticate as a router is reset at
// the gate before the HTTP server reads it; the handler's X-Mesh-Biscuit check
// below is the second, independent layer.
func (n *AgentMeshNode) StartExternalIngressServer(ctx context.Context) error {
	gated := &routerHost{meshHost{Host: n.Host, n: n}}
	listener, err := gostream.Listen(gated, api.IngressProtocolID)
	if err != nil {
		return err
	}

	server := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		Handler:           n.externalIngressHandler(),
	}

	n.startBackground(func() {
		logger.Infow("[Ingress] Starting external ingress HTTP server", "protocol", api.IngressProtocolID)
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			logger.Errorw("[Ingress] External ingress server error", "error", err)
		}
	})

	n.startBackground(func() {
		<-ctx.Done()
		if err := server.Close(); err != nil {
			logger.Errorw("[Ingress] Failed to close external ingress server", "error", err)
		}
		if err := listener.Close(); err != nil {
			logger.Errorw("[Ingress] Failed to close external ingress listener", "error", err)
		}
	})

	return nil
}

func (n *AgentMeshNode) externalIngressHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.restoreFrozen.Load() {
			http.Error(w, "Service Unavailable: Post-Restore Entropy Gate Frozen", http.StatusServiceUnavailable)
			return
		}
		rc := &readCloserWithCount{ReadCloser: r.Body}
		// The router caps the body on its public listener; cap it here too so
		// the node does not take the router's word for it.
		r.Body = http.MaxBytesReader(w, rc, api.MaxIngressBodyBytes)
		wc := &responseWriterWithCount{ResponseWriter: w, statusCode: http.StatusOK}
		w = wc

		var remotePeer peer.ID
		var target string
		modeMetric := "unknown"

		defer func() {
			peerIDStr := ""
			if remotePeer != "" {
				peerIDStr = remotePeer.String()
			}
			finalTarget := target
			if finalTarget == "" {
				finalTarget = "unauthenticated_or_failed"
			}
			logger.Infow("Stream Accounting",
				"peer_id", peerIDStr,
				"target", finalTarget,
				"protocol", string(api.IngressProtocolID),
				"bytes_read", rc.bytesRead.Load(),
				"bytes_written", wc.bytesWritten.Load(),
			)
		}()

		path := r.URL.Path
		if api.HasDotSegment(path) || strings.Contains(path, "//") || strings.Contains(path, "\\") {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeInvalid).Inc()
			http.Error(w, "Invalid path", http.StatusBadRequest)
			return
		}
		parts := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 3)
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeInvalid).Inc()
			http.Error(w, "Invalid path", http.StatusBadRequest)
			return
		}
		serviceTypeStr := strings.ToLower(parts[0])
		serviceName := parts[1]
		upstreamPath := ""
		if len(parts) > 2 {
			upstreamPath = parts[2]
		}

		serviceType, err := api.ParseServiceType(serviceTypeStr)
		if err != nil {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeInvalid).Inc()
			http.Error(w, "Invalid service type", http.StatusBadRequest)
			return
		}
		if !api.IsInboundServiceType(serviceType) {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeNotFound).Inc()
			http.Error(w, "Service not found", http.StatusNotFound)
			return
		}

		remotePeer, err = peer.Decode(r.RemoteAddr)
		if err != nil {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeInvalid).Inc()
			http.Error(w, "Invalid remote peer", http.StatusBadRequest)
			return
		}
		if n.revocations.IsPeerIDBanned(remotePeer) {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
			logger.Warnw("[ExternalIngress] Refusing banned peer", "peer_id", remotePeer)
			refuse(w, http.StatusForbidden, "Peer is revoked", proxyStatusDenied)
			return
		}
		if n.externalIngressLimiter != nil && !n.externalIngressLimiter.Allow(remotePeer.String()) {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeRateLimited).Inc()
			logger.Warnw("[ExternalIngress] Rate limit exceeded for router", "peer_id", remotePeer)
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}

		authStartedAt := time.Now()
		// Verify the forwarding peer is an enrolled, non-revoked router holding
		// role("mesh:role:router") bound to remotePeer in Block 0.
		routerBiscuitHeader := r.Header.Get(api.HeaderMeshBiscuit)
		if routerBiscuitHeader == "" {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeUnauthenticated).Inc()
			http.Error(w, "Missing X-Mesh-Biscuit header", http.StatusUnauthorized)
			return
		}
		routerBiscuitBytes, err := identity.DecodeBase64Biscuit(routerBiscuitHeader)
		if err != nil {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeInvalid).Inc()
			http.Error(w, "Invalid X-Mesh-Biscuit encoding", http.StatusBadRequest)
			return
		}
		routerClaims, err := n.VerifyLocalBiscuit(routerBiscuitBytes)
		if err != nil {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
			logger.Warnw("[ExternalIngress] Router biscuit verification failed", "peer_id", remotePeer, "error", err)
			refuse(w, http.StatusForbidden, "Router authentication failed", proxyStatusDenied)
			return
		}
		if err := identity.RequireAuthorityBinding(routerClaims.Biscuit, remotePeer); err != nil {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
			logger.Warnw("[ExternalIngress] Router biscuit binding mismatch", "peer_id", remotePeer, "error", err)
			refuse(w, http.StatusForbidden, "Router authentication failed", proxyStatusDenied)
			return
		}
		if !slices.Contains(routerClaims.Roles, api.RoleRouter) {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
			logger.Warnw("[ExternalIngress] Peer lacks the router role", "peer_id", remotePeer, "role", api.RoleRouter, "protocol", api.IngressProtocolID)
			refuse(w, http.StatusForbidden, "Forbidden: only enrolled routers may forward external ingress", proxyStatusDenied)
			return
		}

		if n.services == nil {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeInvalid).Inc()
			logger.Error("[ExternalIngress] Service registry not initialized")
			http.Error(w, "Service registry not initialized", http.StatusServiceUnavailable)
			return
		}
		svc, ok := n.services.GetTyped(serviceType, serviceName)
		if !ok || svc.Handler() == nil {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeNotFound).Inc()
			http.Error(w, "Service not found", http.StatusNotFound)
			return
		}
		ing := svc.Info().GetIngress()
		if ing == nil {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeNotFound).Inc()
			logger.Warnw("[ExternalIngress] Refusing external ingress to internal-only service", "target", serviceTypeStr+"://"+truncateForLog(serviceName), "router_peer_id", remotePeer)
			http.Error(w, "Service not found", http.StatusNotFound)
			return
		}
		if gate, ok := svc.(ExternalIngressGate); ok && !gate.ExternalIngressAllowed() {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeNotFound).Inc()
			http.Error(w, "Service not found", http.StatusNotFound)
			return
		}

		effectiveMode := api.EffectiveIngressAuthMode(ing)
		modeStr, err := api.IngressAuthModeToString(effectiveMode)
		if err != nil {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
			refuse(w, http.StatusForbidden, "Unsupported service ingress auth mode", proxyStatusConfigurationError)
			return
		}
		modeMetric = modeStr

		if wireMode := strings.TrimSpace(r.Header.Get(api.HeaderMeshIngress)); wireMode != "" && wireMode != modeStr {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
			logger.Warnw("[ExternalIngress] Router sent an ingress mode the service is not configured for", "router_peer_id", remotePeer, "requested_mode", truncateForLog(wireMode), "target", serviceTypeStr+"://"+serviceName, "mode", modeStr)
			refuse(w, http.StatusForbidden, "Ingress auth mode mismatch", proxyStatusDenied)
			return
		}

		target = serviceTypeStr + "://" + serviceName
		backendPath := "/" + upstreamPath

		// The router checked this node's role ceiling before it forwarded; check
		// it here too, against this node's own credential and the mesh policy
		// it holds, so a router that skips the check exposes nothing.
		if err := n.requireOwnIngressGrant(serviceTypeStr, serviceName, modeStr); err != nil {
			if stopped, transient := authorizerLimit(err); stopped {
				externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeUndecided).Inc()
				logger.Warnw("[ExternalIngress] Own ingress grant undecided", "target", target, "router_peer_id", remotePeer, "error", err)
				status := http.StatusInternalServerError
				if transient {
					status = http.StatusGatewayTimeout
				}
				refuse(w, status, "Authorization undecided", proxyStatusDestinationUnreachable)
				return
			}
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
			logger.Warnw("[ExternalIngress] Refusing ingress the node's role does not grant", "mode", modeStr, "target", target, "router_peer_id", remotePeer, "error", err)
			refuse(w, http.StatusForbidden, "Forbidden: this node's role does not grant external ingress for the service", proxyStatusDenied)
			return
		}

		if effectiveMode == api.IngressAuthMode_INGRESS_AUTH_MODE_PASSTHROUGH {
			streamTags := tagsFromVerifiedClaims(routerClaims)
			if !slices.Contains(streamTags.PeerIDs, remotePeer.String()) {
				streamTags.PeerIDs = append(streamTags.PeerIDs, remotePeer.String())
			}
			reqCtx, cleanupStream, revoked := n.registerHTTPStream(w, r, streamTags, authStartedAt)
			if revoked {
				externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
				refuse(w, http.StatusForbidden, "Authorization revoked", proxyStatusDenied)
				return
			}
			defer cleanupStream()

			sanitizeInboundConnectionHeaders(r.Header)
			api.SanitizeExternalIngressHeaders(r.Header, false)
			r.Header.Set(api.HeaderPeerID, remotePeer.String())
			r.Header.Set(api.HeaderMeshIngress, api.IngressAuthModeStringPassthrough)
			r.Header.Set(api.HeaderMeshOrigin, api.MeshOriginExternalIngress)

			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeAllow).Inc()
			logger.Infow("Border Crossing",
				"direction", "inbound",
				"protocol", string(api.IngressProtocolID),
				"mode", api.IngressAuthModeStringPassthrough,
				"router_peer_id", remotePeer.String(),
				"target", target,
				"method", r.Method,
				"path", backendPath,
			)
			rewriteExternalIngressRequestPath(r, parts, upstreamPath)
			outReq := r.WithContext(reqCtx)
			if serviceType == api.ServiceType_SERVICE_TYPE_MCP {
				canonicalTarget := api.CanonicalServiceKey(target)
				var manifestSources [][]byte
				if svc.Info() != nil && len(svc.Info().GetToolManifestSha256()) > 0 {
					manifestSources = append(manifestSources, svc.Info().GetToolManifestSha256())
				}
				if d, ok := n.GetPinnedMCPToolManifest(canonicalTarget); ok {
					manifestSources = append(manifestSources, d[:])
				}
				pinnedDigest, hasPin, mergeErr := identity.MergePinnedToolManifests(manifestSources...)
				if mergeErr != nil {
					externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
					refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
					return
				}
				if hasPin {
					n.serveHTTPMCPWithPinnedDigest(w, outReq, canonicalTarget, remotePeer.String(), pinnedDigest, svc.Handler())
					return
				}
			}
			svc.Handler().ServeHTTP(w, outReq)
			return
		}

		// INGRESS_AUTH_MODE_EDGE: an enrolled router may fetch the public A2A
		// AgentCard without caller credentials so external A2A clients can
		// discover SecuritySchemes before authenticating.
		callerBiscuitHeader := strings.TrimSpace(r.Header.Get(api.HeaderMeshIngressCallerBiscuit))
		if serviceType == api.ServiceType_SERVICE_TYPE_A2A &&
			r.Method == http.MethodGet &&
			upstreamPath == a2aAgentCardPath &&
			callerBiscuitHeader == "" {
			sanitizeInboundConnectionHeaders(r.Header)
			api.SanitizeExternalIngressHeaders(r.Header, true)
			r.Header.Set(api.HeaderPeerID, remotePeer.String())
			r.Header.Set(api.HeaderMeshIngress, api.IngressAuthModeStringEdge)
			r.Header.Set(api.HeaderMeshOrigin, api.MeshOriginExternalIngress)

			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeAllow).Inc()
			logger.Infow("Border Crossing",
				"direction", "inbound",
				"protocol", string(api.IngressProtocolID),
				"mode", api.IngressAuthModeStringEdge,
				"router_peer_id", remotePeer.String(),
				"principal", "anonymous:agent-card",
				"target", target,
				"method", r.Method,
				"path", backendPath,
			)
			rewriteExternalIngressRequestPath(r, parts, upstreamPath)
			svc.Handler().ServeHTTP(w, r)
			return
		}

		if callerBiscuitHeader == "" {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeUnauthenticated).Inc()
			logger.Warnw("[ExternalIngress] Missing caller biscuit on edge ingress request", "router_peer_id", remotePeer, "target", target)
			http.Error(w, "Missing caller credentials on edge ingress request", http.StatusUnauthorized)
			return
		}

		callerBiscuitBytes, err := identity.DecodeBase64Biscuit(callerBiscuitHeader)
		if err != nil {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeInvalid).Inc()
			logger.Warnw("[ExternalIngress] Invalid caller biscuit encoding", "router_peer_id", remotePeer, "target", target, "error", err)
			http.Error(w, "Invalid caller biscuit encoding", http.StatusBadRequest)
			return
		}
		verifiedCaller, err := n.VerifyLocalBiscuit(callerBiscuitBytes)
		if err != nil {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
			logger.Warnw("[ExternalIngress] Caller biscuit verification failed", "router_peer_id", remotePeer, "target", target, "error", err)
			refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
			return
		}

		now := time.Now()
		auditorFloorRank := n.auditorTierFloorForPeers(verifiedCaller.PeerIDs(), now)
		minCallerTier := svc.Info().GetMinCallerHwTier()
		reqCallerCaps := svc.Info().GetRequiredCallerHwCaps()
		if minCallerTier != api.HardwareTier_HARDWARE_TIER_UNSPECIFIED {
			isDelegated := verifiedCaller.ActorNodePeerID != "" && verifiedCaller.NodePeerID == ""
			if !verifiedCaller.HasHWTier || (isDelegated && !verifiedCaller.HasActorHWTier) {
				externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
				logger.Warnf("[ExternalIngress] Caller missing hardware tier attestation for %s (requires %s)", target, api.HardwareTierName(minCallerTier))
				refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
				return
			}
			effRank := verifiedCaller.EffectiveHWRank
			if auditorFloorRank > effRank {
				effRank = auditorFloorRank
			}
			if !api.HardwareTierMeetsMin(effRank, minCallerTier) {
				externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
				logger.Warnf("[ExternalIngress] Caller effective hardware rank %d does not satisfy service min_caller_hw_tier %v for %s", effRank, minCallerTier, target)
				refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
				return
			}
		}
		if reqCallerCaps != 0 && !api.HardwareCapMaskSatisfies(verifiedCaller.EffectiveHWCapMask, reqCallerCaps) {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
			logger.Warnf("[ExternalIngress] Caller effective hardware capabilities 0x%x do not satisfy required 0x%x for %s", verifiedCaller.EffectiveHWCapMask, reqCallerCaps, target)
			refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
			return
		}

		evalParams, err := n.buildExternalIngressEvalParams(serviceTypeStr, serviceName, r.Method, backendPath, ing.GetAllow())
		if err != nil {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
			logger.Warnw("[ExternalIngress] Failed to build evaluation context", "router_peer_id", remotePeer, "target", target, "principal", verifiedCaller.Principal(), "error", err)
			refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusConfigurationError)
			return
		}
		evalParams.AuditorTierFloorRank = auditorFloorRank
		evalParams.RequireHWPoP = api.HardwareTierRequiresHWPoP(minCallerTier)
		evalParams.HWPoPTarget = canonicalHTTPTarget(target+backendPath, r.URL.RawQuery)
		evalParams.HWPoPNonceCache = n.getHWPoPNonceCache()
		evalParams.TargetFlowRoles = svc.Info().GetFlowRoles()
		evalParams.TargetScope = api.CanonicalServiceKey(target)
		evalParams.DeclassifyNonceCache = n.getDeclassifyNonceCache()
		evalParams.Now = now

		if serviceType == api.ServiceType_SERVICE_TYPE_MCP {
			preParams := evalParams
			preParams.AllowMCPStreamInit = true
			preParams.HWPoPPreCheckOnly = true
			if _, authErr := identity.AuthorizeIngressDelegatedBiscuit(verifiedCaller, preParams); authErr != nil {
				externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
				logger.Warnw("[ExternalIngress] Pre-body MCP AuthZ failed", "router_peer_id", remotePeer, "target", target, "principal", verifiedCaller.Principal(), "error", authErr)
				refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
				return
			}
			mcpTool, allowInit, bodyErr := api.InspectMCPHTTPRequestBody(r, api.DefaultMaxMCPBodyInspectBytes)
			if bodyErr != nil {
				externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
				logger.Warnw("[ExternalIngress] MCP body inspection failed", "router_peer_id", remotePeer, "target", target, "principal", verifiedCaller.Principal(), "error", bodyErr)
				refuse(w, http.StatusRequestEntityTooLarge, bodyErr.Error(), proxyStatusDenied)
				return
			}
			evalParams.MCPTool = mcpTool
			evalParams.AllowMCPStreamInit = allowInit
		}

		callerRes, err := identity.AuthorizeIngressDelegatedBiscuit(verifiedCaller, evalParams)
		if err != nil {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
			logger.Warnw("[ExternalIngress] AuthZ denied", "router_peer_id", remotePeer, "target", target, "principal", verifiedCaller.Principal(), "error", err)
			refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
			return
		}

		sanitizeInboundConnectionHeaders(r.Header)
		api.SanitizeExternalIngressHeaders(r.Header, true)
		r.Header.Set(api.HeaderPeerID, remotePeer.String())
		r.Header.Set(api.HeaderMeshIngress, api.IngressAuthModeStringEdge)
		r.Header.Set(api.HeaderMeshOrigin, api.MeshOriginExternalIngress)
		if callerRes.Principal != "" {
			r.Header.Set(api.HeaderMeshPrincipal, callerRes.Principal)
		}
		if len(callerRes.Roles) > 0 {
			r.Header.Set(api.HeaderMeshRoles, strings.Join(callerRes.Roles, ","))
		}
		if formattedClaims := api.FormatClaims(callerRes.Claims); formattedClaims != "" {
			r.Header.Set(api.HeaderMeshClaims, formattedClaims)
		}
		if formattedLabels := api.FormatLabels(callerRes.Labels); formattedLabels != "" {
			r.Header.Set(api.HeaderMeshLabels, formattedLabels)
		}
		if callerRes.ActorNodeID != "" {
			r.Header.Set(api.HeaderMeshActorNode, callerRes.ActorNodeID)
		}
		if callerRes.TaskName != "" {
			r.Header.Set(api.HeaderMeshTask, callerRes.TaskName)
		}

		externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeAllow).Inc()
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"protocol", string(api.IngressProtocolID),
			"mode", api.IngressAuthModeStringEdge,
			"router_peer_id", remotePeer.String(),
			"actor_node", callerRes.ActorNodeID,
			"principal", callerRes.Principal,
			"roles", callerRes.Roles,
			"claims", api.FormatClaims(callerRes.Claims),
			"labels", api.FormatLabels(callerRes.Labels),
			"task", callerRes.TaskName,
			"target", target,
			"method", r.Method,
			"path", backendPath,
		)

		streamTags := mergeTokenCacheTags(tagsFromVerifiedClaims(verifiedCaller), tagsFromVerifiedClaims(routerClaims))
		if !slices.Contains(streamTags.PeerIDs, remotePeer.String()) {
			streamTags.PeerIDs = append(streamTags.PeerIDs, remotePeer.String())
		}
		reqCtx, cleanupStream, revoked := n.registerHTTPStream(w, r, streamTags, authStartedAt)
		if revoked {
			externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
			refuse(w, http.StatusForbidden, "Authorization revoked", proxyStatusDenied)
			return
		}
		defer cleanupStream()
		if len(callerBiscuitBytes) > 0 {
			reqCtx = WithCallerBiscuit(reqCtx, callerBiscuitBytes)
		}

		rewriteExternalIngressRequestPath(r, parts, upstreamPath)
		outReq := r.WithContext(reqCtx)
		if serviceType == api.ServiceType_SERVICE_TYPE_MCP {
			canonicalTarget := api.CanonicalServiceKey(target)
			var manifestSources [][]byte
			if len(svc.Info().GetToolManifestSha256()) > 0 {
				manifestSources = append(manifestSources, svc.Info().GetToolManifestSha256())
			}
			if d, ok := n.GetPinnedMCPToolManifest(canonicalTarget); ok {
				manifestSources = append(manifestSources, d[:])
			}
			for _, tr := range verifiedCaller.TaskRules {
				if d := tr.GetPinnedToolManifests()[canonicalTarget]; len(d) > 0 {
					manifestSources = append(manifestSources, d)
				}
			}
			auth, aErr := verifiedCaller.NewAuthorizer(n.BiscuitTimeout)
			if aErr != nil {
				externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
				refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
				return
			}
			if authManifests, mErr := identity.ExtractAuthorityToolManifests(auth); mErr != nil {
				externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
				refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
				return
			} else if d, ok := authManifests[canonicalTarget]; ok {
				manifestSources = append(manifestSources, d[:])
			}
			pinnedDigest, hasPin, mergeErr := identity.MergePinnedToolManifests(manifestSources...)
			if mergeErr != nil {
				externalIngressRequestsTotal.WithLabelValues(modeMetric, externalIngressOutcomeDeny).Inc()
				refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
				return
			}
			if hasPin {
				n.serveHTTPMCPWithPinnedDigest(w, outReq, canonicalTarget, remotePeer.String(), pinnedDigest, svc.Handler())
				return
			}
		}
		svc.Handler().ServeHTTP(w, outReq)
	})
}

// requireOwnIngressGrant checks that this node's own credential, under the
// mesh policy it holds, grants exposing svcType://svcName on external ingress
// in mode: the same check the router runs before it forwards, repeated here
// so that the node does not depend on the router having run it.
func (n *AgentMeshNode) requireOwnIngressGrant(svcType, svcName, mode string) error {
	token := n.GetIdentity()
	if len(token) == 0 {
		return errors.New("node holds no credential")
	}
	now := time.Now()
	opts := n.scopedVerifyOptions(now)
	if len(opts.TrustedTier0) == 0 && len(opts.TrustedLegacy) == 0 {
		return errors.New("no trusted control plane keys loaded")
	}
	pid, err := n.localPeerID()
	if err != nil {
		return err
	}
	parsed, _, key, _, _, tier1Cert, err := identity.VerifyBiscuitWithScopeAuthorizer(token, pid, n.BiscuitTimeout, opts)
	if err != nil {
		return fmt.Errorf("own credential: %w", err)
	}
	if n.IsBiscuitRevoked(parsed.Biscuit) {
		return errors.New("own credential is revoked")
	}
	var tier1Scope *api.IssuerScopeConstraints
	if tier1Cert != nil {
		tier1Scope = tier1Cert.GetScope()
	}
	n.MeshPolicyMu.RLock()
	meshRules := n.MeshPolicyRules
	n.MeshPolicyMu.RUnlock()
	auditorFloorRank := n.auditorTierFloorForPeers([]string{pid.String()}, now)
	return identity.RequireIngressWithKey(parsed.Biscuit, key, svcType, svcName, mode, meshRules, auditorFloorRank, n.BiscuitTimeout, tier1Scope)
}

func (n *AgentMeshNode) buildExternalIngressEvalParams(serviceType, serviceName, method, path string, allow []string) (identity.IngressEvalParams, error) {
	pol, err := n.meshPolicy()
	if err != nil {
		return identity.IngressEvalParams{}, err
	}
	var requireTaskScope bool
	var maxTaskTTL time.Duration
	if n.nodeConfig != nil {
		requireTaskScope = n.nodeConfig.RequireTaskScope
		maxTaskTTL = n.nodeConfig.MaxTaskTTL
	}
	return identity.IngressEvalParams{
		ServiceType:      serviceType,
		ServiceName:      serviceName,
		Method:           method,
		Path:             path,
		TargetFacts:      pol.TargetFacts,
		MeshPolicyRules:  pol.MeshRules,
		LocalPolicies:    pol.LocalPolicies,
		LocalChecks:      pol.LocalChecks,
		LocalRules:       pol.LocalRules,
		Allow:            allow,
		RequireTaskScope: requireTaskScope,
		MaxTaskTTL:       maxTaskTTL,
		Timeout:          n.BiscuitTimeout,
	}, nil
}

func rewriteExternalIngressRequestPath(r *http.Request, parts []string, upstreamPath string) {
	if upstreamPath == "" {
		r.URL.Path = "/"
		if len(parts) == 2 {
			r.Header.Set(api.HeaderMeshNoTrailingSlash, "true")
		}
	} else {
		r.URL.Path = "/" + upstreamPath
	}
	r.URL.RawPath = ""
}
