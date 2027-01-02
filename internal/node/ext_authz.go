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
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/envoy"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	// ExtProcMethodPath is the gRPC HTTP/2 path for Envoy ExternalProcessor.Process.
	ExtProcMethodPath = envoy.ExtProcMethodPath

	// upstreamCredentialTransportRule is the reason of a refused check: the
	// answer would carry the credential of an egress destination, and the
	// transport does not authenticate the caller as the gateway.
	upstreamCredentialTransportRule = "the upstream credential is returned only over the Unix socket (--socket-path) or to a verified client certificate (--tls-ca)"

	// borderJWTTransportRule is the reason of a refused request for a border
	// JWT at /oauth/token, on the same condition.
	borderJWTTransportRule = "a border JWT is returned only over the Unix socket (--socket-path) or to a verified client certificate (--tls-ca)"
)

type extAuthzCheckInput = envoy.CheckInput
type extAuthzCheckResult = envoy.CheckResult

// newNodeEnvoyGateway creates an Envoy ext_authz + ext_proc GatewayServer backed
// by this node's Biscuit PDP and credential broker.
func newNodeEnvoyGateway(node *AgentMeshNode) *envoy.GatewayServer {
	gw := envoy.NewGatewayServer(func(ctx context.Context, in envoy.CheckInput) envoy.CheckResult {
		return evaluateExtAuthz(ctx, node, in)
	})
	gw.TrustedTransport = fromTrustedTransport
	gw.OnRefusal = func(stage, reason string, in envoy.CheckInput) {
		logger.Warnw("ExtProc refused",
			"stage", stage,
			"reason", reason,
			"method", in.Method,
			"host", in.Host,
			"path", in.Path,
		)
	}
	return gw
}

func handleExtAuthzHTTP(node *AgentMeshNode, w http.ResponseWriter, r *http.Request) {
	newNodeEnvoyGateway(node).HandleExtAuthzHTTP(w, r)
}

func inspectMCPHTTPRequestBody(r *http.Request) (string, bool, error) {
	return envoy.InspectMCPHTTPRequestBody(r)
}

func evaluateExtAuthz(ctx context.Context, node *AgentMeshNode, in extAuthzCheckInput) extAuthzCheckResult {
	if node == nil {
		return extAuthzCheckResult{
			Allowed:    false,
			HTTPStatus: http.StatusServiceUnavailable,
			Message:    "Service Unavailable: Node Not Initialized",
		}
	}
	if node.restoreFrozen.Load() {
		return extAuthzCheckResult{
			Allowed:    false,
			HTTPStatus: http.StatusServiceUnavailable,
			Message:    "Service Unavailable: Post-Restore Entropy Gate Frozen",
		}
	}

	rawBiscuit, fromBiscuit, status, err := extractAndVerifyExtAuthzBiscuit(ctx, node, in.Headers)
	if err != nil {
		logger.Warnw("ExtAuthz denied",
			"stage", "credential",
			"method", in.Method,
			"host", in.Host,
			"path", in.Path,
			"status", status,
			"reason", err.Error(),
		)
		return extAuthzCheckResult{
			Allowed:    false,
			HTTPStatus: status,
			Message:    err.Error(),
		}
	}

	claims, err := node.VerifyLocalBiscuit(rawBiscuit)
	if err != nil {
		logger.Warnw("ExtAuthz denied",
			"stage", "verify_biscuit",
			"method", in.Method,
			"host", in.Host,
			"path", in.Path,
			"status", http.StatusForbidden,
			"reason", err.Error(),
		)
		return extAuthzCheckResult{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			Message:    fmt.Sprintf("Forbidden: %v", err),
		}
	}

	rawPath := in.Path
	if idx := strings.IndexByte(rawPath, '?'); idx >= 0 {
		rawPath = rawPath[:idx]
	}
	if rawPath != "" && (!api.IsSafeRequestHTTPPath(rawPath) || strings.Contains(rawPath, "//") || strings.Contains(rawPath, "\\")) {
		logger.Warnw("ExtAuthz denied",
			"stage", "path_validation",
			"method", in.Method,
			"host", in.Host,
			"path", in.Path,
			"status", http.StatusBadRequest,
			"reason", "unsafe request path",
		)
		return extAuthzCheckResult{
			Allowed:    false,
			HTTPStatus: http.StatusBadRequest,
			Message:    "Bad Request: unsafe request path",
		}
	}

	target, reqPath := resolveExtAuthzTarget(node, in)
	if target == "" {
		logger.Warnw("ExtAuthz denied",
			"stage", "target_resolution",
			"method", in.Method,
			"host", in.Host,
			"path", in.Path,
			"header_keys", sortedHeaderKeys(in.Headers),
			"status", http.StatusForbidden,
			"reason", "unable to resolve target service",
		)
		return extAuthzCheckResult{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			Message:    "Forbidden: unable to resolve target service",
		}
	}

	if slices.Contains(claims.Roles, api.RoleRouter) {
		logger.Warnw("ExtAuthz denied",
			"stage", "router_role",
			"method", in.Method,
			"host", in.Host,
			"path", in.Path,
			"target", target,
			"status", http.StatusForbidden,
			"reason", "router biscuits cannot be used as ext_authz caller credentials",
		)
		return extAuthzCheckResult{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			Message:    "Forbidden: router biscuits cannot be used as ext_authz caller credentials",
		}
	}

	// Never trust an inbound X-Mesh-Peer-Id header. Unattenuated standing node
	// Biscuits (len(claims.TaskRules) == 0) must be bound to this local node's
	// peer ID; task-attenuated Biscuits (len(claims.TaskRules) > 0) presented
	// through an HTTP gateway PEP use the verified Block 0 client_peer_id.
	localPID, pErr := node.localPeerID()
	if pErr != nil || localPID == "" {
		logger.Warnw("ExtAuthz denied",
			"stage", "no_peer_id",
			"method", in.Method,
			"host", in.Host,
			"path", in.Path,
			"target", target,
			"status", http.StatusServiceUnavailable,
			"reason", "node has no peer ID",
		)
		return extAuthzCheckResult{
			Allowed:    false,
			HTTPStatus: http.StatusServiceUnavailable,
			Message:    "Service Unavailable: Node has no peer ID",
		}
	}
	callerPeer := localPID
	if len(claims.TaskRules) > 0 && claims.ClientPeerID != "" {
		pid, decErr := peer.Decode(claims.ClientPeerID)
		if decErr != nil {
			logger.Warnw("ExtAuthz denied",
				"stage", "client_peer_id",
				"method", in.Method,
				"host", in.Host,
				"path", in.Path,
				"target", target,
				"status", http.StatusBadRequest,
				"reason", decErr.Error(),
			)
			return extAuthzCheckResult{
				Allowed:    false,
				HTTPStatus: http.StatusBadRequest,
				Message:    "Invalid client_peer_id in token",
			}
		}
		callerPeer = pid
	}
	isLocal := callerPeer == localPID

	method := in.Method
	if method == "" {
		method = http.MethodGet
	}
	if reqPath == "" {
		reqPath = "/"
	}
	isTwoPassMCPPreCheck := in.HeadersOnly && strings.HasPrefix(target, api.MCPServicePrefix) && strings.EqualFold(method, http.MethodPost) && in.MCPTool == ""
	reqCtx := RequestContext{
		PeerID:             callerPeer,
		Protocol:           "ext_authz",
		Target:             api.CanonicalServiceKey(target),
		TargetScope:        api.CanonicalServiceKey(target),
		MCPTool:            in.MCPTool,
		AllowMCPStreamInit: in.AllowMCPStreamInit,
		PreCheckOnly:       isTwoPassMCPPreCheck,
		HTTP:               &HTTPRequestFacts{Method: method, Path: reqPath},
		Local:              isLocal,
	}
	if attr, ok := CallerAttributionFromContext(ctx); ok && attr.TaintDomainID != 0 {
		reqCtx.TaintDomainID = attr.TaintDomainID
	}
	if after, ok := strings.CutPrefix(target, api.EgressServicePrefix); ok {
		reqCtx.Egress = &EgressFacts{Host: after, Port: 443}
		if node.services != nil {
			if svc, ok := node.services.GetTyped(api.ServiceType_SERVICE_TYPE_EGRESS, after); ok {
				if ef := egressFactsFor(svc); ef != nil {
					reqCtx.Egress = ef
				}
			}
		}
	}
	if err := node.VerifyBiscuitToken(rawBiscuit, reqCtx); err != nil {
		logger.Warnw("ExtAuthz denied",
			"stage", "verify_token",
			"method", method,
			"host", in.Host,
			"path", in.Path,
			"target", target,
			"status", http.StatusForbidden,
			"reason", err.Error(),
		)
		return extAuthzCheckResult{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			Message:    fmt.Sprintf("Forbidden: %v", err),
		}
	}
	// Envoy ext_authz / ext_proc evaluates HTTP bearer credentials (no libp2p
	// Noise/TLS transport binding). Enforce tp_hw_pop whenever the role or
	// target egress/service policy requires hardware proof-of-possession.
	if fromBiscuit {
		now := time.Now()
		svcType, svcName := api.ParseServiceTarget(target)
		rawQuery := ""
		if idx := strings.IndexByte(in.Path, '?'); idx >= 0 {
			rawQuery = in.Path[idx+1:]
		}
		popTarget := canonicalHTTPTarget(target+reqPath, rawQuery)
		node.MeshPolicyMu.RLock()
		meshRules := node.MeshPolicyRules
		node.MeshPolicyMu.RUnlock()
		auditorFloorRank := node.auditorTierFloorForPeers(claims.PeerIDs(), now)
		forceRequirePoP := false
		if svcType != "" && svcName != "" && node.services != nil {
			if st, err := api.ParseServiceType(svcType); err == nil {
				if svc, ok := node.services.GetTyped(st, svcName); ok && svc.Info() != nil {
					minTier := svc.Info().GetMinCallerHwTier()
					if err := api.ValidateHardwareTier(minTier); err != nil {
						return extAuthzCheckResult{
							Allowed:    false,
							HTTPStatus: http.StatusForbidden,
							Message:    fmt.Sprintf("Forbidden: invalid service min_caller_hw_tier: %v", err),
						}
					}
					forceRequirePoP = api.HardwareTierRequiresHWPoP(minTier)
				}
			}
		}
		if err := identity.EnforceHTTPSHWPoPForTargetWithRequirement(claims, meshRules, auditorFloorRank, svcType, svcName, method, popTarget, forceRequirePoP, isTwoPassMCPPreCheck, now, node.getHWPoPNonceCache(), node.BiscuitTimeout); err != nil {
			return extAuthzCheckResult{
				Allowed:    false,
				HTTPStatus: http.StatusForbidden,
				Message:    fmt.Sprintf("Forbidden: %v", err),
			}
		}
	}

	if in.ExtProcMode != "" {
		logger.Debugw("ExtProc protocol config", "target", target, "method", method, "path", reqPath, "headers_only", in.HeadersOnly, "mode", in.ExtProcMode)
	}

	sealedBiscuit, sErr := identity.SealBiscuitForWire(rawBiscuit)
	if sErr != nil {
		logger.Warnw("ExtAuthz denied",
			"stage", "seal_biscuit",
			"method", method,
			"host", in.Host,
			"path", in.Path,
			"target", target,
			"status", http.StatusInternalServerError,
			"reason", sErr.Error(),
		)
		return extAuthzCheckResult{
			Allowed:    false,
			HTTPStatus: http.StatusInternalServerError,
			Message:    "Internal Server Error: failed to seal credential",
		}
	}
	respHeaders := buildExtAuthzProvenanceHeaders(sealedBiscuit, claims)
	isMeshRoute := false
	if strings.HasPrefix(rawPath, "/mesh/") {
		if route, ok := parseEgressRoute(rawPath); ok && isExtAuthzServiceScheme(route.serviceType) && target == route.serviceType+"://"+route.serviceName {
			isMeshRoute = true
		}
	}
	isLocalService := false
	if node.services != nil {
		switch {
		case strings.HasPrefix(target, api.MCPServicePrefix):
			if _, ok := node.services.GetTyped(api.ServiceType_SERVICE_TYPE_MCP, strings.TrimPrefix(target, api.MCPServicePrefix)); ok {
				isLocalService = true
			}
		case strings.HasPrefix(target, "a2a://"):
			if _, ok := node.services.GetTyped(api.ServiceType_SERVICE_TYPE_A2A, strings.TrimPrefix(target, "a2a://")); ok {
				isLocalService = true
			}
		case strings.HasPrefix(target, "acp://"):
			if _, ok := node.services.GetTyped(api.ServiceType_SERVICE_TYPE_ACP, strings.TrimPrefix(target, "acp://")); ok {
				isLocalService = true
			}
		case strings.HasPrefix(target, api.EgressServicePrefix):
			if _, ok := node.services.GetTyped(api.ServiceType_SERVICE_TYPE_EGRESS, strings.TrimPrefix(target, api.EgressServicePrefix)); ok {
				isLocalService = true
			}
		}
	}
	isMeshAPI := isMeshRoute || strings.HasPrefix(target, api.InferenceServicePrefix)
	if !isMeshAPI && !isLocalService {
		switch {
		case strings.HasPrefix(target, api.MCPServicePrefix),
			strings.HasPrefix(target, "a2a://"),
			strings.HasPrefix(target, "acp://"),
			strings.HasPrefix(target, api.EgressServicePrefix):
			// Remote/gateway-rewritten mesh services (such as kgateway rewriting
			// /mcp/calc -> /mesh/<peer>/mcp/calc or an ingress gateway forwarding
			// to /mesh/<peer>/egress/<dest> after ext_authz) need the sealed
			// X-Mesh-Biscuit on the forwarded request. Local services hosted on
			// this node and plain http:// targets omit X-Mesh-Biscuit.
			isMeshAPI = true
		}
	}
	stripCallerAuth := !isMeshAPI

	var mcpTargetAuth string
	if after, ok := strings.CutPrefix(target, api.MCPServicePrefix); ok && node.services != nil {
		if svc, ok := node.services.GetTyped(api.ServiceType_SERVICE_TYPE_MCP, after); ok {
			if mcpSvc, ok := svc.(*MCPService); ok {
				if bt, ok := mcpSvc.targetBackend(); ok && bt.auth != "" {
					if !in.TrustedTransport {
						logger.Warnw("[ExtAuthz] Check refused", "target", target, "principal", claims.Principal(), "reason", upstreamCredentialTransportRule)
						return extAuthzCheckResult{
							Allowed:    false,
							HTTPStatus: http.StatusForbidden,
							Message:    "Forbidden: " + upstreamCredentialTransportRule,
						}
					}
					mcpTargetAuth = bt.auth
				}
			}
		}
	}

	// During the ext_proc RequestHeaders pre-check on an MCP POST without an
	// extracted tool name, return verified provenance headers (for FULL_DUPLEX_STREAMED
	// gateways that only accept HeaderMutation on RequestHeaders) while deferring
	// backend credential injection until RequestBody is evaluated against TAR
	// allowed_tools.
	if in.HeadersOnly && strings.HasPrefix(target, api.MCPServicePrefix) && strings.EqualFold(method, http.MethodPost) && reqCtx.MCPTool == "" {
		if !isMeshAPI {
			delete(respHeaders, api.HeaderMeshBiscuit)
		}
		return extAuthzCheckResult{
			Allowed:          true,
			HTTPStatus:       http.StatusOK,
			ResponseHeaders:  respHeaders,
			NeedsRequestBody: true,
			StripCallerAuth:  stripCallerAuth,
		}
	}
	if after, ok := strings.CutPrefix(target, api.EgressServicePrefix); ok {
		isLocalEgress := false
		if node.services != nil {
			if svc, ok := node.services.GetTyped(api.ServiceType_SERVICE_TYPE_EGRESS, after); ok {
				if es, ok := svc.(*EgressService); ok {
					isLocalEgress = true
					if es.exchanger != nil {
						// An application on the same host can send this check too.
						// Only the transport tells it from the gateway.
						if !in.TrustedTransport {
							logger.Warnw("[ExtAuthz] Check refused", "target", target, "principal", claims.Principal(), "reason", upstreamCredentialTransportRule)
							return extAuthzCheckResult{
								Allowed:    false,
								HTTPStatus: http.StatusForbidden,
								Message:    "Forbidden: " + upstreamCredentialTransportRule,
							}
						}
						authHdr, _, bErr := es.resolveAuthorization(WithCallerBiscuit(ctx, rawBiscuit))
						if bErr != nil {
							logger.Warnw("ExtAuthz denied",
								"stage", "egress_broker",
								"method", method,
								"host", in.Host,
								"path", in.Path,
								"target", target,
								"status", http.StatusBadGateway,
								"reason", bErr.Error(),
							)
							return extAuthzCheckResult{
								Allowed:    false,
								HTTPStatus: http.StatusBadGateway,
								Message:    fmt.Sprintf("egress credential broker failed: %v", bErr),
							}
						}
						if authHdr != "" {
							respHeaders["Authorization"] = authHdr
						}
					}
				}
			}
		}
		if isLocalEgress && !isMeshRoute {
			// Never forward internal mesh Biscuits or provenance headers to
			// external upstreams served by a local egress PEP.
			stripExtAuthzMeshProvenanceHeaders(respHeaders)
			stripCallerAuth = true
		}
	} else {
		if !isMeshAPI {
			delete(respHeaders, api.HeaderMeshBiscuit)
		}
		if mcpTargetAuth != "" {
			respHeaders["Authorization"] = mcpTargetAuth
		}
	}

	return extAuthzCheckResult{
		Allowed:         true,
		HTTPStatus:      http.StatusOK,
		ResponseHeaders: respHeaders,
		StripCallerAuth: stripCallerAuth,
	}
}

func extractAndVerifyExtAuthzBiscuit(ctx context.Context, node *AgentMeshNode, headers map[string]string) ([]byte, bool, int, error) {
	opts := node.inboundVerifyOptions()
	if rawB64 := strings.TrimSpace(headers[strings.ToLower(api.HeaderMeshBiscuit)]); rawB64 != "" {
		raw, err := decodeBiscuitTokenWithOptions(rawB64, opts)
		if err != nil {
			return nil, true, http.StatusForbidden, fmt.Errorf("invalid %s header: %w", api.HeaderMeshBiscuit, err)
		}
		return raw, true, http.StatusOK, nil
	}

	var bearer string
	for _, h := range []string{strings.ToLower(api.HeaderMeshAuthentication), "authorization"} {
		val := strings.TrimSpace(headers[h])
		if val == "" {
			continue
		}
		parts := strings.SplitN(val, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
			bearer = strings.TrimSpace(parts[1])
			break
		}
	}
	if bearer == "" {
		return nil, false, http.StatusUnauthorized, errors.New("unauthorized: missing Bearer token or X-Mesh-Biscuit header")
	}

	if raw, err := decodeBiscuitTokenWithOptions(bearer, opts); err == nil {
		return raw, true, http.StatusOK, nil
	}
	if isLikelyJWT(bearer) {
		resp, err := node.ExchangeSubjectJWT(ctx, bearer, api.TokenTypeJWT, nil, false)
		if err != nil {
			return nil, false, http.StatusForbidden, fmt.Errorf("JWT token exchange failed: %w", err)
		}
		return resp.GetBiscuitToken(), false, http.StatusOK, nil
	}
	return nil, false, http.StatusForbidden, errors.New("forbidden: unrecognizable credential")
}

func buildExtAuthzProvenanceHeaders(rawBiscuit []byte, claims *identity.VerifiedBiscuitClaims) map[string]string {
	respHeaders := map[string]string{
		api.HeaderMeshBiscuit:   base64.StdEncoding.EncodeToString(rawBiscuit),
		api.HeaderMeshPrincipal: claims.Principal(),
		api.HeaderMeshRoles:     strings.Join(claims.Roles, ","),
		api.HeaderMeshOrigin:    api.MeshOriginGateway,
	}
	if formattedClaims := api.FormatClaims(claims.Claims); formattedClaims != "" {
		respHeaders[api.HeaderMeshClaims] = formattedClaims
	}
	if formattedLabels := api.FormatLabels(claims.Labels); formattedLabels != "" {
		respHeaders[api.HeaderMeshLabels] = formattedLabels
	}
	actorNode := claims.ActorNodePeerID
	if actorNode == "" {
		actorNode = claims.NodePeerID
	}
	if actorNode == "" {
		actorNode = claims.ClientPeerID
	}
	if actorNode != "" {
		respHeaders[api.HeaderMeshActorNode] = actorNode
	}
	if len(claims.TaskRules) > 0 {
		lastRule := claims.TaskRules[len(claims.TaskRules)-1]
		if taskJSON, mErr := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(lastRule); mErr == nil {
			respHeaders[api.HeaderMeshTask] = string(taskJSON)
		}
		if lastRule.GetName() != "" {
			respHeaders[api.HeaderMeshTaskID] = lastRule.GetName()
		}
	}
	return respHeaders
}

func sortedHeaderKeys(headers map[string]string) []string {
	if len(headers) == 0 {
		return nil
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func isExtAuthzServiceScheme(scheme string) bool {
	switch scheme {
	case api.ServiceTypeStringMCP, api.ServiceTypeStringInference, api.ServiceTypeStringA2A, api.ServiceTypeStringEgress, api.ServiceTypeStringACP, "http":
		return true
	default:
		return false
	}
}

func extractHostName(authority string) string {
	h := strings.TrimSpace(authority)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return api.NormalizeMeshHost(h)
}

func parseSchemePathTarget(trimmed string) (target, reqPath string) {
	parts := strings.SplitN(trimmed, "/", 3)
	if len(parts) < 2 {
		return "", ""
	}
	scheme := strings.ToLower(parts[0])
	if !isExtAuthzServiceScheme(scheme) {
		return "", ""
	}
	name := parts[1]
	if scheme == api.ServiceTypeStringEgress {
		name = api.NormalizeMeshHost(name)
	}
	if name == "" {
		return "", ""
	}
	rest := "/"
	if len(parts) == 3 {
		rest = "/" + parts[2]
	}
	return scheme + "://" + name, rest
}

func stripExtAuthzMeshProvenanceHeaders(respHeaders map[string]string) {
	for _, h := range []string{
		api.HeaderMeshBiscuit,
		api.HeaderMeshPrincipal,
		api.HeaderMeshRoles,
		api.HeaderMeshClaims,
		api.HeaderMeshLabels,
		api.HeaderMeshActorNode,
		api.HeaderMeshOrigin,
		api.HeaderMeshTask,
		api.HeaderMeshTaskID,
	} {
		delete(respHeaders, h)
	}
}

func resolveExtAuthzTarget(node *AgentMeshNode, in extAuthzCheckInput) (target, reqPath string) {
	path := in.Path
	if idx := strings.IndexByte(path, '?'); idx >= 0 {
		path = path[:idx]
	}
	resolvedTarget, resolvedPath := resolveExtAuthzTargetFromPathOrHost(node, in, path)
	if explicit := strings.TrimSpace(in.Headers[strings.ToLower(api.HeaderMeshTargetService)]); explicit != "" {
		scheme, name := api.ParseServiceTarget(explicit)
		scheme = strings.ToLower(scheme)
		if !isExtAuthzServiceScheme(scheme) || name == "" {
			return "", path
		}
		if scheme == api.ServiceTypeStringEgress {
			name = api.NormalizeMeshHost(name)
		}
		if name == "" {
			return "", path
		}
		explicitTarget := scheme + "://" + name
		if resolvedTarget != "" && resolvedTarget != explicitTarget {
			logger.Warnw("[ExtAuthz] Target conflict, denying",
				"header", api.HeaderMeshTargetService,
				"explicit_target", explicitTarget,
				"resolved_target", resolvedTarget,
				"host", in.Host,
				"path", path,
			)
			return "", path
		}
		if resolvedTarget == explicitTarget {
			return resolvedTarget, resolvedPath
		}
		return explicitTarget, path
	}
	return resolvedTarget, resolvedPath
}

func resolveExtAuthzTargetFromPathOrHost(node *AgentMeshNode, in extAuthzCheckInput, path string) (target, reqPath string) {
	if strings.HasPrefix(path, "/mesh/") {
		if t, rest := parseSchemePathTarget(strings.TrimPrefix(path, "/mesh/")); t != "" {
			return t, rest
		}
		if route, ok := parseEgressRoute(path); ok && isExtAuthzServiceScheme(route.serviceType) {
			up := "/" + route.upstreamPath
			return route.serviceType + "://" + route.serviceName, up
		}
	}
	if node != nil && node.services != nil {
		if normHost := extractHostName(in.Host); normHost != "" {
			if path == "" {
				path = "/"
			}
			mcpName, ambiguous := node.services.ResolveMCPByHostPath(normHost, path)
			if ambiguous {
				logger.Warnw("[ExtAuthz] Ambiguous MCP host/path match; denying fail-closed", "host", normHost, "path", path)
				return "", path
			}
			if mcpName != "" {
				return api.MCPServicePrefix + mcpName, path
			}
			if _, ok := node.services.GetTyped(api.ServiceType_SERVICE_TYPE_EGRESS, normHost); ok {
				return api.EgressServicePrefix + normHost, path
			}
		}
	}
	if t, rest := parseSchemePathTarget(strings.TrimPrefix(path, "/")); t != "" {
		return t, rest
	}
	return "", path
}
