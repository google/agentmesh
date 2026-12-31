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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/tlsinspect"
	"github.com/google/agentmesh/internal/usage"
)

// RFC 9110 §7.6.1 hop-by-hop headers stripped by forward proxies.
var proxyHopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// withGatewayProxy intercepts BOTH HTTP CONNECT tunnels and plain HTTP forward
// proxy requests (r.URL.IsAbs()) BEFORE the HTTP mux so they never fall into
// the MCP handler, and parses Proxy-Authorization: Basic strictly for proxy
// tokens (amw_proxy_) or static API tokens.
func withGatewayProxy(rt *GatewayRuntime, staticToken string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isConnect := r.Method == http.MethodConnect
		isForwardHTTP := !isConnect && r.URL.IsAbs() && (r.URL.Scheme == "http" || r.URL.Scheme == "https")
		if !isConnect && !isForwardHTTP {
			next.ServeHTTP(w, r)
			return
		}

		// Authenticate proxy caller: accept non-wrapped Unix socket, amw_proxy_ Basic/Bearer,
		// static token Basic/Bearer, or mesh Biscuit/JWT. Reject amw_llm_ tokens!
		wsSnap, hasWrap, callerBiscuit, ok := authenticateProxyRequest(rt, staticToken, r)
		if !ok {
			w.Header().Set("Proxy-Authenticate", `Basic realm="agentmesh"`)
			refuse(w, http.StatusProxyAuthRequired, "Proxy Authentication Required", proxyStatusDenied)
			return
		}
		r.Header.Del("Proxy-Authorization")
		if len(callerBiscuit) > 0 {
			r = r.WithContext(WithCallerBiscuit(r.Context(), callerBiscuit))
		}

		var sessMode api.GatewayMode
		sessionID := ""
		clientName := ""
		if hasWrap {
			sessMode = wsSnap.mode
			sessionID = wsSnap.id
			clientName = wsSnap.client
		} else if len(callerBiscuit) > 0 {
			if rt.gateway == nil || !api.ModeAllowsTrustZone(rt.gateway.Mode(), api.TrustZonePrivate) {
				gatewayAuthRejectionsTotal.WithLabelValues("proxy", "mesh_cred_mode_blocked").Inc()
				logger.Warnw("Gateway Proxy Rejected Mesh-Only Credential Under Daemon Mode", "method", r.Method, "host", r.Host)
				refuse(w, http.StatusForbidden, "mesh mode is not permitted by gateway mode", proxyStatusDenied)
				return
			}
			sessMode = api.GatewayMode_GATEWAY_MODE_MESH
		}
		effMode := rt.EffectiveModeForCaller(sessMode)
		if !hasWrap && len(callerBiscuit) > 0 {
			var allowedModes []string
			if mp := rt.getManagedPolicy(); mp != nil {
				allowedModes = mp.AllowedModes
			}
			if !api.ModeAllowsTrustZone(effMode, api.TrustZonePrivate) ||
				(len(allowedModes) > 0 && !api.ModeAllowedByManagedModes(api.GatewayMode_GATEWAY_MODE_MESH, allowedModes)) {
				gatewayAuthRejectionsTotal.WithLabelValues("proxy", "mesh_cred_mode_blocked").Inc()
				logger.Warnw("Gateway Proxy Rejected Mesh-Only Credential Under Policy Mode", "method", r.Method, "host", r.Host, "effective_mode", api.GatewayModeString(effMode))
				refuse(w, http.StatusForbidden, "mesh mode is not permitted by gateway policy", proxyStatusDenied)
				return
			}
		}

		if isConnect {
			rt.handleGatewayConnect(w, r, effMode, sessionID, clientName)
			return
		}
		rt.handleGatewayForwardHTTP(w, r, effMode, sessionID, clientName)
	})
}

func authenticateProxyRequest(rt *GatewayRuntime, staticToken string, r *http.Request) (wrapSessionSnapshot, bool, []byte, bool) {
	rawCred := extractProxyCredential(r)
	if rawCred == "" {
		if fromLocalSocket(r) && !rt.isWrappedAgentRequest(r) {
			return wrapSessionSnapshot{}, false, nil, true
		}
		gatewayAuthRejectionsTotal.WithLabelValues("proxy", "missing_credential").Inc()
		logger.Warnw("Gateway Proxy Rejected Unauthenticated Request", "method", r.Method, "host", r.Host)
		return wrapSessionSnapshot{}, false, nil, false
	}
	// Capability isolation: LLM tokens (amw_llm_) are strictly refused on proxy routes.
	if strings.HasPrefix(rawCred, wrapTokenPrefixLLM) {
		gatewayAuthRejectionsTotal.WithLabelValues("proxy", "llm_token_on_proxy").Inc()
		logger.Warnw("Gateway Proxy Rejected LLM Token", "method", r.Method, "host", r.Host)
		return wrapSessionSnapshot{}, false, nil, false
	}
	if ws, ok := rt.lookupProxyToken(rawCred); ok {
		return ws, true, nil, true
	}
	if staticToken != "" && constantTimeEqual(rawCred, staticToken) {
		return wrapSessionSnapshot{}, false, nil, true
	}
	if ms := rt.acquireMesh(); ms != nil {
		defer rt.releaseMesh(ms)
		if ms.node != nil {
			if biscuitBytes, isMeshCred, err := ms.node.resolveCallerCredential(r.Context(), rawCred); isMeshCred && err == nil {
				return wrapSessionSnapshot{}, false, biscuitBytes, true
			}
		}
	}
	gatewayAuthRejectionsTotal.WithLabelValues("proxy", "invalid_credential").Inc()
	logger.Warnw("Gateway Proxy Rejected Invalid Credential", "method", r.Method, "host", r.Host)
	return wrapSessionSnapshot{}, false, nil, false
}

func extractProxyCredential(r *http.Request) string {
	if v := r.Header.Get("Proxy-Authorization"); v != "" {
		scheme, rest, ok := strings.Cut(strings.TrimSpace(v), " ")
		if ok {
			switch strings.ToLower(scheme) {
			case "basic":
				if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest)); err == nil {
					_, pass, hasColon := strings.Cut(string(dec), ":")
					if hasColon && pass != "" {
						return pass
					}
					return string(dec)
				}
			case "bearer":
				return strings.TrimSpace(rest)
			}
		}
	}
	if v := r.Header.Get(api.HeaderMeshAuthentication); v != "" {
		scheme, rest, ok := strings.Cut(strings.TrimSpace(v), " ")
		if ok && strings.EqualFold(scheme, "bearer") {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

func (rt *GatewayRuntime) handleGatewayConnect(w http.ResponseWriter, r *http.Request, effMode api.GatewayMode, sessionID, clientName string) {
	host, port, err := parseConnectHostPort(r)
	if err != nil {
		refuse(w, http.StatusBadRequest, err.Error(), proxyStatusDenied)
		return
	}
	start := time.Now()
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))

	// Offline mode: block all external network egress.
	if effMode == api.GatewayMode_GATEWAY_MODE_OFFLINE {
		rt.recordEgressAudit(start, sessionID, clientName, api.TrustZoneOnDevice, hostPort, http.StatusForbidden, "deny", "offline_mode")
		refuse(w, http.StatusForbidden, "external egress blocked in offline mode", proxyStatusDenied)
		return
	}

	// Mesh and Both modes: check control-plane egress:// first.
	// CRITICAL: If mesh egress DENIES a destination (403) or discovery fails in
	// BOTH mode while attached, NEVER fall back to local allow_hosts!
	if effMode == api.GatewayMode_GATEWAY_MODE_MESH || effMode == api.GatewayMode_GATEWAY_MODE_BOTH {
		handled := rt.tryMeshConnect(w, r, effMode, host, hostPort, start, sessionID, clientName)
		if handled {
			return
		}
	}

	// Public or unassigned-in-Both: govern by local egress_proxy config (deny-by-default).
	egCfg := rt.nodeConfig.Gateway.EgressProxy
	if !egCfg.Enabled {
		rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePublic, hostPort, http.StatusForbidden, "deny", "egress_proxy_disabled")
		refuse(w, http.StatusForbidden, "local egress proxy is disabled (enable gateway.egress_proxy)", proxyStatusDenied)
		return
	}
	if !egCfg.AuditOnly && !isLocalHostAllowed(host, port, 443, egCfg.AllowHosts) {
		rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePublic, hostPort, http.StatusForbidden, "deny", "host_not_allowed")
		refuse(w, http.StatusForbidden, fmt.Sprintf("egress host %s is not in gateway.egress_proxy.allow_hosts", hostPort), proxyStatusDenied)
		return
	}

	// Hijack CONNECT tunnel, verify TLS SNI on port 443, and dial via SSRF-safe dialSafeEgressTCP.
	rc := http.NewResponseController(w)
	clientConn, clientBuf, err := rc.Hijack()
	if err != nil {
		http.Error(w, "TCP tunnel hijacking not supported", http.StatusInternalServerError)
		return
	}
	defer func() { _ = clientConn.Close() }()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	var reader io.Reader = clientConn
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		buffered, _ := clientBuf.Peek(clientBuf.Reader.Buffered())
		_, _ = clientBuf.Discard(len(buffered))
		reader = io.MultiReader(bytes.NewReader(buffered), clientConn)
	}

	var rawHello []byte
	if port == 443 {
		_ = clientConn.SetReadDeadline(time.Now().Add(clientHelloReadTimeout))
		hello, sni, sErr := tlsinspect.VerifyClientHello(reader, host)
		_ = clientConn.SetReadDeadline(time.Time{})
		if sErr != nil {
			logger.Warnw("Local Egress CONNECT SNI Denied", "host", host, "sni", sni, "error", sErr.Error())
			rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePublic, hostPort, http.StatusForbidden, "deny", "sni_mismatch")
			return
		}
		rawHello = hello
	}

	dialCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	upstreamConn, dErr := dialSafeEgressTCP(dialCtx, hostPort, false)
	cancel()
	if dErr != nil {
		rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePublic, hostPort, http.StatusBadGateway, "error", "dial_refused")
		return
	}
	defer func() { _ = upstreamConn.Close() }()

	// Close both ends promptly if the server/request context cancels.
	stopCancel := context.AfterFunc(r.Context(), func() {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
	})
	defer stopCancel()

	if len(rawHello) > 0 {
		if _, err := upstreamConn.Write(rawHello); err != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstreamConn, reader)
		if cw, ok := upstreamConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstreamConn)
		if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()

	rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePublic, hostPort, http.StatusOK, "allow", "")
}

func (rt *GatewayRuntime) tryMeshConnect(w http.ResponseWriter, r *http.Request, effMode api.GatewayMode, host, hostPort string, start time.Time, sessionID, clientName string) bool {
	ms := rt.acquireMesh()
	if ms != nil {
		defer rt.releaseMesh(ms)
	}
	if ms == nil || ms.node == nil {
		if effMode == api.GatewayMode_GATEWAY_MODE_MESH {
			rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePrivate, hostPort, http.StatusServiceUnavailable, "deny", "mesh_unavailable")
			refuse(w, http.StatusServiceUnavailable, "mesh mode requires a connected Agent Mesh for egress", proxyStatusDestinationUnreachable)
			return true
		}
		return false
	}
	if ms.node.IsRestoreFrozen() {
		rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePrivate, hostPort, http.StatusServiceUnavailable, "deny", "restore_gate_frozen")
		refuse(w, http.StatusServiceUnavailable, "Post-Restore Entropy Gate Frozen", proxyStatusDenied)
		return true
	}

	servedLocally := ms.node.services != nil && func() bool {
		_, ok := ms.node.services.GetTyped(api.ServiceType_SERVICE_TYPE_EGRESS, host)
		return ok
	}()
	if effMode == api.GatewayMode_GATEWAY_MODE_MESH || servedLocally {
		handleConnectTunnel(ms.node, w, r)
		return true
	}

	// In BOTH mode, check if any remote mesh peer serves egress://<host>.
	// Fail closed on mesh disconnect or discovery error rather than silently
	// falling back to direct public egress.
	hasRemote, dErr := ms.node.hasRemoteServiceStrict(r.Context(), api.ServiceType_SERVICE_TYPE_EGRESS, host)
	if dErr != nil {
		logger.Warnw("Gateway BOTH Egress Discovery Failed (Fail-Closed)", "host", host, "error", dErr.Error())
		rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePrivate, hostPort, http.StatusServiceUnavailable, "deny", "mesh_discovery_error")
		refuse(w, http.StatusServiceUnavailable, "mesh egress discovery failed; refusing fallback to public egress", proxyStatusDestinationUnreachable)
		return true
	}
	if hasRemote {
		handleConnectTunnel(ms.node, w, r)
		return true
	}
	return false
}

func (rt *GatewayRuntime) handleGatewayForwardHTTP(w http.ResponseWriter, r *http.Request, effMode api.GatewayMode, sessionID, clientName string) {
	start := time.Now()
	host := api.NormalizeMeshHost(r.URL.Hostname())
	if err := api.ValidateEgressName(host); err != nil {
		rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePublic, host, http.StatusBadRequest, "deny", "invalid_host")
		refuse(w, http.StatusBadRequest, fmt.Sprintf("invalid forward proxy host: %v", err), proxyStatusDenied)
		return
	}
	if r.URL.User != nil {
		rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePublic, host, http.StatusBadRequest, "deny", "invalid_userinfo")
		refuse(w, http.StatusBadRequest, "forward proxy URL must not include userinfo", proxyStatusDenied)
		return
	}
	defaultPort := 80
	if r.URL.Scheme == "https" {
		defaultPort = 443
	}
	port := defaultPort
	if pStr := r.URL.Port(); pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePublic, host, http.StatusBadRequest, "deny", "invalid_port")
			refuse(w, http.StatusBadRequest, fmt.Sprintf("invalid forward proxy port %q", pStr), proxyStatusDenied)
			return
		}
		port = p
	}
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	if err := validateForwardProxyHostHeader(r.Host, host, port, defaultPort); err != nil {
		rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePublic, hostPort, http.StatusBadRequest, "deny", "host_mismatch")
		refuse(w, http.StatusBadRequest, err.Error(), proxyStatusDenied)
		return
	}

	if effMode == api.GatewayMode_GATEWAY_MODE_OFFLINE || effMode == api.GatewayMode_GATEWAY_MODE_MESH {
		zone := api.TrustZonePrivate
		if effMode == api.GatewayMode_GATEWAY_MODE_OFFLINE {
			zone = api.TrustZoneOnDevice
		}
		rt.recordEgressAudit(start, sessionID, clientName, zone, hostPort, http.StatusForbidden, "deny", "mode_blocked")
		refuse(w, http.StatusForbidden, "plain HTTP forward proxy is forbidden in "+api.GatewayModeString(effMode)+" mode", proxyStatusDenied)
		return
	}

	// In BOTH mode, refuse plain HTTP forward proxy to any mesh-governed egress
	// destination (and fail closed on mesh discovery errors).
	if effMode == api.GatewayMode_GATEWAY_MODE_BOTH {
		if blocked := rt.checkMeshGovernedForwardHTTP(w, r, host, hostPort, start, sessionID, clientName); blocked {
			return
		}
	}

	egCfg := rt.nodeConfig.Gateway.EgressProxy
	if !egCfg.Enabled || (!egCfg.AuditOnly && !isLocalHostAllowed(host, port, defaultPort, egCfg.AllowHosts)) {
		rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePublic, hostPort, http.StatusForbidden, "deny", "host_not_allowed")
		refuse(w, http.StatusForbidden, fmt.Sprintf("forward HTTP proxy to %s denied", hostPort), proxyStatusDenied)
		return
	}

	var transport http.RoundTripper
	if rt.forwardTransport == nil {
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialSafeEgressTCP(ctx, addr, false)
			},
		}
		transport = fipsmode.HTTPTransport(tr)
	} else {
		transport = fipsmode.HTTPTransport(rt.forwardTransport)
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	canonicalHost := canonicalForwardProxyHost(host, port, defaultPort)
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.URL.Host = canonicalHost
	outReq.Host = canonicalHost
	stripProxyAndMeshHeaders(outReq.Header)

	resp, err := client.Do(outReq)
	if err != nil {
		rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePublic, hostPort, http.StatusBadGateway, "error", "upstream_dial_error")
		refuse(w, http.StatusBadGateway, "forward proxy upstream error", proxyStatusDestinationUnreachable)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	respHdr := resp.Header.Clone()
	stripHopByHopHeaders(respHdr)
	for k, vals := range respHdr {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePublic, hostPort, resp.StatusCode, "allow", "")
}

func (rt *GatewayRuntime) checkMeshGovernedForwardHTTP(w http.ResponseWriter, r *http.Request, host, hostPort string, start time.Time, sessionID, clientName string) bool {
	ms := rt.acquireMesh()
	if ms == nil {
		return false
	}
	defer rt.releaseMesh(ms)
	if ms.node == nil {
		return false
	}
	if ms.node.services != nil {
		if _, ok := ms.node.services.GetTyped(api.ServiceType_SERVICE_TYPE_EGRESS, host); ok {
			rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePrivate, hostPort, http.StatusForbidden, "deny", "mesh_governed_host")
			refuse(w, http.StatusForbidden, "destination is governed by Agent Mesh egress; use HTTPS CONNECT", proxyStatusDenied)
			return true
		}
	}
	hasRemote, dErr := ms.node.hasRemoteServiceStrict(r.Context(), api.ServiceType_SERVICE_TYPE_EGRESS, host)
	if dErr != nil {
		logger.Warnw("Gateway BOTH Forward-HTTP Egress Discovery Failed (Fail-Closed)", "host", host, "error", dErr.Error())
		rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePrivate, hostPort, http.StatusServiceUnavailable, "deny", "mesh_discovery_error")
		refuse(w, http.StatusServiceUnavailable, "mesh egress discovery failed; refusing plain HTTP forward proxy", proxyStatusDestinationUnreachable)
		return true
	}
	if hasRemote {
		rt.recordEgressAudit(start, sessionID, clientName, api.TrustZonePrivate, hostPort, http.StatusForbidden, "deny", "mesh_governed_host")
		refuse(w, http.StatusForbidden, "destination is governed by Agent Mesh egress; use HTTPS CONNECT", proxyStatusDenied)
		return true
	}
	return false
}

func canonicalForwardProxyHost(host string, port, defaultPort int) string {
	if port != defaultPort {
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

// validateForwardProxyHostHeader ensures that any Host header supplied on a
// forward HTTP proxy request agrees with the validated target host and port
// from the request URL, preventing virtual-host / domain-fronting bypasses.
func validateForwardProxyHostHeader(rawHost, targetHost string, targetPort, defaultPort int) error {
	if rawHost == "" {
		return nil
	}
	hdrHost := rawHost
	hdrPort := defaultPort
	if strings.LastIndex(rawHost, ":") > strings.LastIndex(rawHost, "]") {
		h, pStr, err := net.SplitHostPort(rawHost)
		if err != nil || h == "" || pStr == "" {
			return fmt.Errorf("invalid Host header %q", rawHost)
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("invalid Host header port %q", rawHost)
		}
		hdrHost = h
		hdrPort = p
	} else if strings.HasPrefix(hdrHost, "[") && strings.HasSuffix(hdrHost, "]") {
		inner := hdrHost[1 : len(hdrHost)-1]
		if ip, err := netip.ParseAddr(inner); err != nil || !ip.Is6() {
			return fmt.Errorf("invalid Host header %q", rawHost)
		}
		hdrHost = inner
	}
	if api.NormalizeMeshHost(hdrHost) != targetHost || hdrPort != targetPort {
		return fmt.Errorf("request Host header %q does not match target %s", rawHost, net.JoinHostPort(targetHost, strconv.Itoa(targetPort)))
	}
	return nil
}

func stripProxyAndMeshHeaders(h http.Header) {
	stripHopByHopHeaders(h)
	for name := range h {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-mesh-") || strings.EqualFold(name, api.HeaderPeerID) {
			delete(h, name)
		}
	}
}

func stripHopByHopHeaders(h http.Header) {
	// Strip any header tokens named inside Connection before deleting Connection itself.
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(field); name != "" {
				h.Del(name)
			}
		}
	}
	for _, hdr := range proxyHopByHopHeaders {
		h.Del(hdr)
	}
}

func (rt *GatewayRuntime) recordEgressAudit(start time.Time, sessionID, client, zone, hostPort string, status int, decision, errCode string) {
	logger.Infow("Gateway Egress Audit",
		"session_id", sessionID,
		"client", client,
		"trust_zone", zone,
		"destination", hostPort,
		"status", status,
		"decision", decision,
		"error_code", errCode,
	)
	if rt.sink != nil {
		rt.sink.Record(usage.Record{
			EventTime:      start.UTC(),
			SessionID:      sessionID,
			Client:         client,
			TrustZone:      zone,
			RouteKind:      "egress",
			Provider:       hostPort,
			RequestedModel: "egress",
			DurationMs:     time.Since(start).Milliseconds(),
			HTTPStatus:     status,
			Decision:       decision,
			ErrorCode:      errCode,
		})
	}
}

func isLocalHostAllowed(host string, port, defaultPort int, allowList []string) bool {
	normHost := api.NormalizeMeshHost(host)
	for _, entry := range allowList {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e == "" {
			continue
		}
		entryHost := e
		entryPort := defaultPort
		if h, pStr, err := net.SplitHostPort(e); err == nil {
			p, pErr := strconv.Atoi(pStr)
			if pErr != nil || p < 1 || p > 65535 {
				continue
			}
			entryHost = h
			entryPort = p
		}
		if port != entryPort {
			continue
		}
		if strings.HasPrefix(entryHost, "*.") {
			base := api.NormalizeMeshHost(strings.TrimPrefix(entryHost, "*."))
			if base == "" {
				continue
			}
			suffix := "." + base
			if len(normHost) > len(suffix) && strings.HasSuffix(normHost, suffix) {
				return true
			}
			continue
		}
		if api.NormalizeMeshHost(entryHost) == normHost {
			return true
		}
	}
	return false
}
