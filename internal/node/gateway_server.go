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
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/envoy"
	"github.com/google/agentmesh/internal/llmgateway"
	"github.com/google/agentmesh/internal/tlsconfig"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type operatorPeerContextKey struct{}

type operatorPeerCreds struct {
	uid int
	pid int
	ok  bool
}

// StartGatewaySidecarServer launches both:
//  1. The agent-facing sidecar + multi-protocol LLM gateway server on TCP
//     (addr) and/or the agent Unix socket (agentSocketPath).
//  2. The operator-only Unix socket server (operatorSocketPath, e.g.
//     operator.sock) guarded by peer-UID and peer-PID ancestry checks so
//     wrapped coding agents cannot mutate routing modes or attach/detach mesh.
func StartGatewaySidecarServer(
	rt *GatewayRuntime,
	addr, agentSocketPath, operatorSocketPath, token, certFile, keyFile, caFile string,
) (*http.Server, *http.Server, error) {
	if rt == nil {
		return nil, nil, fmt.Errorf("gateway runtime is nil")
	}
	if addr == "" && agentSocketPath == "" {
		return nil, nil, fmt.Errorf("no local API listener configured: set --bind-addr, --socket-path, or both")
	}
	if (certFile != "") != (keyFile != "") {
		return nil, nil, fmt.Errorf("both --tls-cert and --tls-key must be provided to enable TLS")
	}
	if caFile != "" && certFile == "" {
		return nil, nil, fmt.Errorf("--tls-ca requires --tls-cert and --tls-key")
	}

	mux := http.NewServeMux()

	// Public health and readiness endpoints.
	mux.HandleFunc("/healthz", handleHealthz)
	mux.HandleFunc("/readyz", handleGatewayReadyz(rt))

	// Dynamic OAuth / STS / Envoy routes delegating to the active meshSession.
	mux.HandleFunc("/.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
		ms := rt.acquireMesh()
		if ms == nil || ms.node == nil {
			if ms != nil {
				rt.releaseMesh(ms)
			}
			http.Error(w, "Service Unavailable: mesh not attached", http.StatusServiceUnavailable)
			return
		}
		defer rt.releaseMesh(ms)
		handleOAuthProtectedResource(ms.node, w, r)
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		ms := rt.acquireMesh()
		if ms == nil || ms.node == nil {
			if ms != nil {
				rt.releaseMesh(ms)
			}
			http.Error(w, "Service Unavailable: mesh not attached", http.StatusServiceUnavailable)
			return
		}
		defer rt.releaseMesh(ms)
		handleOAuthAuthorizationServer(ms.node, w, r)
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		ms := rt.acquireMesh()
		if ms == nil || ms.node == nil {
			if ms != nil {
				rt.releaseMesh(ms)
			}
			http.Error(w, "Service Unavailable: mesh not attached", http.StatusServiceUnavailable)
			return
		}
		defer rt.releaseMesh(ms)
		handleNodeOAuthToken(ms.node, token, w, r)
	})
	mux.HandleFunc("/oauth/revoke", func(w http.ResponseWriter, r *http.Request) {
		ms := rt.acquireMesh()
		if ms == nil || ms.node == nil {
			if ms != nil {
				rt.releaseMesh(ms)
			}
			http.Error(w, "Service Unavailable: mesh not attached", http.StatusServiceUnavailable)
			return
		}
		defer rt.releaseMesh(ms)
		handleNodeOAuthRevoke(ms.node, token, w, r)
	})

	envoyGW := envoy.NewGatewayServer(func(ctx context.Context, in envoy.CheckInput) envoy.CheckResult {
		ms := rt.acquireMesh()
		if ms == nil || ms.node == nil {
			if ms != nil {
				rt.releaseMesh(ms)
			}
			return evaluateExtAuthz(ctx, nil, in)
		}
		defer rt.releaseMesh(ms)
		return evaluateExtAuthz(ctx, ms.node, in)
	})
	envoyGW.TrustedTransport = fromTrustedTransport
	envoyGW.RegisterRoutes(mux)

	// Prometheus metrics: includes node state when mesh is attached, or the
	// process-wide gateway metrics when running local-only.
	mux.Handle("/metrics", withAuth(token, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ms := rt.acquireMesh(); ms != nil {
			defer rt.releaseMesh(ms)
			if ms.node != nil {
				ms.node.metricsHandler().ServeHTTP(w, r)
				return
			}
		}
		promhttp.Handler().ServeHTTP(w, r)
	})))

	// Multi-protocol LLM gateway routes (OpenAI Chat, OpenAI Responses, Anthropic Messages, Gemini).
	mux.Handle("/v1/models", withGatewayAuth(rt, token, http.HandlerFunc(rt.gateway.HandleModels)))
	mux.Handle("/v1/chat/completions", withGatewayAuth(rt, token, http.HandlerFunc(rt.gateway.HandleOpenAIChat)))
	mux.Handle("/v1/completions", withGatewayAuth(rt, token, http.HandlerFunc(rt.gateway.HandleOpenAIChat)))
	mux.Handle("/v1/responses", withGatewayAuth(rt, token, http.HandlerFunc(rt.gateway.HandleOpenAIResponses)))
	mux.Handle("/responses", withGatewayAuth(rt, token, http.HandlerFunc(rt.gateway.HandleOpenAIResponses)))
	mux.Handle("/v1/messages", withGatewayAuth(rt, token, http.HandlerFunc(rt.gateway.HandleAnthropicMessages)))
	mux.Handle("/v1/messages/count_tokens", withGatewayAuth(rt, token, http.HandlerFunc(rt.gateway.HandleAnthropicCountTokens)))
	mux.Handle("/v1beta/models", withGatewayAuth(rt, token, http.HandlerFunc(rt.gateway.HandleGemini)))
	mux.Handle("/v1beta/models/", withGatewayAuth(rt, token, http.HandlerFunc(rt.gateway.HandleGemini)))

	// Mesh-specific endpoints delegating dynamically to the active meshSession.
	mux.Handle("/mesh/service/discover", withDynamicMeshAuth(rt, token, true, true, func(ms *meshSession, w http.ResponseWriter, r *http.Request) {
		handleDiscoverService(ms.node, w, r)
	}))
	mux.Handle("/mesh/identity", withAuth(token, true, requireIdentityEvidenceTransport(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ms := rt.acquireMesh()
		if ms == nil || ms.node == nil {
			if ms != nil {
				rt.releaseMesh(ms)
			}
			http.Error(w, "Service Unavailable: mesh not attached", http.StatusServiceUnavailable)
			return
		}
		defer rt.releaseMesh(ms)
		handleIdentityEvidence(ms.node, w, r)
	}))))
	mux.Handle("/mesh/identity/", withAuth(token, true, requireIdentityEvidenceTransport(http.HandlerFunc(handleIdentityEvidenceNotFound))))
	mux.Handle("/mesh/peer/", withAuth(token, true, requireIdentityEvidenceTransport(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ms := rt.acquireMesh()
		if ms == nil || ms.node == nil || !ms.node.IsConnected() {
			if ms != nil {
				rt.releaseMesh(ms)
			}
			http.Error(w, "Service Unavailable: Not connected to the mesh", http.StatusServiceUnavailable)
			return
		}
		defer rt.releaseMesh(ms)
		handlePeerEvidence(ms.node, w, r)
	}))))
	mux.Handle("/mesh/", withDynamicMeshAuth(rt, token, false, true, func(ms *meshSession, w http.ResponseWriter, r *http.Request) {
		ms.egress.ServeHTTP(w, r)
	}))
	mux.Handle("/egress/", withDynamicMeshAuth(rt, token, true, false, func(ms *meshSession, w http.ResponseWriter, r *http.Request) {
		handleLocalEgress(ms.node, w, r)
	}))
	mux.Handle("/debug/", withAuth(token, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ms := rt.acquireMesh()
		if ms == nil || ms.node == nil {
			if ms != nil {
				rt.releaseMesh(ms)
			}
			http.Error(w, "Service Unavailable: mesh not attached", http.StatusServiceUnavailable)
			return
		}
		defer rt.releaseMesh(ms)
		newDebugHandler(ms.node).ServeHTTP(w, r)
	})))

	// Local embedded dashboard UI (strictly operator-cookie + SameSite + CSRF-protected).
	rt.registerGatewayUIRoutes(mux)

	// Dynamic trust-zone-scoped MCP server (matches /mcp and / for backwards compatibility).
	mcpHandler := newGatewayMCPHandler(rt)
	mux.Handle("/", withGatewayAuth(rt, token, mcpHandler))

	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)

	isLoopbackBind := isLoopbackBindAddr(addr)
	agentSrv := &http.Server{
		Handler:           observeRequests(withGatewayProxy(rt, token, withLoopbackHostCheck(isLoopbackBind, mux))),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ConnContext:       markLocalSocketConn,
		Protocols:         &protocols,
	}

	var agentSockListener net.Listener
	if agentSocketPath != "" {
		l, err := bindLocalSocket(agentSocketPath, addr == "")
		if err != nil {
			return nil, nil, err
		}
		if l != nil {
			agentSockListener = l
			rt.BoundSocketPath = agentSocketPath
		}
	}

	if addr != "" {
		if err := serveGatewayTCP(agentSrv, rt, addr, token, certFile, keyFile, caFile); err != nil {
			if agentSockListener != nil {
				_ = agentSockListener.Close()
			}
			return nil, nil, err
		}
	}

	// Propagate bound addresses to any initially attached mesh node.
	if ms := rt.acquireMesh(); ms != nil {
		if ms.node != nil {
			ms.node.BoundHTTPAddr = rt.BoundHTTPAddr
			ms.node.BoundSocketPath = rt.BoundSocketPath
		}
		rt.releaseMesh(ms)
	}

	serveSocket(agentSrv, agentSockListener, agentSocketPath)

	// Start dedicated operator.sock control server (never mounted on TCP).
	var opSrv *http.Server
	if operatorSocketPath != "" {
		if len(operatorSocketPath) >= 104 && addr != "" {
			logger.Warnf("Gateway operator socket disabled: path %q exceeds 103-byte Unix socket limit", operatorSocketPath)
		} else {
			opListener, err := listenOperatorSocket(operatorSocketPath)
			if err != nil {
				_ = agentSrv.Close()
				return nil, nil, fmt.Errorf("binding operator socket %s: %w", operatorSocketPath, err)
			}
			rt.BoundOperatorSocketPath = operatorSocketPath
			opSrv = buildOperatorServer(rt)
			logger.Infof("Serving gateway operator API on Unix socket %s", operatorSocketPath)
			go func() {
				if err := opSrv.Serve(opListener); err != nil && err != http.ErrServerClosed {
					logger.Errorf("Gateway operator socket server error: %v", err)
				}
			}()
		}
	}

	return agentSrv, opSrv, nil
}

func serveGatewayTCP(server *http.Server, rt *GatewayRuntime, addr, token, certFile, keyFile, caFile string) error {
	if certFile != "" && keyFile != "" {
		reloader, err := newSidecarCertReloader(certFile, keyFile)
		if err != nil {
			return fmt.Errorf("gateway TLS: %w", err)
		}
		tlsConfig := reloader.ServerTLSConfig()
		isMTLS := false
		if caFile != "" {
			caCertPool, err := tlsconfig.LoadCACertPool(caFile)
			if err != nil {
				return fmt.Errorf("failed to load CA cert: %w", err)
			}
			tlsConfig.ClientCAs = caCertPool
			tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
			isMTLS = true
		}
		if !isMTLS && token == "" {
			return fmt.Errorf("token is mandatory when not using mTLS")
		}
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("failed to listen on %s: %w", addr, err)
		}
		actualAddr := listener.Addr().String()
		rt.BoundHTTPAddr = actualAddr
		server.TLSConfig = tlsConfig
		reloaderCtx, cancelReloader := context.WithCancel(context.Background())
		server.RegisterOnShutdown(cancelReloader)
		go reloader.Start(reloaderCtx)
		logger.Infof("Starting MCP server on TCP address %s (with TLS Sidecar)", actualAddr)
		go func() {
			defer cancelReloader()
			if err := server.ServeTLS(listener, "", ""); err != nil && err != http.ErrServerClosed {
				logger.Errorf("Gateway TCP server error: %v", err)
			}
		}()
		return nil
	}

	if token == "" {
		return fmt.Errorf("token is mandatory when not using mTLS")
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}
	actualAddr := listener.Addr().String()
	rt.BoundHTTPAddr = actualAddr
	logger.Infof("Starting MCP server on TCP address %s", actualAddr)
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			logger.Errorf("Gateway TCP server error: %v", err)
		}
	}()
	return nil
}

// listenOperatorSocket binds operator.sock inside a 0700 directory with 0600
// permissions and verifies the parent directory is not a symlink.
func listenOperatorSocket(path string) (net.Listener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("creating operator socket directory: %w", err)
	}
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("operator socket directory %s must not be a symlink", dir)
		}
		_ = os.Chmod(dir, 0700)
	}
	return listenLocalSocket(path)
}

func buildOperatorServer(rt *GatewayRuntime) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleHealthz)

	mux.HandleFunc("GET /gateway/status", func(w http.ResponseWriter, r *http.Request) {
		writeProtoJSONResponse(w, rt.Status(r.Context()))
	})

	mux.HandleFunc("POST /gateway/route", func(w http.ResponseWriter, r *http.Request) {
		var req api.SetGatewayRouteRequest
		if err := decodeStrictProtoJSON(w, r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := rt.UpdateSessionRoute(&req); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		writeProtoJSONResponse(w, rt.Status(r.Context()))
	})

	mux.HandleFunc("GET /gateway/stats", func(w http.ResponseWriter, r *http.Request) {
		stats, err := rt.queryStatsFromHTTP(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeProtoJSONResponse(w, stats)
	})

	mux.HandleFunc("GET /gateway/events", func(w http.ResponseWriter, r *http.Request) {
		limit := 50
		if raw := r.URL.Query().Get("limit"); raw != "" {
			if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 200 {
				limit = v
			}
		}
		zone := strings.TrimSpace(r.URL.Query().Get("zone"))
		writeProtoJSONResponse(w, &api.GatewayRecentEventsResponse{
			Events: rt.ledger.RecentEvents(limit, zone),
		})
	})

	mux.HandleFunc("POST /gateway/usage/reset", func(w http.ResponseWriter, r *http.Request) {
		if err := rt.ledger.Reset(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /gateway/mesh/attach", func(w http.ResponseWriter, r *http.Request) {
		if rt.attachFn == nil {
			http.Error(w, "mesh attach is not configured on this daemon", http.StatusNotImplemented)
			return
		}
		var req api.GatewayMeshAttachRequest
		if err := decodeStrictProtoJSON(w, r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		n, err := rt.attachFn(r.Context(), &req)
		if err != nil {
			http.Error(w, fmt.Sprintf("mesh attach failed: %v", err), http.StatusBadGateway)
			return
		}
		initialMode := req.GetInitialMode()
		if initialMode == api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
			initialMode = api.GatewayMode_GATEWAY_MODE_ENTERPRISE
		}
		rt.AttachNode(n, initialMode)
		writeProtoJSONResponse(w, rt.Status(r.Context()))
	})

	mux.HandleFunc("POST /gateway/mesh/detach", func(w http.ResponseWriter, r *http.Request) {
		if err := rt.DetachMesh(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		writeProtoJSONResponse(w, rt.Status(r.Context()))
	})

	mux.HandleFunc("POST /gateway/sessions", func(w http.ResponseWriter, r *http.Request) {
		var req api.CreateWrapSessionRequest
		if err := decodeStrictProtoJSON(w, r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := rt.CreateWrapSession(&req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		writeProtoJSONResponse(w, resp)
	})

	mux.HandleFunc("DELETE /gateway/sessions/{id}", func(w http.ResponseWriter, r *http.Request) {
		rt.RevokeWrapSession(r.PathValue("id"))
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /gateway/sessions/{id}/pid", func(w http.ResponseWriter, r *http.Request) {
		var req api.CreateWrapSessionRequest
		if err := decodeStrictProtoJSON(w, r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := rt.BindWrapSessionPID(r.PathValue("id"), int(req.GetPid())); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// Crash-proof control pipe: `agentmesh-node wrap` holds this stream open for
	// the lifetime of the wrapped child process. Even on SIGKILL, kernel fd
	// closure cancels r.Context() and deterministically revokes the wrap tokens.
	mux.HandleFunc("GET /gateway/sessions/{id}/hold", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		rt.sessMu.RLock()
		_, exists := rt.sessions[id]
		rt.sessMu.RUnlock()
		if !exists {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			_, _ = w.Write([]byte("held\n"))
			flusher.Flush()
		}
		<-r.Context().Done()
		rt.RevokeWrapSession(id)
	})

	mux.HandleFunc("POST /gateway/ui-session", func(w http.ResponseWriter, r *http.Request) {
		tok, exp := rt.MintUISession()
		uiURL := ""
		if rt.BoundHTTPAddr != "" {
			uiURL = fmt.Sprintf("http://%s/ui?op_token=%s", rt.BoundHTTPAddr, tok)
		}
		writeProtoJSONResponse(w, &api.GatewayUISessionResponse{
			Token:      tok,
			Url:        uiURL,
			ExpireTime: timestamppb.New(exp),
		})
	})

	mux.HandleFunc("/debug/", func(w http.ResponseWriter, r *http.Request) {
		ms := rt.acquireMesh()
		if ms == nil || ms.node == nil {
			if ms != nil {
				rt.releaseMesh(ms)
			}
			http.Error(w, "Service Unavailable: mesh not attached", http.StatusServiceUnavailable)
			return
		}
		defer rt.releaseMesh(ms)
		newDebugHandler(ms.node).ServeHTTP(w, r)
	})

	return &http.Server{
		Handler:           observeRequests(withOperatorGuard(rt, mux)),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			ctx = markLocalSocketConn(ctx, c)
			uid, pid, ok := peerCredsFromConn(c)
			return context.WithValue(ctx, operatorPeerContextKey{}, operatorPeerCreds{uid: uid, pid: pid, ok: ok})
		},
	}
}

func withOperatorGuard(rt *GatewayRuntime, next http.Handler) http.Handler {
	myUID := os.Getuid()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !fromLocalSocket(r) {
			http.Error(w, "Forbidden: operator API requires Unix domain socket", http.StatusForbidden)
			return
		}
		if creds, ok := r.Context().Value(operatorPeerContextKey{}).(operatorPeerCreds); ok && creds.ok {
			if myUID >= 0 && creds.uid != myUID && creds.uid != 0 {
				logger.Warnw("Operator Socket Rejected Foreign UID", "peer_uid", creds.uid, "owner_uid", myUID)
				http.Error(w, "Forbidden: operator socket owner mismatch", http.StatusForbidden)
				return
			}
			if rt.isWrappedAgentPID(creds.pid) {
				logger.Warnw("Operator Socket Rejected Wrapped Agent Process", "peer_pid", creds.pid, "path", r.URL.Path)
				http.Error(w, "Forbidden: wrapped coding agent processes cannot access operator.sock", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func handleGatewayReadyz(rt *GatewayRuntime) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if rt.gateway.Mode() == api.GatewayMode_GATEWAY_MODE_ENTERPRISE {
			ms := rt.acquireMesh()
			if ms == nil || ms.node == nil || ms.node.debugReady() != nil || !ms.node.IsConnected() {
				if ms != nil {
					rt.releaseMesh(ms)
				}
				http.Error(w, "not connected to the mesh", http.StatusServiceUnavailable)
				return
			}
			rt.releaseMesh(ms)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}
}

// withGatewayAuth authenticates LLM and MCP callers, enforces capability token
// separation (refusing amw_proxy_ tokens), binds wrap session metadata and
// verified mesh Biscuit claims into RequestMeta, and scrubs ALL inbound auth
// headers before the request reaches the LLM gateway or MCP server.
func withGatewayAuth(rt *GatewayRuntime, staticToken string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		type candidate struct {
			header string
			value  string
		}
		var cands []candidate
		addCand := func(hdr, val string) {
			val = strings.TrimSpace(val)
			if val != "" {
				cands = append(cands, candidate{header: hdr, value: val})
			}
		}

		if v := strings.TrimSpace(r.Header.Get(api.HeaderMeshAuthentication)); v != "" {
			parts := strings.SplitN(v, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
				http.Error(w, fmt.Sprintf("Invalid %q header format", api.HeaderMeshAuthentication), http.StatusUnauthorized)
				return
			}
			addCand(api.HeaderMeshAuthentication, parts[1])
		}
		if v := strings.TrimSpace(r.Header.Get(api.HeaderMeshBiscuit)); v != "" {
			raw := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(v, "Bearer "), "bearer "))
			addCand(api.HeaderMeshBiscuit, raw)
		}
		if v := strings.TrimSpace(r.Header.Get("Authorization")); v != "" {
			if parts := strings.SplitN(v, " ", 2); len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
				addCand("Authorization", parts[1])
			} else {
				addCand("Authorization", v)
			}
		}
		addCand("x-api-key", r.Header.Get("x-api-key"))
		addCand("x-goog-api-key", r.Header.Get("x-goog-api-key"))

		// Hard capability isolation: proxy tokens (amw_proxy_) can NEVER reach LLM or MCP routes.
		for _, c := range cands {
			if strings.HasPrefix(c.value, wrapTokenPrefixProxy) {
				logger.Warnw("Gateway Rejected Proxy Token on LLM/MCP Route", "path", r.URL.Path, "header", c.header)
				http.Error(w, "Forbidden: proxy token cannot access LLM or MCP endpoints", http.StatusForbidden)
				return
			}
		}

		requiredLabels, lErr := parseRequiredLabels(r.Header.Get(api.HeaderMeshRequiredLabels))
		if lErr != nil {
			http.Error(w, fmt.Sprintf("invalid %s header: %v", api.HeaderMeshRequiredLabels, lErr), http.StatusBadRequest)
			return
		}
		r.Header.Del(api.HeaderMeshRequiredLabels)

		var meta llmgateway.RequestMeta
		meta.RequiredLabels = requiredLabels

		authenticated := false
		var matchedHeader string

		// 1. Check for a wrap session LLM token (amw_llm_).
		for _, c := range cands {
			if strings.HasPrefix(c.value, wrapTokenPrefixLLM) {
				ws, ok := rt.lookupLLMToken(c.value)
				if !ok {
					http.Error(w, "Unauthorized: invalid or expired wrap session token", http.StatusUnauthorized)
					return
				}
				rt.sessMu.RLock()
				meta.SessionID = ws.id
				meta.Client = ws.client
				meta.SessionMode = ws.mode
				meta.PinnedProvider = ws.pinnedProvider
				meta.PinnedModel = ws.pinnedModel
				rt.sessMu.RUnlock()
				authenticated = true
				matchedHeader = c.header
				break
			}
		}

		// 2. Check static sidecar API token.
		if !authenticated && staticToken != "" {
			for _, c := range cands {
				if c.header != api.HeaderMeshBiscuit && constantTimeEqual(c.value, staticToken) {
					authenticated = true
					matchedHeader = c.header
					break
				}
			}
		}

		// 3. Check Mesh Biscuit / JWT when mesh is attached (also binds caller identity
		// on local socket or mTLS when explicitly provided).
		var attachedNode *AgentMeshNode
		if ms := rt.acquireMesh(); ms != nil {
			attachedNode = ms.node
			if attachedNode != nil && attachedNode.Host != nil {
				meta.ActorNode = attachedNode.Host.ID().String()
			}
			for _, c := range cands {
				if c.header == matchedHeader {
					continue
				}
				if attachedNode == nil {
					break
				}
				biscuitBytes, isMeshCred, err := attachedNode.resolveCallerCredential(r.Context(), c.value)
				if isMeshCred {
					if err != nil {
						rt.releaseMesh(ms)
						http.Error(w, fmt.Sprintf("Forbidden: %v", err), http.StatusForbidden)
						return
					}
					r = r.WithContext(WithCallerBiscuit(r.Context(), biscuitBytes))
					meta.CallerBiscuit = biscuitBytes
					if claims, vErr := attachedNode.VerifyLocalBiscuit(biscuitBytes); vErr == nil {
						meta.Principal = claims.Principal()
						meta.MeshRoles = claims.Roles
						if len(claims.TaskRules) > 0 {
							meta.MeshTask = claims.TaskRules[len(claims.TaskRules)-1].GetName()
						}
					}
					authenticated = true
					if matchedHeader == "" {
						matchedHeader = c.header
					}
					break
				} else if c.header == api.HeaderMeshAuthentication || c.header == api.HeaderMeshBiscuit {
					rt.releaseMesh(ms)
					http.Error(w, "Forbidden: invalid mesh credential", http.StatusForbidden)
					return
				}
			}
			rt.releaseMesh(ms)
		} else {
			// Mesh is not attached; reject unrecognized X-Mesh-Authentication / X-Mesh-Biscuit.
			for _, c := range cands {
				if c.header == matchedHeader {
					continue
				}
				if c.header == api.HeaderMeshAuthentication || c.header == api.HeaderMeshBiscuit {
					http.Error(w, "Forbidden", http.StatusForbidden)
					return
				}
			}
		}

		// 4. Local Unix socket or mTLS (empty staticToken) authenticates transport.
		if !authenticated && (fromLocalSocket(r) || staticToken == "") {
			authenticated = true
		}

		if !authenticated {
			if len(cands) == 0 {
				http.Error(w, "Unauthorized: missing API or wrap session token", http.StatusUnauthorized)
			} else {
				http.Error(w, "Forbidden: invalid credential", http.StatusForbidden)
			}
			return
		}

		// Capture optional secondary caller provider token ONLY for public auth=passthrough.
		for _, c := range cands {
			if c.header == matchedHeader || c.header == api.HeaderMeshAuthentication || c.header == api.HeaderMeshBiscuit {
				continue
			}
			if strings.HasPrefix(c.value, wrapTokenPrefixLLM) || strings.HasPrefix(c.value, wrapTokenPrefixProxy) {
				continue
			}
			if staticToken != "" && constantTimeEqual(c.value, staticToken) {
				continue
			}
			meta.PassthroughAuth = c.value
			break
		}

		// Never forward inbound gateway/sidecar auth headers downstream.
		llmgateway.ScrubAllInboundAuthHeaders(r.Header)
		r = r.WithContext(llmgateway.WithRequestMeta(r.Context(), meta))
		next.ServeHTTP(w, r)
	})
}

func withDynamicMeshAuth(
	rt *GatewayRuntime,
	token string,
	allowAuthFallback bool,
	requireConnected bool,
	fn func(ms *meshSession, w http.ResponseWriter, r *http.Request),
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ms := rt.acquireMesh()
		if ms == nil || ms.node == nil {
			if ms != nil {
				rt.releaseMesh(ms)
			}
			http.Error(w, "Service Unavailable: mesh not attached", http.StatusServiceUnavailable)
			return
		}
		defer rt.releaseMesh(ms)

		h := http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fn(ms, w, r)
		}))
		if requireConnected {
			h = withMeshConnection(ms.node, h)
		}
		withCallerOrTokenAuth(ms.node, token, allowAuthFallback, h).ServeHTTP(w, r)
	})
}

func isLoopbackBindAddr(addr string) bool {
	if addr == "" {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// withLoopbackHostCheck rejects non-loopback Host headers on loopback-bound
// TCP listeners to prevent DNS-rebinding attacks against the local gateway/UI.
// Envoy ext_authz and gRPC ext_proc filter routes are exempt because Envoy
// legitimately sends its cluster name (e.g. "agentmesh_node_b_h2c") or the
// original upstream destination hostname as :authority / Host.
func withLoopbackHostCheck(enabled bool, next http.Handler) http.Handler {
	if !enabled {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fromLocalSocket(r) || r.Host == "" || isEnvoyGatewayPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		if strings.EqualFold(host, "localhost") {
			next.ServeHTTP(w, r)
			return
		}
		if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
			next.ServeHTTP(w, r)
			return
		}
		logger.Warnw("Gateway Rejected Non-Loopback Host Header", "host", r.Host, "path", r.URL.Path)
		http.Error(w, "Forbidden: invalid Host header", http.StatusForbidden)
	})
}

func isEnvoyGatewayPath(path string) bool {
	return strings.HasPrefix(path, "/envoy.service.") ||
		path == "/ext_authz" ||
		strings.HasPrefix(path, "/ext_authz/")
}

func writeProtoJSONResponse(w http.ResponseWriter, msg proto.Message) {
	b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(msg)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to marshal response: %v", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func decodeStrictProtoJSON(w http.ResponseWriter, r *http.Request, msg proto.Message) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return fmt.Errorf("reading request body: %w", err)
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil
	}
	return protojson.UnmarshalOptions{DiscardUnknown: false}.Unmarshal(body, msg)
}
