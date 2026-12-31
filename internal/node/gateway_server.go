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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/envoy"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/llmgateway"
	"github.com/google/agentmesh/internal/tlsconfig"
	"github.com/google/agentmesh/internal/usage"
	"github.com/prometheus/client_golang/prometheus"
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

func attachPeerCredsConnContext(ctx context.Context, c net.Conn) context.Context {
	ctx = markLocalSocketConn(ctx, c)
	uid, pid, ok := peerCredsFromConn(c)
	return context.WithValue(ctx, operatorPeerContextKey{}, operatorPeerCreds{uid: uid, pid: pid, ok: ok})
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
	mux.Handle("/oauth/token", rejectWrappedAgentOnSocket(rt, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ms := rt.acquireMesh()
		if ms == nil || ms.node == nil {
			if ms != nil {
				rt.releaseMesh(ms)
			}
			http.Error(w, "Service Unavailable: mesh not attached", http.StatusServiceUnavailable)
			return
		}
		defer rt.releaseMesh(ms)
		if ms.node.IsRestoreFrozen() {
			http.Error(w, "Service Unavailable: Post-Restore Entropy Gate Frozen", http.StatusServiceUnavailable)
			return
		}
		handleNodeOAuthToken(ms.node, token, w, r)
	})))
	mux.Handle("/oauth/revoke", rejectWrappedAgentOnSocket(rt, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ms := rt.acquireMesh()
		if ms == nil || ms.node == nil {
			if ms != nil {
				rt.releaseMesh(ms)
			}
			http.Error(w, "Service Unavailable: mesh not attached", http.StatusServiceUnavailable)
			return
		}
		defer rt.releaseMesh(ms)
		if ms.node.IsRestoreFrozen() {
			http.Error(w, "Service Unavailable: Post-Restore Entropy Gate Frozen", http.StatusServiceUnavailable)
			return
		}
		handleNodeOAuthRevoke(ms.node, token, w, r)
	})))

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
	envoyGW.TrustedTransport = func(r *http.Request) bool {
		return fromTrustedTransport(r) && !rt.isWrappedAgentRequest(r)
	}
	envoyGW.RegisterRoutesWrapped(mux, func(h http.Handler) http.Handler {
		return rejectWrappedAgentOnSocket(rt, h)
	})

	// Prometheus metrics: includes process-wide metrics, gateway runtime gauges,
	// and attached mesh node gauges.
	mux.Handle("/metrics", rejectWrappedAgentOnSocket(rt, withAuth(token, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gatherers := prometheus.Gatherers{prometheus.DefaultGatherer, rt.metricsGatherer()}
		if ms := rt.acquireMesh(); ms != nil {
			defer rt.releaseMesh(ms)
			if ms.node != nil {
				gatherers = append(gatherers, ms.node.metricsGatherer())
			}
		}
		promhttp.HandlerFor(gatherers, promhttp.HandlerOpts{}).ServeHTTP(w, r)
	}))))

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

	// Read-only session-scoped telemetry on the agent plane so wrapped agent
	// helpers (e.g. Claude Code statusLine) work without accessing operator.sock.
	mux.Handle("GET /gateway/session-status", withGatewayAuthMode(rt, token, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		meta := llmgateway.RequestMetaFromContext(r.Context())
		effMode := rt.EffectiveModeForCaller(meta.SessionMode)
		writeProtoJSONResponse(w, rt.ScopedStatus(r.Context(), effMode, meta.SessionID, meta.PinnedProvider, meta.PinnedModel))
	})))
	mux.Handle("GET /gateway/session-stats", withGatewayAuthMode(rt, token, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		meta := llmgateway.RequestMetaFromContext(r.Context())
		effMode := rt.EffectiveModeForCaller(meta.SessionMode)
		stats, err := rt.queryScopedStatsFromHTTP(r, effMode, meta.SessionID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeProtoJSONResponse(w, stats)
	})))

	// Mesh-specific endpoints delegating dynamically to the active meshSession.
	mux.Handle("/mesh/service/discover", withDynamicMeshAuth(rt, token, true, true, func(ms *meshSession, w http.ResponseWriter, r *http.Request) {
		handleDiscoverService(ms.node, w, r)
	}))
	mux.Handle("/mesh/identity", rejectWrappedAgentOnSocket(rt, withAuth(token, true, requireIdentityEvidenceTransport(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ms := rt.acquireMesh()
		if ms == nil || ms.node == nil {
			if ms != nil {
				rt.releaseMesh(ms)
			}
			http.Error(w, "Service Unavailable: mesh not attached", http.StatusServiceUnavailable)
			return
		}
		defer rt.releaseMesh(ms)
		if ms.node.IsRestoreFrozen() {
			http.Error(w, "Service Unavailable: Post-Restore Entropy Gate Frozen", http.StatusServiceUnavailable)
			return
		}
		handleIdentityEvidence(ms.node, w, r)
	})))))
	mux.Handle("/mesh/identity/", rejectWrappedAgentOnSocket(rt, withAuth(token, true, requireIdentityEvidenceTransport(http.HandlerFunc(handleIdentityEvidenceNotFound)))))
	mux.Handle("/mesh/peer/", rejectWrappedAgentOnSocket(rt, withAuth(token, true, requireIdentityEvidenceTransport(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ms := rt.acquireMesh()
		if ms == nil || ms.node == nil || !ms.node.IsConnected() {
			if ms != nil {
				rt.releaseMesh(ms)
			}
			http.Error(w, "Service Unavailable: Not connected to the mesh", http.StatusServiceUnavailable)
			return
		}
		defer rt.releaseMesh(ms)
		if ms.node.IsRestoreFrozen() {
			http.Error(w, "Service Unavailable: Post-Restore Entropy Gate Frozen", http.StatusServiceUnavailable)
			return
		}
		handlePeerEvidence(ms.node, w, r)
	})))))
	mux.Handle("/mesh/", withDynamicMeshAuth(rt, token, false, true, func(ms *meshSession, w http.ResponseWriter, r *http.Request) {
		ms.egress.ServeHTTP(w, r)
	}))
	mux.Handle("/egress/", withDynamicMeshAuth(rt, token, true, false, func(ms *meshSession, w http.ResponseWriter, r *http.Request) {
		handleLocalEgress(ms.node, w, r)
	}))
	mux.Handle("/debug/", rejectWrappedAgentOnSocket(rt, withAuth(token, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	}))))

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
		ConnContext:       attachPeerCredsConnContext,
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

	// Bind TCP listener synchronously before serving so bound addresses propagate
	// to any initial mesh node prior to serving the first request (race-free).
	var tcpListener net.Listener
	var startTCPServe func()
	if addr != "" {
		var err error
		tcpListener, startTCPServe, err = prepareGatewayTCP(agentSrv, rt, addr, token, certFile, keyFile, caFile)
		if err != nil {
			if agentSockListener != nil {
				_ = agentSockListener.Close()
			}
			return nil, nil, err
		}
	}

	if ms := rt.acquireMesh(); ms != nil {
		if ms.node != nil {
			ms.node.BoundHTTPAddr = rt.BoundHTTPAddr
			ms.node.BoundSocketPath = rt.BoundSocketPath
		}
		rt.releaseMesh(ms)
	}

	if startTCPServe != nil {
		startTCPServe()
	}
	serveSocket(agentSrv, agentSockListener, agentSocketPath)

	// Start dedicated operator.sock control server (never mounted on TCP).
	var opSrv *http.Server
	if operatorSocketPath != "" {
		if len(operatorSocketPath) >= 104 && addr != "" {
			logger.Warnw("Gateway operator socket disabled: path exceeds the 103-byte Unix socket limit", "path", operatorSocketPath)
		} else {
			opListener, err := listenOperatorSocket(operatorSocketPath)
			if err != nil {
				if tcpListener != nil {
					_ = tcpListener.Close()
				}
				_ = agentSrv.Close()
				return nil, nil, fmt.Errorf("binding operator socket %s: %w", operatorSocketPath, err)
			}
			rt.BoundOperatorSocketPath = operatorSocketPath
			opSrv = buildOperatorServer(rt)
			logger.Infow("Serving gateway operator API on Unix socket", "path", operatorSocketPath)
			go func() {
				if err := opSrv.Serve(opListener); err != nil && err != http.ErrServerClosed {
					logger.Errorw("Gateway operator socket server error", "path", operatorSocketPath, "error", err)
				}
			}()
		}
	}

	return agentSrv, opSrv, nil
}

func prepareGatewayTCP(server *http.Server, rt *GatewayRuntime, addr, token, certFile, keyFile, caFile string) (net.Listener, func(), error) {
	if certFile != "" && keyFile != "" {
		reloader, err := newSidecarCertReloader(certFile, keyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("gateway TLS: %w", err)
		}
		tlsConfig := reloader.ServerTLSConfig()
		isMTLS := false
		if caFile != "" {
			caCertPool, err := tlsconfig.LoadCACertPool(caFile)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to load CA cert: %w", err)
			}
			tlsConfig.ClientCAs = caCertPool
			tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
			isMTLS = true
		}
		if !isMTLS && token == "" {
			return nil, nil, fmt.Errorf("token is mandatory when not using mTLS")
		}
		fipsActive := fipsmode.Active()
		if activeNode, release := rt.ActiveNode(); activeNode != nil {
			fipsActive = fipsActive || activeNode.config.FIPS
			release()
		}
		hardenedTLS, err := fipsmode.TLSConfigForMode(tlsConfig, fipsActive)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to configure gateway TLS: %w", err)
		}
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to listen on %s: %w", addr, err)
		}
		actualAddr := listener.Addr().String()
		rt.BoundHTTPAddr = actualAddr
		rt.BoundTLS = true
		server.TLSConfig = hardenedTLS
		reloaderCtx, cancelReloader := context.WithCancel(context.Background())
		server.RegisterOnShutdown(cancelReloader)
		start := func() {
			go reloader.Start(reloaderCtx)
			logger.Infof("Starting MCP server on TCP address %s (with TLS Sidecar)", actualAddr)
			go func() {
				defer cancelReloader()
				if err := server.ServeTLS(listener, "", ""); err != nil && err != http.ErrServerClosed {
					logger.Errorw("Gateway TCP server error", "address", actualAddr, "error", err)
				}
			}()
		}
		return listener, start, nil
	}

	if token == "" {
		return nil, nil, fmt.Errorf("token is mandatory when not using mTLS")
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to listen on %s: %w", addr, err)
	}
	actualAddr := listener.Addr().String()
	rt.BoundHTTPAddr = actualAddr
	rt.BoundTLS = false
	start := func() {
		logger.Infof("Starting MCP server on TCP address %s", actualAddr)
		go func() {
			if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
				logger.Errorw("Gateway TCP server error", "address", actualAddr, "error", err)
			}
		}()
	}
	return listener, start, nil
}

// listenOperatorSocket binds operator.sock inside a 0700 directory with 0600
// permissions and verifies neither the parent directory nor socket path is a symlink.
func listenOperatorSocket(sockPath string) (net.Listener, error) {
	dir := filepath.Dir(sockPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("creating operator socket directory: %w", err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("inspecting operator socket directory %s: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("operator socket directory %s must not be a symlink", dir)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, fmt.Errorf("setting permissions on operator socket directory %s: %w", dir, err)
	}
	if pfi, pErr := os.Lstat(sockPath); pErr == nil {
		if pfi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("operator socket path %s must not be a symlink", sockPath)
		}
	} else if !os.IsNotExist(pErr) {
		return nil, fmt.Errorf("inspecting operator socket path %s: %w", sockPath, pErr)
	}
	return listenLocalSocket(sockPath)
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
		if zone != "" {
			zone = api.NormalizeTrustZone(zone)
		}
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
		var req api.GatewayMeshAttachRequest
		if err := decodeStrictProtoJSON(w, r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := rt.HotAttach(r.Context(), &req); err != nil {
			switch {
			case errors.Is(err, ErrMeshAttachNotConfigured):
				http.Error(w, err.Error(), http.StatusNotImplemented)
			case errors.Is(err, ErrMeshAttachForbidden):
				http.Error(w, err.Error(), http.StatusForbidden)
			default:
				http.Error(w, fmt.Sprintf("mesh attach failed: %v", err), http.StatusBadGateway)
			}
			return
		}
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
		var wrapperPID int
		if creds, ok := r.Context().Value(operatorPeerContextKey{}).(operatorPeerCreds); ok && creds.ok && creds.pid > 0 {
			wrapperPID = creds.pid
		}
		resp, err := rt.CreateWrapSessionWithWrapperPID(&req, wrapperPID)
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
		var req api.BindWrapSessionPIDRequest
		if err := decodeStrictProtoJSON(w, r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.GetPid() <= 0 {
			http.Error(w, "pid must be a positive integer", http.StatusBadRequest)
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
		if base := rt.uiBaseURL(); base != "" {
			uiURL = fmt.Sprintf("%s?op_token=%s", base, tok)
		}
		writeProtoJSONResponse(w, &api.GatewayUISessionResponse{
			Token:      tok,
			Url:        uiURL,
			ExpireTime: timestamppb.New(exp),
		})
	})

	// Operator-socket ACP supervisor controls (delegated to optional ACPController).
	mux.HandleFunc("GET /acp/status", func(w http.ResponseWriter, r *http.Request) {
		ctrl := rt.getACPController()
		if ctrl == nil {
			writeProtoJSONResponse(w, &api.ACPStatusResponse{})
			return
		}
		writeProtoJSONResponse(w, ctrl.Status(r.Context()))
	})

	mux.HandleFunc("POST /acp/pair", func(w http.ResponseWriter, r *http.Request) {
		ctrl := rt.getACPController()
		if ctrl == nil {
			http.Error(w, "ACP supervisor controller is not initialized", http.StatusNotImplemented)
			return
		}
		var req api.ACPPairRequest
		if err := decodeStrictProtoJSON(w, r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := ctrl.Pair(r.Context(), &req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeProtoJSONResponse(w, resp)
	})

	mux.HandleFunc("POST /acp/serve", func(w http.ResponseWriter, r *http.Request) {
		ctrl := rt.getACPController()
		if ctrl == nil {
			http.Error(w, "ACP supervisor controller is not initialized", http.StatusNotImplemented)
			return
		}
		var req api.ACPServeRequest
		if err := decodeStrictProtoJSON(w, r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := ctrl.Serve(r.Context(), &req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeProtoJSONResponse(w, resp)
	})

	mux.HandleFunc("GET /acp/serve/{name}/hold", func(w http.ResponseWriter, r *http.Request) {
		ctrl := rt.getACPController()
		name := r.PathValue("name")
		if ctrl == nil || !ctrl.HasService(name) {
			http.Error(w, "ACP service not found", http.StatusNotFound)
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
		_ = ctrl.Unregister(context.Background(), name)
	})

	mux.HandleFunc("DELETE /acp/serve/{name}", func(w http.ResponseWriter, r *http.Request) {
		ctrl := rt.getACPController()
		if ctrl == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err := ctrl.Unregister(r.Context(), r.PathValue("name")); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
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

	baseCtx := rt.baseCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	return &http.Server{
		Handler:           observeRequests(withOperatorGuard(rt, mux)),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
		ConnContext:       attachPeerCredsConnContext,
	}
}

func withOperatorGuard(rt *GatewayRuntime, next http.Handler) http.Handler {
	myUID := os.Getuid()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !fromLocalSocket(r) {
			gatewayAuthRejectionsTotal.WithLabelValues("operator_socket", "non_socket").Inc()
			logger.Warnw("Operator Socket Rejected Non-Socket Request", "path", r.URL.Path)
			http.Error(w, "Forbidden: operator API requires Unix domain socket", http.StatusForbidden)
			return
		}
		creds, ok := r.Context().Value(operatorPeerContextKey{}).(operatorPeerCreds)
		if !ok || !creds.ok || creds.pid <= 0 {
			gatewayAuthRejectionsTotal.WithLabelValues("operator_socket", "missing_peer_creds").Inc()
			logger.Warnw("Operator Socket Rejected Unverified Peer Credentials", "path", r.URL.Path)
			http.Error(w, "Forbidden: unable to verify Unix socket peer credentials", http.StatusForbidden)
			return
		}
		if myUID >= 0 && creds.uid != myUID && creds.uid != 0 {
			gatewayAuthRejectionsTotal.WithLabelValues("operator_socket", "foreign_uid").Inc()
			logger.Warnw("Operator Socket Rejected Foreign UID", "peer_uid", creds.uid, "owner_uid", myUID)
			http.Error(w, "Forbidden: operator socket owner mismatch", http.StatusForbidden)
			return
		}
		if rt.hasSpawnInFlight() || rt.isWrappedAgentPID(creds.pid) {
			gatewayAuthRejectionsTotal.WithLabelValues("operator_socket", "wrapped_agent_pid").Inc()
			logger.Warnw("Operator Socket Rejected Wrapped Agent Process", "peer_pid", creds.pid, "path", r.URL.Path)
			http.Error(w, "Forbidden: wrapped coding agent processes cannot access operator.sock", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func rejectWrappedAgentOnSocket(rt *GatewayRuntime, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rt.isWrappedAgentRequest(r) {
			gatewayAuthRejectionsTotal.WithLabelValues("agent_socket", "wrapped_agent_pid").Inc()
			logger.Warnw("Agent Socket Rejected Wrapped Agent Process", "path", r.URL.Path)
			http.Error(w, "Forbidden: wrapped agent processes cannot bypass wrap session via agent socket", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func handleGatewayReadyz(rt *GatewayRuntime) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if rt.gateway.Mode() == api.GatewayMode_GATEWAY_MODE_MESH {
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
	return withGatewayAuthMode(rt, staticToken, true, next)
}

func withGatewayAuthMode(rt *GatewayRuntime, staticToken string, allowMeshOnly bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		type candidate struct {
			header      string
			value       string
			passthrough string
		}
		var cands []candidate
		addCand := func(hdr, val, passthrough string) {
			val = strings.TrimSpace(val)
			passthrough = strings.TrimSpace(passthrough)
			if val != "" {
				if passthrough == "" {
					passthrough = val
				}
				cands = append(cands, candidate{header: hdr, value: val, passthrough: passthrough})
			}
		}

		if v := strings.TrimSpace(r.Header.Get(api.HeaderMeshAuthentication)); v != "" {
			parts := strings.SplitN(v, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
				gatewayAuthRejectionsTotal.WithLabelValues("gateway", "invalid_mesh_auth_format").Inc()
				logger.Warnw("Gateway Rejected Malformed Mesh Auth Header", "path", r.URL.Path)
				http.Error(w, fmt.Sprintf("Invalid %q header format", api.HeaderMeshAuthentication), http.StatusUnauthorized)
				return
			}
			addCand(api.HeaderMeshAuthentication, parts[1], "")
		}
		if v := strings.TrimSpace(r.Header.Get(api.HeaderMeshBiscuit)); v != "" {
			raw := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(v, "Bearer "), "bearer "))
			addCand(api.HeaderMeshBiscuit, raw, "")
		}
		if v := strings.TrimSpace(r.Header.Get("Authorization")); v != "" {
			if parts := strings.SplitN(v, " ", 2); len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
				tok := strings.TrimSpace(parts[1])
				addCand("Authorization", tok, "Bearer "+tok)
			} else {
				addCand("Authorization", v, v)
			}
		}
		addCand("x-api-key", r.Header.Get("x-api-key"), r.Header.Get("x-api-key"))
		addCand("x-goog-api-key", r.Header.Get("x-goog-api-key"), r.Header.Get("x-goog-api-key"))

		// Hard capability isolation: proxy tokens (amw_proxy_) can NEVER reach LLM or MCP routes.
		for _, c := range cands {
			if strings.HasPrefix(c.value, wrapTokenPrefixProxy) {
				gatewayAuthRejectionsTotal.WithLabelValues("gateway", "proxy_token_on_llm").Inc()
				logger.Warnw("Gateway Rejected Proxy Token on LLM/MCP Route", "path", r.URL.Path, "header", c.header)
				http.Error(w, "Forbidden: proxy token cannot access LLM or MCP endpoints", http.StatusForbidden)
				return
			}
		}

		requiredLabels, lErr := parseRequiredLabels(r.Header.Get(api.HeaderMeshRequiredLabels))
		if lErr != nil {
			gatewayAuthRejectionsTotal.WithLabelValues("gateway", "invalid_required_labels").Inc()
			http.Error(w, fmt.Sprintf("invalid %s header: %v", api.HeaderMeshRequiredLabels, lErr), http.StatusBadRequest)
			return
		}
		r.Header.Del(api.HeaderMeshRequiredLabels)

		var meta llmgateway.RequestMeta
		meta.RequiredLabels = requiredLabels

		authenticated := false
		usedLocalToken := false
		usedMeshCred := false
		usedTrustedTransport := false
		var matchedHeader string

		// 1. Check for a wrap session LLM token (amw_llm_).
		for _, c := range cands {
			if strings.HasPrefix(c.value, wrapTokenPrefixLLM) {
				ws, ok := rt.lookupLLMToken(c.value)
				if !ok {
					gatewayAuthRejectionsTotal.WithLabelValues("gateway", "invalid_wrap_token").Inc()
					logger.Warnw("Gateway Rejected Invalid or Expired Wrap Token", "path", r.URL.Path, "header", c.header)
					http.Error(w, "Unauthorized: invalid or expired wrap session token", http.StatusUnauthorized)
					return
				}
				meta.SessionID = ws.id
				meta.Client = ws.client
				meta.SessionMode = ws.mode
				meta.PinnedProvider = ws.pinnedProvider
				meta.PinnedModel = ws.pinnedModel
				meta.RestrictRemoteMCP = ws.restrictRemoteMCP
				authenticated = true
				usedLocalToken = true
				matchedHeader = c.header
				break
			}
		}

		// 2. Check static sidecar API token.
		if !authenticated && staticToken != "" {
			for _, c := range cands {
				if c.header != api.HeaderMeshBiscuit && constantTimeEqual(c.value, staticToken) {
					authenticated = true
					usedLocalToken = true
					matchedHeader = c.header
					break
				}
			}
		}

		// 3. Check Mesh Biscuit / JWT when mesh is attached (also binds caller identity
		// on local socket or mTLS when explicitly provided). When already authenticated
		// via a wrap or static token, ONLY inspect explicit mesh headers so third-party
		// OAuth/API keys in Authorization or x-api-key are never sent to /token/exchange.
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
				isExplicitMeshHeader := c.header == api.HeaderMeshAuthentication || c.header == api.HeaderMeshBiscuit
				if usedLocalToken && !isExplicitMeshHeader {
					continue
				}
				if attachedNode == nil {
					break
				}
				biscuitBytes, isMeshCred, err := attachedNode.resolveCallerCredential(r.Context(), c.value)
				if isMeshCred {
					if err != nil {
						rt.releaseMesh(ms)
						gatewayAuthRejectionsTotal.WithLabelValues("gateway", "mesh_cred_rejected").Inc()
						logger.Warnw("Gateway Rejected Mesh Credential", "path", r.URL.Path, "header", c.header, "error", err.Error())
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
					if allowMeshOnly || authenticated {
						authenticated = true
					}
					usedMeshCred = true
					if matchedHeader == "" {
						matchedHeader = c.header
					}
					break
				} else if isExplicitMeshHeader {
					rt.releaseMesh(ms)
					gatewayAuthRejectionsTotal.WithLabelValues("gateway", "invalid_mesh_header").Inc()
					logger.Warnw("Gateway Rejected Unrecognized Mesh Credential", "path", r.URL.Path, "header", c.header)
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
					gatewayAuthRejectionsTotal.WithLabelValues("gateway", "mesh_unattached_mesh_header").Inc()
					logger.Warnw("Gateway Rejected Mesh Header While Mesh Detached", "path", r.URL.Path, "header", c.header)
					http.Error(w, "Forbidden", http.StatusForbidden)
					return
				}
			}
		}

		// 4. Local Unix socket (excluding wrapped agent PIDs) or TCP mTLS
		// (verified client certificate) authenticates transport. Never fall
		// back on an empty staticToken, which would admit wrapped agents on
		// agentmesh.sock with empty RequestMeta in socket-only or mTLS mode.
		if !authenticated {
			if fromLocalSocket(r) {
				if !rt.isWrappedAgentRequest(r) {
					authenticated = true
					usedTrustedTransport = true
				}
			} else if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
				authenticated = true
				usedTrustedTransport = true
			}
		}

		if authenticated && !usedLocalToken && !usedTrustedTransport && usedMeshCred {
			if rt.gateway == nil || !api.ModeAllowsTrustZone(rt.gateway.Mode(), api.TrustZonePrivate) {
				gatewayAuthRejectionsTotal.WithLabelValues("gateway", "mesh_cred_mode_blocked").Inc()
				logger.Warnw("Gateway Rejected Mesh-Only Credential Under Daemon Mode", "path", r.URL.Path)
				http.Error(w, "Forbidden: mesh mode is not permitted by gateway mode", http.StatusForbidden)
				return
			}
			meta.SessionMode = api.GatewayMode_GATEWAY_MODE_MESH
			effMode := rt.EffectiveModeForCaller(meta.SessionMode)
			var allowedModes []string
			if mp := rt.getManagedPolicy(); mp != nil {
				allowedModes = mp.AllowedModes
			}
			if !api.ModeAllowsTrustZone(effMode, api.TrustZonePrivate) ||
				(len(allowedModes) > 0 && !api.ModeAllowedByManagedModes(api.GatewayMode_GATEWAY_MODE_MESH, allowedModes)) {
				gatewayAuthRejectionsTotal.WithLabelValues("gateway", "mesh_cred_mode_blocked").Inc()
				logger.Warnw("Gateway Rejected Mesh-Only Credential Under Policy Mode", "path", r.URL.Path, "effective_mode", api.GatewayModeString(effMode))
				http.Error(w, "Forbidden: mesh mode is not permitted by gateway policy", http.StatusForbidden)
				return
			}
			r = r.WithContext(withGatewayMeshOnlyAuth(r.Context()))
		}

		if !authenticated {
			if len(cands) == 0 {
				gatewayAuthRejectionsTotal.WithLabelValues("gateway", "missing_token").Inc()
				logger.Warnw("Gateway Rejected Unauthenticated Request", "path", r.URL.Path)
				http.Error(w, "Unauthorized: missing API or wrap session token", http.StatusUnauthorized)
			} else {
				gatewayAuthRejectionsTotal.WithLabelValues("gateway", "invalid_credential").Inc()
				logger.Warnw("Gateway Rejected Invalid Credential", "path", r.URL.Path)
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
			meta.PassthroughAuth = c.passthrough
			break
		}

		// Never forward inbound gateway/sidecar auth headers downstream.
		llmgateway.ScrubAllInboundAuthHeaders(r.Header)
		r = r.WithContext(llmgateway.WithRequestMeta(r.Context(), meta))
		next.ServeHTTP(w, r)
	})
}

type gatewayMeshOnlyAuthKey struct{}

func withGatewayMeshOnlyAuth(ctx context.Context) context.Context {
	return context.WithValue(ctx, gatewayMeshOnlyAuthKey{}, true)
}

func isGatewayMeshOnlyAuth(ctx context.Context) bool {
	v, _ := ctx.Value(gatewayMeshOnlyAuthKey{}).(bool)
	return v
}

func withDynamicMeshAuth(
	rt *GatewayRuntime,
	token string,
	allowAuthFallback bool,
	requireConnected bool,
	fn func(ms *meshSession, w http.ResponseWriter, r *http.Request),
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rt.isWrappedAgentRequest(r) {
			gatewayAuthRejectionsTotal.WithLabelValues("agent_socket", "wrapped_agent_mesh_route").Inc()
			logger.Warnw("Agent Socket Rejected Wrapped Agent on Mesh Route", "path", r.URL.Path)
			http.Error(w, "Forbidden: wrapped agent processes cannot bypass wrap session via agent socket", http.StatusForbidden)
			return
		}
		effMode := rt.EffectiveModeForCaller(api.GatewayMode_GATEWAY_MODE_UNSPECIFIED)
		if effMode == api.GatewayMode_GATEWAY_MODE_OFFLINE || !api.ModeAllowsTrustZone(effMode, api.TrustZonePrivate) {
			gatewayAuthRejectionsTotal.WithLabelValues("gateway", "mode_blocks_mesh_route").Inc()
			logger.Warnw("Gateway Blocked Mesh/Egress Route by Mode", "mode", api.GatewayModeString(effMode), "path", r.URL.Path)
			http.Error(w, fmt.Sprintf("Forbidden: route %s is blocked in %s mode", r.URL.Path, api.GatewayModeString(effMode)), http.StatusForbidden)
			return
		}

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
		h = withNotRestoreFrozen(ms.node, h)
		withCallerOrTokenAuth(ms.node, token, allowAuthFallback, h).ServeHTTP(w, r)
	})
}

func (rt *GatewayRuntime) queryScopedStatsFromHTTP(r *http.Request, effMode api.GatewayMode, sessionID string) (*api.GatewayStatsResponse, error) {
	q := r.URL.Query()
	window := 5 * time.Hour
	if s := q.Get("since"); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			window = d
		}
	}
	now := time.Now().UTC()
	filter := usage.QueryFilter{
		Start:     now.Add(-window),
		End:       now,
		SessionID: sessionID,
		GroupBy:   strings.TrimSpace(q.Get("group_by")),
	}
	switch effMode {
	case api.GatewayMode_GATEWAY_MODE_PUBLIC:
		filter.TrustZone = api.TrustZonePublic
	case api.GatewayMode_GATEWAY_MODE_MESH:
		filter.TrustZone = api.TrustZonePrivate
	case api.GatewayMode_GATEWAY_MODE_OFFLINE:
		filter.TrustZone = api.TrustZoneOnDevice
	}
	return rt.ledger.QueryStats(r.Context(), filter)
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
	return err == nil && ip.Unmap().IsLoopback()
}

// withLoopbackHostCheck rejects missing or non-loopback Host headers on
// loopback-bound TCP listeners to prevent DNS-rebinding attacks against the
// local gateway/UI. Envoy ext_authz and gRPC ext_proc filter routes are exempt
// because Envoy legitimately sends its cluster name (e.g. "agentmesh_node_b_h2c")
// or the original upstream destination hostname as :authority / Host.
func withLoopbackHostCheck(enabled bool, next http.Handler) http.Handler {
	if !enabled {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fromLocalSocket(r) || isEnvoyGatewayPath(r.URL.Path, r.URL.RawPath) {
			next.ServeHTTP(w, r)
			return
		}
		if strings.TrimSpace(r.Host) == "" {
			gatewayAuthRejectionsTotal.WithLabelValues("gateway", "missing_host").Inc()
			logger.Warnw("Gateway Rejected Missing Host Header", "path", r.URL.Path)
			http.Error(w, "Forbidden: missing Host header", http.StatusForbidden)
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
		if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsLoopback() {
			next.ServeHTTP(w, r)
			return
		}
		gatewayAuthRejectionsTotal.WithLabelValues("gateway", "non_loopback_host").Inc()
		logger.Warnw("Gateway Rejected Non-Loopback Host Header", "host", r.Host, "path", r.URL.Path)
		http.Error(w, "Forbidden: invalid Host header", http.StatusForbidden)
	})
}

func isEnvoyGatewayPath(urlPath, rawPath string) bool {
	if strings.Contains(urlPath, "..") || strings.Contains(rawPath, "..") {
		return false
	}
	clean := path.Clean(urlPath)
	switch clean {
	case envoy.ExtAuthzV3MethodPath, envoy.ExtAuthzV2MethodPath, envoy.ExtProcMethodPath, "/ext_authz":
		return true
	}
	return strings.HasPrefix(clean, "/ext_authz/")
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
