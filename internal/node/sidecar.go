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
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/tlsconfig"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// StartSidecarServer serves the node's local API on a TCP address, on a Unix
// socket, or on both. An empty addr disables the TCP listener; an empty
// socketPath disables the socket.
func StartSidecarServer(node *AgentMeshNode, addr, socketPath, token, certFile, keyFile, caFile string) (*http.Server, error) {
	mux := http.NewServeMux()

	// Public endpoints
	mux.HandleFunc("/healthz", handleHealthz)
	mux.HandleFunc("/readyz", handleReadyzFor(node))
	mux.HandleFunc("/.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
		handleOAuthProtectedResource(node, w, r)
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		handleOAuthAuthorizationServer(node, w, r)
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		handleNodeOAuthToken(node, token, w, r)
	})
	mux.HandleFunc("/oauth/revoke", func(w http.ResponseWriter, r *http.Request) {
		handleNodeOAuthRevoke(node, token, w, r)
	})
	newNodeEnvoyGateway(node).RegisterRoutes(mux)

	// Gated like the rest: the labels carry peer IDs and per-peer request counts,
	// and this mux is reachable by any local process over TCP. Socket callers are
	// unaffected, which is how every scrape in this repo reads it.
	mux.Handle("/metrics", withAuth(token, true, node.metricsHandler()))

	// Protected endpoints. allowAuthorizationFallback=true is safe here: none of
	// these ever forward the inbound Authorization header to another service.
	// Services are declared in the node's configuration and registered at
	// startup; there is deliberately no runtime registration surface, so no
	// credential held by an agent can point the mesh at a new backend or
	// withdraw a sibling service.
	mux.Handle("/mesh/service/discover", withCallerOrTokenAuth(node, token, true, withMeshConnection(node, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleDiscoverService(node, w, r)
	}))))

	// Identity evidence is local owner/control-plane material, not an agent tool.
	// Require a channel that authenticates the sidecar back to the caller: the
	// filesystem-protected Unix socket, or verified mTLS when TCP is unavoidable.
	mux.Handle("/mesh/identity", withAuth(token, true, requireIdentityEvidenceTransport(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleIdentityEvidence(node, w, r)
	}))))
	mux.Handle("/mesh/identity/", withAuth(token, true, requireIdentityEvidenceTransport(http.HandlerFunc(handleIdentityEvidenceNotFound))))
	mux.Handle("/mesh/peer/", withAuth(token, true, requireIdentityEvidenceTransport(withMeshConnection(node, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlePeerEvidence(node, w, r)
	})))))

	// Operator diagnostics (#318): agent-invisible, and deliberately not behind
	// withMeshConnection — they must answer while the mesh is unreachable.
	mux.Handle("/debug/", withAuth(token, true, newDebugHandler(node)))

	// Mount Egress Proxy. allowAuthorizationFallback=false is required here: this
	// handler forwards Authorization to the destination service, so it must never
	// also accept it as the local gate credential (would leak the sidecar token off-node).
	egress := createEgressProxy(node)
	mux.Handle("/mesh/", withCallerOrTokenAuth(node, token, false, withMeshConnection(node, egress)))

	// OpenAI-compatible facade: point any OpenAI SDK at the sidecar.
	// allowAuthorizationFallback=true lets SDKs send the sidecar token as their
	// api_key; withCallerOrTokenAuth strips whichever header carried it, so an
	// Authorization header that survives the gate is the backend's own credential
	// and is forwarded like on the egress path.
	facade := newOpenAIFacade(node, egress)
	mux.Handle("/v1/models", withCallerOrTokenAuth(node, token, true, withMeshConnection(node, http.HandlerFunc(facade.handleModels))))
	mux.Handle("/v1/chat/completions", withCallerOrTokenAuth(node, token, true, withMeshConnection(node, http.HandlerFunc(facade.handleCompletions))))
	mux.Handle("/v1/completions", withCallerOrTokenAuth(node, token, true, withMeshConnection(node, http.HandlerFunc(facade.handleCompletions))))

	// Egress destinations this node serves, for local clients. Same gate as
	// the facade: an SDK sends the sidecar token as its api_key. Whatever
	// Authorization survives the gate is dropped by the egress handler, which
	// presents the node's own credential to the destination. Not behind
	// withMeshConnection: the destination is outside the mesh.
	mux.Handle("/egress/", withCallerOrTokenAuth(node, token, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleLocalEgress(node, w, r)
	})))

	// Mount MCP handler
	mcpHandler := NewMCPHandler(node)
	mux.Handle("/", withCallerOrTokenAuth(node, token, true, withMeshConnection(node, mcpHandler)))

	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)

	server := &http.Server{
		Handler: observeRequests(withConnectTunnel(node, token, mux)),
		// Bound header-read time only: bodies/responses can legitimately stream
		// (MCP sessions, inference completions), so no ReadTimeout/WriteTimeout.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ConnContext:       markLocalSocketConn,
		Protocols:         &protocols,
	}

	if addr == "" && socketPath == "" {
		return nil, fmt.Errorf("no local API listener configured: set --bind-addr, --socket-path, or both")
	}
	if err := tlsconfig.ValidatePair(certFile, keyFile); err != nil {
		return nil, fmt.Errorf("both --tls-cert and --tls-key must be provided to enable TLS")
	}
	if caFile != "" && certFile == "" {
		return nil, fmt.Errorf("--tls-ca requires --tls-cert and --tls-key")
	}

	var socketListener net.Listener
	if socketPath != "" {
		l, err := bindLocalSocket(socketPath, addr == "")
		if err != nil {
			return nil, err
		}
		if l != nil {
			socketListener = l
			node.BoundSocketPath = socketPath
		}
	}

	if addr != "" {
		if err := serveTCP(server, node, addr, token, certFile, keyFile, caFile); err != nil {
			if socketListener != nil {
				_ = socketListener.Close()
			}
			return nil, err
		}
	}

	serveSocket(server, socketListener, socketPath)

	return server, nil
}

// bindLocalSocket binds the local API socket. Unless it is the only way into
// the node, a path the OS rejects only downgrades to a warning: the socket is a
// convenience on top of a working TCP listener and must never keep the node
// from starting. A nil listener with a nil error means exactly that.
func bindLocalSocket(socketPath string, required bool) (net.Listener, error) {
	listener, err := listenLocalSocket(socketPath)
	if err == nil {
		return listener, nil
	}
	if required {
		return nil, err
	}
	logger.Warnw("Local API socket disabled", "path", socketPath, "error", err)
	return nil, nil
}

func serveSocket(server *http.Server, listener net.Listener, socketPath string) {
	if listener == nil {
		return
	}
	logger.Infof("Serving the local API on Unix socket %s", socketPath)
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			logger.Errorw("Sidecar API socket server error", "path", socketPath, "error", err)
		}
	}()
}

// serveTCP starts the sidecar's TCP listener, which — unlike the Unix socket —
// is reachable by any local process and therefore always demands a token or
// mutual TLS.
func serveTCP(server *http.Server, node *AgentMeshNode, addr, token, certFile, keyFile, caFile string) error {
	if certFile != "" && keyFile != "" {
		reloader, err := newSidecarCertReloader(certFile, keyFile)
		if err != nil {
			return fmt.Errorf("sidecar TLS: %w", err)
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

		hardenedTLS, err := fipsmode.TLSConfigForMode(tlsConfig, node.config.FIPS || fipsmode.Active())
		if err != nil {
			return fmt.Errorf("failed to configure sidecar TLS: %w", err)
		}

		listener, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("failed to listen on %s: %w", addr, err)
		}
		actualAddr := listener.Addr().String()
		node.BoundHTTPAddr = actualAddr

		server.TLSConfig = hardenedTLS
		reloaderCtx, cancelReloader := context.WithCancel(context.Background())
		server.RegisterOnShutdown(cancelReloader)
		go reloader.Start(reloaderCtx)
		logger.Infof("Starting MCP server on TCP address %s (with TLS Sidecar)", actualAddr)
		go func() {
			defer cancelReloader()
			if err := server.ServeTLS(listener, "", ""); err != nil && err != http.ErrServerClosed {
				logger.Errorw("Sidecar API server error", "address", actualAddr, "error", err)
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
	node.BoundHTTPAddr = actualAddr

	logger.Infof("Starting MCP server on TCP address %s", actualAddr)
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			logger.Errorw("Sidecar API server error", "address", actualAddr, "error", err)
		}
	}()
	return nil
}

func newSidecarCertReloader(certFile, keyFile string) (*tlsconfig.CertReloader, error) {
	return tlsconfig.NewCertReloader(certFile, keyFile, tlsconfig.ReloaderOptions{
		OnReload: func(leaf *x509.Certificate) {
			logger.Infow("Sidecar TLS certificate reloaded",
				"cert_path", certFile,
				"subject", leaf.Subject.String(),
				"serial", leaf.SerialNumber.String(),
				"not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
		},
		OnError: func(err error) {
			logger.Warnw("Sidecar TLS certificate not reloaded; keeping the certificate in use",
				"cert_path", certFile,
				"key_path", keyFile,
				"error", err)
		},
		OnWarn: func(msg string) {
			logger.Warnw("Sidecar TLS certificate warning", "cert_path", certFile, "warning", msg)
		},
	})
}

// listenLocalSocket binds the local API to a Unix socket whose permissions are
// the credential: only the user who owns it can reach the mesh through it. A
// socket left behind by a crashed node is replaced, one a live node is still
// answering on is not.
func listenLocalSocket(path string) (net.Listener, error) {
	// The kernel's sun_path is a fixed-size buffer, and overflowing it only
	// yields "invalid argument" from bind(2).
	if len(path) >= 104 {
		return nil, fmt.Errorf("socket path %q is too long (%d bytes, the kernel allows 103)", path, len(path))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("creating the socket directory: %w", err)
	}

	if info, err := os.Stat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s already exists and is not a socket", path)
		}
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("another node is already listening on %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("removing the stale socket %s: %w", path, err)
		}
	}

	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listening on %s: %w", path, err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("restricting access to %s: %w", path, err)
	}
	return listener, nil
}

type localSocketContextKey struct{}

// markLocalSocketConn tags connections accepted on the Unix socket so the auth
// gate can tell them apart from anything arriving over TCP.
func markLocalSocketConn(ctx context.Context, c net.Conn) context.Context {
	if addr := c.LocalAddr(); addr != nil && addr.Network() == "unix" {
		return context.WithValue(ctx, localSocketContextKey{}, true)
	}
	return ctx
}

// fromLocalSocket reports whether the request arrived over the node's Unix socket.
func fromLocalSocket(r *http.Request) bool {
	authorized, _ := r.Context().Value(localSocketContextKey{}).(bool)
	return authorized
}

// fromTrustedTransport reports whether the transport authenticates the caller:
// the node's Unix socket, or TLS with a verified client certificate. The API
// token does not count, because applications hold it.
func fromTrustedTransport(r *http.Request) bool {
	return fromLocalSocket(r) || (r.TLS != nil && len(r.TLS.VerifiedChains) > 0)
}

// StartUnauthSidecarServer serves the enrollment-only API of a node that has no
// identity yet, on a TCP address, on a Unix socket, or on both.
func StartUnauthSidecarServer(controlPlaneURL, addr, socketPath, certFile, keyFile string) (*http.Server, error) {
	mux := http.NewServeMux()

	// Public endpoints
	mux.HandleFunc("/healthz", handleHealthz)
	mux.HandleFunc("/readyz", handleReadyzFor(nil))

	// Mount Unauthenticated MCP handler
	mcpHandler := NewUnauthenticatedMCPHandler(controlPlaneURL)
	mux.Handle("/", mcpHandler)

	server := &http.Server{
		Handler: mux,
		// Bound header-read time only: MCP sessions can legitimately stream.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	if addr == "" && socketPath == "" {
		return nil, fmt.Errorf("no local API listener configured: set --bind-addr, --socket-path, or both")
	}
	if err := tlsconfig.ValidatePair(certFile, keyFile); err != nil {
		return nil, fmt.Errorf("both --tls-cert and --tls-key must be provided to enable TLS")
	}

	var reloader *tlsconfig.CertReloader
	if addr != "" && certFile != "" && keyFile != "" {
		var err error
		reloader, err = newSidecarCertReloader(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("sidecar TLS: %w", err)
		}
	}

	var socketListener net.Listener
	if socketPath != "" {
		l, err := bindLocalSocket(socketPath, addr == "")
		if err != nil {
			return nil, err
		}
		socketListener = l
	}

	if addr != "" {
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			if socketListener != nil {
				_ = socketListener.Close()
			}
			return nil, fmt.Errorf("failed to listen on %s: %w", addr, err)
		}

		actualAddr := listener.Addr().String()
		if reloader != nil {
			hardenedTLS, err := fipsmode.TLSConfig(reloader.ServerTLSConfig())
			if err != nil {
				_ = listener.Close()
				if socketListener != nil {
					_ = socketListener.Close()
				}
				return nil, fmt.Errorf("failed to configure sidecar TLS: %w", err)
			}
			server.TLSConfig = hardenedTLS
			reloaderCtx, cancelReloader := context.WithCancel(context.Background())
			server.RegisterOnShutdown(cancelReloader)
			go reloader.Start(reloaderCtx)
			logger.Infof("Starting Unauthenticated MCP server on TCP address %s (with TLS Sidecar)", actualAddr)
			go func() {
				defer cancelReloader()
				if err := server.ServeTLS(listener, "", ""); err != nil && err != http.ErrServerClosed {
					logger.Errorw("Unauthenticated sidecar API server error", "address", actualAddr, "error", err)
				}
			}()
		} else {
			logger.Infof("Starting Unauthenticated MCP server on TCP address %s", actualAddr)
			go func() {
				if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
					logger.Errorw("Unauthenticated sidecar API server error", "address", actualAddr, "error", err)
				}
			}()
		}
	}

	serveSocket(server, socketListener, socketPath)

	return server, nil
}

func handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte("OK")); err != nil {
		logger.Errorw("Failed to write response", "error", err)
	}
}

// handleReadyzFor answers 200 only once the node holds an authenticated
// connection to a router, the same answer the metrics listener gives, so a
// probe or a harness reading either listener learns the same thing. A node
// without an identity yet (nil) is not ready.
func handleReadyzFor(node *AgentMeshNode) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if node == nil || node.debugReady() != nil || !node.IsConnected() {
			http.Error(w, "not connected to the mesh", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte("OK")); err != nil {
			logger.Errorw("Failed to write response", "error", err)
		}
	}
}

func withMeshConnection(node *AgentMeshNode, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if node != nil && !node.IsConnected() {
			logger.Warnw("[SidecarAuth] Request rejected: node not connected to mesh", "method", r.Method, "path", r.URL.Path)
			http.Error(w, "Service Unavailable: Not connected to the mesh", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// withAuth gates a handler behind the sidecar's shared-secret token.
//
// allowAuthorizationFallback additionally accepts the standard "Authorization"
// header as the local gate credential, for endpoints that never forward it to
// another service. It must be false for anything that proxies the request
// onward (the egress/inference proxy), since there "Authorization" is reserved
// exclusively for the destination's own credential and must never double as
// (or leak) the local sidecar token.
func withAuth(token string, allowAuthorizationFallback bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logger.Debugw("[SidecarAuth] Incoming request", "method", r.Method, "path", r.URL.Path, "remote_addr", r.RemoteAddr)
		if fromLocalSocket(r) {
			// Reaching the socket at all already proves the caller is the user
			// who owns it, which is the same bar as reading the token file.
			r.Header.Del(api.HeaderMeshAuthentication)
			stripSidecarTokenFromAuthorization(r, token)
			next.ServeHTTP(w, r)
			return
		}
		if token == "" {
			// If token is empty, we assume mTLS is handling authentication.
			// StartSidecarServer enforces that token is present if mTLS is not used.
			next.ServeHTTP(w, r)
			return
		}

		headerName := api.HeaderMeshAuthentication
		authHeader := r.Header.Get(headerName)
		if authHeader == "" && allowAuthorizationFallback {
			headerName = "Authorization"
			authHeader = r.Header.Get(headerName)
		}
		if authHeader == "" {
			accepted := fmt.Sprintf("%q", api.HeaderMeshAuthentication)
			if allowAuthorizationFallback {
				accepted += ` or "Authorization"`
			}
			logger.Warnw("[SidecarAuth] Request rejected: missing token header", "method", r.Method, "path", r.URL.Path, "header", accepted)
			http.Error(w, fmt.Sprintf("Unauthorized: missing %s header, e.g. %q: \"Bearer <api-token>\"", accepted, api.HeaderMeshAuthentication), http.StatusUnauthorized)
			return
		}

		parts := strings.Split(authHeader, " ")
		if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
			http.Error(w, fmt.Sprintf("Invalid %q header format, expected \"Bearer <api-token>\"", headerName), http.StatusUnauthorized)
			return
		}

		if !constantTimeEqual(parts[1], token) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}

		// The gate credential is local-only: strip exactly the header it came in
		// on so it can never flow past the gate. Anything left (e.g. Authorization
		// when the gate was passed via X-Mesh-Authentication) is the destination
		// service's own credential and passes through untouched, unless it is
		// this same token sent twice, which an SDK configured with the sidecar
		// token as api_key plus a default header will do.
		r.Header.Del(headerName)
		stripSidecarTokenFromAuthorization(r, token)

		next.ServeHTTP(w, r)
	})
}

// stripSidecarTokenFromAuthorization drops an Authorization header whose
// bearer value is the sidecar token: it is the local gate credential, not the
// destination's, and must not travel to a remote provider.
func stripSidecarTokenFromAuthorization(r *http.Request, token string) {
	if token == "" {
		return
	}
	parts := strings.SplitN(r.Header.Get("Authorization"), " ", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") && constantTimeEqual(parts[1], token) {
		r.Header.Del("Authorization")
	}
}

// constantTimeEqual compares two secrets without leaking their contents through
// timing. Hashing first keeps the comparison length-independent, so a mismatched
// length is no more distinguishable than a mismatched byte. This mirrors how the
// control plane checks its admin token.
func constantTimeEqual(got, want string) bool {
	gotHash := sha256.Sum256([]byte(got))
	wantHash := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) == 1
}

// maxRequestBodyBytes caps request bodies read into memory to guard
// against memory-exhaustion from oversized payloads.
const maxRequestBodyBytes = 1 << 20 // 1 MiB

func handleDiscoverService(node *AgentMeshNode, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	serviceName := r.URL.Query().Get("name")
	serviceTypeStr := r.URL.Query().Get("type")
	if serviceTypeStr == "" {
		http.Error(w, "type query parameter is required", http.StatusBadRequest)
		return
	}

	serviceType, err := api.ParseServiceType(serviceTypeStr)
	if err != nil || serviceType == api.ServiceType_SERVICE_TYPE_UNSPECIFIED {
		http.Error(w, "Invalid or unspecified service type", http.StatusBadRequest)
		return
	}

	timeoutStr := r.URL.Query().Get("timeout")
	var customTimeout time.Duration
	if timeoutStr != "" {
		customTimeout, err = time.ParseDuration(timeoutStr)
		if err != nil {
			http.Error(w, fmt.Sprintf("Invalid timeout parameter: %v", err), http.StatusBadRequest)
			return
		}
	}

	ctx := r.Context()
	if customTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, customTimeout)
		defer cancel()
	}

	streamParam := r.URL.Query().Get("stream")
	acceptHeader := r.Header.Get("Accept")
	isStreaming := streamParam == "true" || acceptHeader == "text/event-stream"

	if isStreaming {
		out, err := node.DiscoverRemoteServicesStream(ctx, serviceType, serviceName)
		if err != nil {
			logger.Errorw("Failed to start streaming service discovery", "service_type", serviceType, "service", serviceName, "error", err)
			http.Error(w, fmt.Sprintf("Failed to start streaming service discovery: %v", err), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
			return
		}

		for {
			select {
			case <-ctx.Done():
				return
			case dp, ok := <-out:
				if !ok {
					if _, err := fmt.Fprintf(w, "event: done\ndata: {}\n\n"); err != nil {
						logger.Errorw("Failed to write SSE done event", "error", err)
					}
					flusher.Flush()
					return
				}
				data, err := json.Marshal(dp)
				if err != nil {
					logger.Errorw("Failed to marshal discovered provider", "error", err)
					continue
				}
				if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
					logger.Errorw("Failed to write SSE data", "error", err)
					return
				}
				flusher.Flush()
			}
		}
	}

	limitStr := r.URL.Query().Get("limit")
	offsetStr := r.URL.Query().Get("offset")
	limit := 20
	offset := 0
	if limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
			limit = l
		}
	}
	if offsetStr != "" {
		if o, err := strconv.Atoi(offsetStr); err == nil && o >= 0 {
			offset = o
		}
	}

	providers, err := node.DiscoverRemoteServices(ctx, serviceType, serviceName)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to discover services: %v", err), http.StatusInternalServerError)
		return
	}

	if offset >= len(providers) {
		providers = []*api.DiscoveredProvider{}
	} else {
		end := offset + limit
		if end > len(providers) || end < offset {
			end = len(providers)
		}
		providers = providers[offset:end]
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(providers); err != nil {
		logger.Errorw("Failed to encode providers", "error", err)
	}
}

// egressMiddleware lets a service type hook raw egress traffic without the
// proxy knowing the type exists. Types self-register from init().
type egressMiddleware struct {
	// gateRequest may refuse the request (writing the HTTP error itself,
	// returning false) or return a derived request to forward.
	gateRequest func(node *AgentMeshNode, w http.ResponseWriter, r *http.Request, route egressRoute) (*http.Request, bool)
	// serveLocal may fully handle the request at this node (returning true)
	// instead of letting it stream through the proxy; nil means no hook.
	// It runs after the egress headers (biscuit, agent claim) are prepared.
	serveLocal func(node *AgentMeshNode, rt http.RoundTripper, w http.ResponseWriter, r *http.Request, route egressRoute) bool
}

// egressRoute is the parsed /mesh/{peer}/{type}/{svc}/{upstream} egress path,
// with the service type lowercased to match how the remote ingress parses it.
type egressRoute struct {
	peerID       string
	serviceType  string
	serviceName  string
	upstreamPath string
}

// Keyed by lowercase service-type string; written only during init().
var egressMiddlewares = map[string]egressMiddleware{}

func registerEgressMiddleware(serviceType string, mw egressMiddleware) {
	egressMiddlewares[strings.ToLower(serviceType)] = mw
}

// parseEgressRoute parses a /mesh/{peer}/{type}/{svc}/{upstream} egress path.
func parseEgressRoute(path string) (egressRoute, bool) {
	parts := strings.SplitN(path, "/", 6)
	if len(parts) < 5 {
		return egressRoute{}, false
	}
	route := egressRoute{peerID: parts[2], serviceType: strings.ToLower(parts[3]), serviceName: parts[4]}
	if len(parts) > 5 {
		route.upstreamPath = parts[5]
	}
	return route, true
}

// applyEgressMiddleware routes a raw egress request through the middleware
// registered for its service type, if any.
func applyEgressMiddleware(node *AgentMeshNode, w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	route, ok := parseEgressRoute(r.URL.Path)
	if !ok {
		return r, true
	}
	mw, ok := egressMiddlewares[route.serviceType]
	if !ok || mw.gateRequest == nil {
		return r, true
	}
	return mw.gateRequest(node, w, r, route)
}

// serveEgressLocally gives the service type's middleware a chance to answer
// the request from this node (e.g. agent-card regeneration) instead of
// proxying; it reports whether the request was handled.
func serveEgressLocally(node *AgentMeshNode, rt http.RoundTripper, w http.ResponseWriter, r *http.Request) bool {
	route, ok := parseEgressRoute(r.URL.Path)
	if !ok {
		return false
	}
	mw, ok := egressMiddlewares[route.serviceType]
	if !ok || mw.serveLocal == nil {
		return false
	}
	return mw.serveLocal(node, rt, w, r, route)
}

// allowLimitedEgressConn lets egress traffic ride limited (relayed) libp2p
// connections while a direct one is established.
func allowLimitedEgressConn(ctx context.Context) context.Context {
	return network.WithAllowLimitedConn(ctx, "egress-proxy")
}

// prepareEgressPeer warms up connectivity to the destination peer of an
// egress request if it is not already connected.
func (node *AgentMeshNode) prepareEgressPeer(ctx context.Context, peerID string) {
	pid, err := peer.Decode(peerID)
	if err != nil {
		return
	}
	if cond := node.Host.Network().Connectedness(pid); cond != network.Connected && cond != network.Limited {
		node.preparePeerAddrs(ctx, pid)
	}
}

func createEgressProxy(node *AgentMeshNode) http.Handler {
	transport := newLibp2pHTTPTransport(node.Host)

	proxy := &httputil.ReverseProxy{
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			req := pr.Out.WithContext(allowLimitedEgressConn(pr.Out.Context()))
			pr.Out = req

			parts := strings.SplitN(req.URL.Path, "/", 6)
			if len(parts) < 5 {
				return
			}
			peerID := parts[2]
			node.prepareEgressPeer(req.Context(), peerID)
			serviceType := parts[3]
			serviceName := parts[4]
			upstreamPath := ""
			if len(parts) > 5 {
				upstreamPath = parts[5]
			}
			logger.Debugw("[Egress] Routing to peer", "peer_id", peerID, "service_type", serviceType, "service", serviceName, "upstream_path", upstreamPath)

			req.URL.Scheme = "libp2p"
			req.URL.Host = peerID
			req.Host = peerID
			if len(parts) == 5 {
				req.URL.Path = fmt.Sprintf("/%s/%s", serviceType, serviceName)
			} else {
				req.URL.Path = fmt.Sprintf("/%s/%s/%s", serviceType, serviceName, upstreamPath)
			}
			req.URL.RawPath = ""
			logger.Debugw("[Proxy] Rewriting URL to libp2p", "peer_id", req.URL.Host, "path", req.URL.Path)
		},
		Transport: transport,
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if node == nil {
			logger.Errorw("[Proxy] Node is nil; rejecting egress request", "path", r.URL.Path)
			http.Error(w, "Service Unavailable: Node Not Initialized", http.StatusServiceUnavailable)
			return
		}
		biscuitBytes := node.GetOutboundRequestIdentity(r.Context())
		if biscuitBytes == nil {
			logger.Errorw("[Proxy] Failed to load node identity for egress request; rejecting", "path", r.URL.Path)
			http.Error(w, "Service Unavailable: Missing Node Identity", http.StatusServiceUnavailable)
			return
		}
		// The remote's policy is decided on the /{type}/{name} prefix this
		// proxy forwards verbatim; a ".." in the rest is not ours to send.
		if api.HasDotSegment(r.URL.Path) {
			http.Error(w, "Bad Request: path must not contain dot segments", http.StatusBadRequest)
			return
		}

		r, ok := applyEgressMiddleware(node, w, r)
		if !ok {
			return
		}

		var requiredLabels map[string]string
		if labelsHeader := r.Header.Get(api.HeaderMeshRequiredLabels); labelsHeader != "" {
			r.Header.Del(api.HeaderMeshRequiredLabels)
			var err error
			requiredLabels, err = parseRequiredLabels(labelsHeader)
			if err != nil {
				http.Error(w, fmt.Sprintf("Invalid %s header: %v", api.HeaderMeshRequiredLabels, err), http.StatusBadRequest)
				return
			}
		}

		// Every egress destination must prove it is an enrolled peer: the
		// label gate verifies the peer's control-plane-signed biscuit (cached
		// per peer), any caller label requirement, and, when the operator set
		// an egress floor (egress.require_labels), holds it to that too.
		route, ok := parseEgressRoute(r.URL.Path)
		if !ok {
			http.Error(w, "Bad Request: request names no peer", http.StatusBadRequest)
			return
		}
		pid, err := peer.Decode(route.peerID)
		if err != nil {
			http.Error(w, "Bad Request: invalid peer ID", http.StatusBadRequest)
			return
		}
		// The verdict is for the canonical peer, so the dial must name the
		// same form: rewrite the segment the proxy's Rewrite will re-parse
		// rather than let a non-canonical spelling travel past the gate.
		if canonical := pid.String(); route.peerID != canonical {
			parts := strings.SplitN(r.URL.Path, "/", 6)
			if len(parts) >= 3 {
				parts[2] = canonical
				r.URL.Path = strings.Join(parts, "/")
			}
		}
		service := ""
		if route.serviceName != "" {
			service = route.serviceType + "://" + route.serviceName
		}
		if err := node.VerifyProvider(r.Context(), pid, requiredLabels, service); err != nil {
			logger.Warnw("[Egress] Refused egress to peer", "peer_id", pid, "target", service, "error", err)
			text, status := labelGateStatus(err, labelGateDenial(err, requiredLabels, node.egressFloor(), service))
			http.Error(w, text, status)
			return
		}

		r.Header.Set(api.HeaderMeshBiscuit, base64.StdEncoding.EncodeToString(biscuitBytes))

		// Strip the local sidecar gate header and caller cookies before forwarding off-node; a caller-supplied
		// "Authorization" header passes straight through untouched as the destination's own credential.
		r.Header.Del(api.HeaderMeshAuthentication)
		r.Header.Del("Cookie")

		if serveEgressLocally(node, transport, w, r) {
			return
		}

		proxy.ServeHTTP(w, r)
	})
}
