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
	"errors"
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
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/tlsconfig"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// SidecarOptions configures StartSidecarServerWithOptions, including the
// optional dedicated 0600 operator-only Unix socket that isolates node custody
// endpoints (/mesh/identity, /mesh/peer/, /debug/) from the workload socket.
type SidecarOptions struct {
	Addr                             string
	SocketPath                       string
	OperatorSocketPath               string
	Token                            string
	CertFile                         string
	KeyFile                          string
	CAFile                           string
	RequireOperatorSocketForEvidence bool
	RequireStrictPeerAttribution     bool
}

// StartSidecarServer serves the node's local API on a TCP address, on a Unix
// socket, or on both. An empty addr disables the TCP listener; an empty
// socketPath disables the socket.
func StartSidecarServer(node *AgentMeshNode, addr, socketPath, token, certFile, keyFile, caFile string) (*http.Server, error) {
	return StartSidecarServerWithOptions(node, SidecarOptions{
		Addr:       addr,
		SocketPath: socketPath,
		Token:      token,
		CertFile:   certFile,
		KeyFile:    keyFile,
		CAFile:     caFile,
	})
}

// StartSidecarServerWithOptions serves the node's local API with optional
// custody separation between the workload Unix socket and an operator-only
// 0600 Unix socket for /mesh/identity, /mesh/peer/, and /debug/.
func StartSidecarServerWithOptions(node *AgentMeshNode, opts SidecarOptions) (*http.Server, error) {
	addr := opts.Addr
	socketPath := opts.SocketPath
	operatorSocketPath := opts.OperatorSocketPath
	token := opts.Token
	certFile := opts.CertFile
	keyFile := opts.KeyFile
	caFile := opts.CAFile
	separateOperator := operatorSocketPath != "" || opts.RequireOperatorSocketForEvidence

	if socketPath != "" && operatorSocketPath != "" && filepath.Clean(socketPath) == filepath.Clean(operatorSocketPath) {
		return nil, fmt.Errorf("operator socket path %q must differ from workload socket path %q", operatorSocketPath, socketPath)
	}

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
	mux.Handle("/oauth/token", withNotRestoreFrozen(node, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleNodeOAuthTokenWithCustody(node, token, separateOperator, w, r)
	})))
	mux.Handle("/oauth/revoke", withNotRestoreFrozen(node, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleNodeOAuthRevoke(node, token, w, r)
	})))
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
	// filesystem-protected Unix socket (specifically the operator-only socket
	// when custody separation is enabled), or verified mTLS when TCP is unavoidable.
	evidenceTransportGate := requireIdentityEvidenceTransport
	debugHandler := withAuth(token, true, newDebugHandler(node))
	if separateOperator {
		evidenceTransportGate = requireOperatorCustodyTransport
		debugHandler = withAuth(token, true, requireOperatorCustodyTransport(newDebugHandler(node)))
	}
	mux.Handle("/mesh/identity", withNotRestoreFrozen(node, withAuth(token, true, evidenceTransportGate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleIdentityEvidence(node, w, r)
	})))))
	mux.Handle("/mesh/identity/", withNotRestoreFrozen(node, withAuth(token, true, evidenceTransportGate(http.HandlerFunc(handleIdentityEvidenceNotFound)))))
	mux.Handle("/mesh/peer/", withAuth(token, true, evidenceTransportGate(withMeshConnection(node, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlePeerEvidence(node, w, r)
	})))))

	// Operator diagnostics (#318): agent-invisible, and deliberately not behind
	// withMeshConnection — they must answer while the mesh is unreachable.
	mux.Handle("/debug/", debugHandler)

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
	mux.Handle("/egress/", withNotRestoreFrozen(node, withCallerOrTokenAuth(node, token, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleLocalEgress(node, w, r)
	}))))

	// Mount MCP handler
	mcpHandler := NewMCPHandler(node)
	mux.Handle("/", withCallerOrTokenAuth(node, token, true, withMeshConnection(node, mcpHandler)))

	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)

	rootHandler := withConnectTunnel(node, token, mux)
	if opts.RequireStrictPeerAttribution {
		rootHandler = requireStrictUnixAttribution(rootHandler)
	}
	server := &http.Server{
		Handler: observeRequests(rootHandler),
		// Bound header-read time only: bodies/responses can legitimately stream
		// (MCP sessions, inference completions), so no ReadTimeout/WriteTimeout.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ConnContext:       markLocalSocketConn,
		Protocols:         &protocols,
	}

	if addr == "" && socketPath == "" && operatorSocketPath == "" {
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
		l, err := bindLocalSocket(socketPath, addr == "" && operatorSocketPath == "")
		if err != nil {
			return nil, err
		}
		if l != nil {
			socketListener = l
			node.BoundSocketPath = socketPath
		}
	}

	var opSocketListener net.Listener
	if operatorSocketPath != "" {
		opDir := filepath.Dir(operatorSocketPath)
		if err := os.MkdirAll(opDir, 0700); err != nil {
			if socketListener != nil {
				_ = socketListener.Close()
			}
			return nil, fmt.Errorf("creating operator socket directory %q: %w", opDir, err)
		}
		if dirInfo, err := os.Stat(opDir); err != nil {
			if socketListener != nil {
				_ = socketListener.Close()
			}
			return nil, fmt.Errorf("stat operator socket directory %q: %w", opDir, err)
		} else if dirInfo.Mode().Perm()&0077 != 0 {
			if socketListener != nil {
				_ = socketListener.Close()
			}
			return nil, fmt.Errorf("operator socket directory %q has mode %o; must be owner-only (0700) to avoid bind/chmod race", opDir, dirInfo.Mode().Perm())
		}
		l, err := listenLocalSocket(operatorSocketPath)
		if err != nil {
			if socketListener != nil {
				_ = socketListener.Close()
			}
			return nil, fmt.Errorf("bind operator socket %q: %w", operatorSocketPath, err)
		}
		opSocketListener = &operatorSocketListener{Listener: l}
		node.BoundOperatorSocketPath = operatorSocketPath
	}

	if addr != "" {
		if err := serveTCP(server, node, addr, token, certFile, keyFile, caFile); err != nil {
			if socketListener != nil {
				_ = socketListener.Close()
			}
			if opSocketListener != nil {
				_ = opSocketListener.Close()
			}
			return nil, err
		}
	}

	serveSocket(server, socketListener, socketPath)
	serveSocket(server, opSocketListener, operatorSocketPath)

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
type operatorSocketContextKey struct{}

type operatorSocketListener struct {
	net.Listener
}

func (l *operatorSocketListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &operatorSocketConn{Conn: c}, nil
}

type operatorSocketConn struct {
	net.Conn
}

func (c *operatorSocketConn) Unwrap() net.Conn {
	return c.Conn
}

// markLocalSocketConn tags connections accepted on the Unix socket so the auth
// gate can tell them apart from anything arriving over TCP, distinguishes the
// operator custody socket from the workload socket, and attaches race-free
// OS caller attribution (SO_PEERPIDFD -> cgroup v2 inode on Linux).
func markLocalSocketConn(ctx context.Context, c net.Conn) context.Context {
	if _, isOp := c.(*operatorSocketConn); isOp {
		ctx = context.WithValue(ctx, operatorSocketContextKey{}, true)
		ctx = context.WithValue(ctx, localSocketContextKey{}, true)
	}
	if addr := c.LocalAddr(); addr != nil && addr.Network() == "unix" {
		ctx = context.WithValue(ctx, localSocketContextKey{}, true)
		if attr, err := extractUnixCallerAttribution(c); err == nil {
			ctx = context.WithValue(ctx, callerAttributionContextKey{}, attr)
		} else {
			logger.Debugf("[SidecarAuth] Unix caller attribution unavailable: %v", err)
		}
	}
	return ctx
}

// fromLocalSocket reports whether the request arrived over any of the node's Unix sockets.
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

// fromOperatorSocket reports whether the request arrived over the dedicated
// operator-only 0600 Unix socket.
func fromOperatorSocket(r *http.Request) bool {
	authorized, _ := r.Context().Value(operatorSocketContextKey{}).(bool)
	return authorized
}

func requireStrictUnixAttribution(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL != nil && (r.URL.Path == "/healthz" || r.URL.Path == "/readyz" || r.URL.Path == "/metrics") {
			next.ServeHTTP(w, r)
			return
		}
		if !fromLocalSocket(r) {
			http.Error(w, "Forbidden: strict peer attribution requires attributed Unix domain socket (TCP taint-washing blocked)", http.StatusForbidden)
			return
		}
		attr, ok := CallerAttributionFromContext(r.Context())
		if !ok || !attr.VerifiedByPIDFD || attr.TaintDomainID == 0 {
			http.Error(w, "Forbidden: race-free Unix caller attribution unavailable", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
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

func withNotRestoreFrozen(node *AgentMeshNode, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if node != nil && node.IsRestoreFrozen() {
			http.Error(w, "Service Unavailable: Post-Restore Entropy Gate Frozen", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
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

// libp2pSplitTransport isolates tracked local taint-domain /libp2p-http
// requests onto a fresh per-request libp2phttp.Transport backed by a
// taintGuardedHost with fixedMeta explicitly bound, so tracked requests never
// share pooled streams and do not rely on the transport preserving arbitrary
// request context values across NewStream.
type libp2pSplitTransport struct {
	node   *AgentMeshNode
	base   host.Host
	shared http.RoundTripper
}

func (t *libp2pSplitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.node != nil && t.base != nil {
		if meta, ok := outboundFlowMetaFromContext(req.Context()); ok && meta.hasLocalDomain && len(meta.flowRoles) > 0 {
			m := meta
			perReqHost := &taintGuardedHost{Host: t.base, node: t.node, fixedMeta: &m}
			outReq := req.Clone(req.Context())
			outReq.Close = true
			return newLibp2pHTTPTransport(perReqHost).RoundTrip(outReq)
		}
	}
	return t.shared.RoundTrip(req)
}

func createEgressProxy(node *AgentMeshNode) http.Handler {
	var transport http.RoundTripper
	if node != nil && node.Host != nil {
		transport = &libp2pSplitTransport{
			node:   node,
			base:   node.Host,
			shared: newLibp2pHTTPTransport(&taintGuardedHost{Host: node.Host, node: node}),
		}
	} else {
		transport = newLibp2pHTTPTransport(nil)
	}

	proxy := &httputil.ReverseProxy{
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			req := pr.Out.WithContext(allowLimitedEgressConn(pr.Out.Context()))
			if meta, ok := outboundFlowMetaFromContext(pr.In.Context()); ok && meta.hasLocalDomain && len(meta.flowRoles) > 0 {
				req.Close = true
			}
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
		if len(CallerBiscuitFromContext(r.Context())) == 0 && len(node.GetIdentity()) == 0 {
			var hasStored bool
			if node.Store != nil {
				if raw, lErr := node.Store.LoadIdentity(); lErr == nil && len(raw) > 0 {
					hasStored = true
				}
			}
			if !hasStored {
				logger.Errorw("[Proxy] Failed to load node identity for egress request; rejecting", "path", r.URL.Path)
				http.Error(w, "Service Unavailable: Missing Node Identity", http.StatusServiceUnavailable)
				return
			}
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
			service = api.CanonicalServiceKey(route.serviceType + "://" + route.serviceName)
		}
		if err := node.VerifyProvider(r.Context(), pid, requiredLabels, service); err != nil {
			logger.Warnw("[Egress] Refused egress to peer", "peer_id", pid, "target", service, "error", err)
			text, status := labelGateStatus(err, labelGateDenial(err, requiredLabels, node.egressFloor(), service))
			http.Error(w, text, status)
			return
		}

		var attrDomainID uint64
		hasAttrDomain := false
		if attr, ok := CallerAttributionFromContext(r.Context()); ok && attr.TaintDomainID != 0 {
			attrDomainID = attr.TaintDomainID
			hasAttrDomain = true
		}
		var flowRoles []api.FlowRole
		var taintLabels []string
		if hasAttrDomain && service != "" {
			var mErr error
			flowRoles, taintLabels, mErr = node.ensureRemoteServiceFlowMetadata(r.Context(), pid, route.serviceType, service)
			if mErr != nil {
				http.Error(w, "Forbidden: remote service flow metadata unavailable: "+mErr.Error(), http.StatusForbidden)
				return
			}
			if route.serviceType == api.ServiceTypeStringEgress {
				flowRoles = defaultEgressFlowRoles(flowRoles)
			}
		} else {
			flowRoles, taintLabels = node.GetServiceFlowMetadataForPeer(pid, service)
		}

		var allowedScopes []string
		if service != "" {
			allowedScopes = []string{service + "@" + pid.String(), service}
			if route.serviceType == api.ServiceTypeStringEgress {
				allowedScopes = append(allowedScopes, api.NormalizeMeshHost(route.serviceName))
			}
		}
		var payloadSHA256 []byte
		if hasAttrDomain && node.callerOrWorkingHasDeclassify(r.Context(), attrDomainID, flowRoles, node.inboundVerifyOptions()) {
			localPID, _ := node.localPeerID()
			var bErr error
			payloadSHA256, bErr = bufferDeclassifyPayload(r, localPID.String(), node.CloneGeneration(), route.upstreamPath)
			if bErr != nil {
				status := http.StatusBadRequest
				prefix := "Bad Request: "
				if errors.Is(bErr, errDeclassifyBodyTooLarge) {
					status = http.StatusRequestEntityTooLarge
					prefix = "Payload Too Large: "
				}
				http.Error(w, prefix+bErr.Error(), status)
				return
			}
		}
		biscuitBytes, domainID, hasLocalDomain, idErr := node.outboundBiscuitForTarget(r.Context(), service, flowRoles, allowedScopes, payloadSHA256)
		if idErr != nil || len(biscuitBytes) == 0 {
			if errors.Is(idErr, identity.ErrFlowTaintDenied) {
				http.Error(w, "Forbidden: "+idErr.Error(), http.StatusForbidden)
				return
			}
			logger.Errorf("[Proxy] Failed to load sealed node identity for egress request: %v", idErr)
			http.Error(w, "Service Unavailable: Missing Node Identity", http.StatusServiceUnavailable)
			return
		}

		authStartedAt := time.Now()
		var usedDeclassify bool
		var declassifyEpoch uint64
		var pinnedManifest []byte
		if node.hasTrustedControlPlaneKeys() && node.Host != nil {
			reqCtx := RequestContext{
				PeerID:              node.Host.ID(),
				Protocol:            "local-api",
				Target:              service,
				HTTP:                &HTTPRequestFacts{Method: r.Method, Path: "/" + route.upstreamPath},
				Local:               true,
				TargetFlowRoles:     flowRoles,
				AllowedTargetScopes: allowedScopes,
				PayloadSHA256:       payloadSHA256,
			}
			if hasLocalDomain {
				reqCtx.TaintDomainID = domainID
			}
			if route.serviceType == api.ServiceTypeStringMCP {
				preCtx := reqCtx
				preCtx.AllowMCPStreamInit = true
				preCtx.PreCheckOnly = true
				if err := node.VerifyBiscuitToken(biscuitBytes, preCtx); err != nil {
					http.Error(w, "Forbidden: "+err.Error(), http.StatusForbidden)
					return
				}
				mcpTool, allowInit, mErr := inspectMCPHTTPRequestBody(r)
				if mErr != nil {
					http.Error(w, mErr.Error(), http.StatusRequestEntityTooLarge)
					return
				}
				reqCtx.MCPTool = mcpTool
				reqCtx.AllowMCPStreamInit = allowInit
			}
			verified, authErr := node.verifyBiscuitTokenDetailed(biscuitBytes, reqCtx)
			if authErr != nil {
				http.Error(w, "Forbidden: "+authErr.Error(), http.StatusForbidden)
				return
			}
			usedDeclassify = verified.usedDeclassify
			declassifyEpoch = verified.declassifyEpoch
			pinnedManifest = verified.pinnedManifest
		} else if hasLocalDomain && len(flowRoles) > 0 {
			if err := node.taintCtrl.CheckOutboundFlow(domainID, flowRoles); err != nil {
				http.Error(w, "Forbidden: "+err.Error(), http.StatusForbidden)
				return
			}
		}

		streamTags, tagErr := node.streamTagsForBiscuit(biscuitBytes, pid)
		if tagErr != nil {
			http.Error(w, "Forbidden: "+tagErr.Error(), http.StatusForbidden)
			return
		}

		if usedDeclassify {
			sanitizeDeclassifiedHTTPHeaders(r)
			r.Header.Set(headerMeshCloneGen, strconv.FormatUint(node.CloneGeneration(), 10))
		}
		r.Header.Set(api.HeaderMeshBiscuit, base64.StdEncoding.EncodeToString(biscuitBytes))

		// Strip the local sidecar gate header and caller cookies before forwarding off-node; a caller-supplied
		// "Authorization" header passes straight through untouched as the destination's own credential.
		r.Header.Del(api.HeaderMeshAuthentication)
		r.Header.Del("Cookie")

		proxyCtx, cleanupStream, revoked, flowErr := node.registerHTTPFlowStream(w, r, streamTags, domainID, hasLocalDomain, flowRoles, usedDeclassify, declassifyEpoch, authStartedAt)
		if flowErr != nil {
			http.Error(w, "Forbidden: "+flowErr.Error(), http.StatusForbidden)
			return
		}
		if revoked {
			http.Error(w, "Forbidden: credential revoked", http.StatusForbidden)
			return
		}
		defer cleanupStream()
		proxyCtx = withOutboundFlowMeta(proxyCtx, outboundFlowMeta{
			node:              node,
			domainID:          domainID,
			hasLocalDomain:    hasLocalDomain,
			flowRoles:         flowRoles,
			taintLabels:       taintLabels,
			allowDeclassified: usedDeclassify,
			declassifyEpoch:   declassifyEpoch,
			tags:              streamTags,
		})
		r = r.WithContext(proxyCtx)
		if hasLocalDomain && len(flowRoles) > 0 && r.Body != nil && r.Body != http.NoBody {
			r.Body = &taintGuardedReadCloser{
				ReadCloser:        r.Body,
				ctrl:              &node.taintCtrl,
				domainID:          domainID,
				flowRoles:         flowRoles,
				allowDeclassified: usedDeclassify,
				declassifyEpoch:   declassifyEpoch,
			}
		}

		outW := w
		var barrierW *taintBarrierResponseWriter
		if hasLocalDomain && hasTaintTriggerRole(flowRoles) {
			barrierW = &taintBarrierResponseWriter{
				w:         w,
				ctrl:      &node.taintCtrl,
				streams:   &node.activeStreams,
				opts:      node.inboundVerifyOptions(),
				domainID:  domainID,
				srcRoles:  flowRoles,
				srcLabels: taintLabels,
			}
			outW = barrierW
		}

		finalHandler := http.HandlerFunc(func(hw http.ResponseWriter, hr *http.Request) {
			if serveEgressLocally(node, transport, hw, hr) {
				return
			}
			proxy.ServeHTTP(hw, hr)
		})

		if route.serviceType == api.ServiceTypeStringMCP {
			var manifestSources [][]byte
			if len(pinnedManifest) > 0 {
				manifestSources = append(manifestSources, pinnedManifest)
			}
			if d, ok := node.GetPinnedMCPToolManifest(service); ok {
				manifestSources = append(manifestSources, d[:])
			}
			parsed, pErr := identity.UnmarshalInboundWithOptions(biscuitBytes, node.inboundVerifyOptions())
			if pErr != nil {
				http.Error(w, "Forbidden: invalid biscuit: "+pErr.Error(), http.StatusForbidden)
				return
			}
			if parsed != nil {
				for _, tr := range parsed.TaskRules {
					if d := tr.GetPinnedToolManifests()[service]; len(d) > 0 {
						manifestSources = append(manifestSources, d)
					}
				}
			}
			pinnedDigest, hasPin, mergeErr := identity.MergePinnedToolManifests(manifestSources...)
			if mergeErr != nil {
				http.Error(w, "Forbidden: "+mergeErr.Error(), http.StatusForbidden)
				return
			}
			if hasPin {
				node.serveHTTPMCPWithPinnedDigest(outW, r, service, pid.String(), pinnedDigest, finalHandler)
				if barrierW != nil {
					barrierW.EnsureBarrierAfterHandler()
				}
				return
			}
		}

		finalHandler.ServeHTTP(outW, r)
		if barrierW != nil {
			barrierW.EnsureBarrierAfterHandler()
		}
	})
}
