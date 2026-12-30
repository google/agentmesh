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

package controlplane

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	fipsp2p "github.com/google/agentmesh/internal/fipsmode/p2p"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/ratelimit"
	"github.com/google/agentmesh/internal/storage"
	"github.com/google/agentmesh/internal/tlsconfig"
	golog "github.com/ipfs/go-log/v2"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/time/rate"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var logger = golog.Logger("agentmesh-control-plane")

// routerAddresses is the router list a member receives: every active router's
// addresses, the routers in a fresh random order per response and each
// router's addresses together. A member reserves its relay slot on the first
// router that admits it, so the order decides which router carries it; one
// order for everyone would put every member on the same router. Reaching a
// peer does not depend on the order: a caller tries every router it joined
// through and looks the peer up in the routers' DHT otherwise.
func routerAddresses(routers []storage.RouterLease) []string {
	mathrand.Shuffle(len(routers), func(i, j int) { routers[i], routers[j] = routers[j], routers[i] })
	var addrs []string
	for _, r := range routers {
		addrs = append(addrs, r.Addresses...)
	}
	return addrs
}

// routerInfos is the per-router listing of /info, in the order routers
// already has (shuffled by routerAddresses, so the two agree). A router's
// labels are the ones the control plane attested at its enrollment, the
// same labels, with the same meaning, as a node's; a router whose record
// is gone is listed without any.
func (s *Server) routerInfos(ctx context.Context, routers []storage.RouterLease) []*api.RouterInfo {
	infos := make([]*api.RouterInfo, 0, len(routers))
	for _, r := range routers {
		info := &api.RouterInfo{
			PeerId:          r.PeerID,
			Addresses:       r.Addresses,
			Connections:     int32(r.Connections),
			ConnectionLimit: int32(r.ConnectionLimit),
			IngressUrl:      r.IngressURL,
		}
		if record, err := s.store.GetNode(ctx, r.PeerID); err == nil && record != nil {
			info.Labels = record.Labels
		}
		infos = append(infos, info)
	}
	return infos
}

const (
	EnrollRateLimit        = 10
	EnrollBurst            = 20
	JWTVerificationTimeout = 10 * time.Second
	// maxRequestBodyBytes caps request bodies read into memory to guard
	// against memory-exhaustion from oversized payloads.
	maxRequestBodyBytes = 1 << 20 // 1 MiB

	// adminNodeActionAutonomousRecovery is the action segment of
	// POST /admin/nodes/{peer_id}/autonomous-recovery, the per-node toggle
	// for storage.EnrolledNode.AutonomousRecovery. Admin-console only: the
	// node-facing side of #367 is TokenRefreshRequest.peer_id in agentmesh.proto.
	adminNodeActionAutonomousRecovery = "autonomous-recovery"

	// adminNodeActionUnban is the action segment of
	// POST /admin/nodes/{peer_id}/unban, the inverse of POST /admin/revoke.
	adminNodeActionUnban = "unban"
)

// Server implements the Agent Mesh Control Plane web app.
type Server struct {
	config      Options
	store       storage.Store
	httpServer  *http.Server
	listener    net.Listener
	tlsReloader *tlsconfig.CertReloader
	limiter     *rate.Limiter
	stsLimiter  *ratelimit.PeerRateLimiter
	oidcSigner  OIDCSigner

	revokedBiscuitsMu sync.RWMutex
	revokedBiscuits   map[string]time.Time
	// revokedPruneAt is the size at which RevokeBiscuitID next drops expired
	// entries; it doubles after each pass, so a write costs O(1) amortized and
	// the map holds at most twice its live entries.
	revokedPruneAt   int
	bannedNodeRevIDs map[string]string

	oauthCodesMu         sync.Mutex
	oauthCodes           map[string]*oauthAuthCode
	oauthPendingConsents map[string]*oauthPendingConsent
	oauthCSRFKey         []byte

	meshMu sync.RWMutex
	mesh   MeshAdapter

	providersMu sync.RWMutex
	// resolving holds the workload issuers a background resolver is working
	// on, so that a second pass over the configuration (Init is exported for
	// embedders) starts no second resolver for the same issuer.
	resolving map[string]bool
	// operatorKeys are the signing keys the operator supplied, nil when the
	// control plane generates and rotates its own; operatorKeysMu guards it
	// against the file watcher.
	operatorKeys          *operatorSigningKeys
	operatorKeysMu        sync.Mutex
	operatorKeysReloadMu  sync.Mutex
	providers             map[string]*oidc.Provider
	workloadIssuers       map[string]bool
	workloadEmailSuffixes map[string][]string

	// catalogMu/catalog cache each node's self-reported local service list
	// (see HandleNodeCatalog), keyed by peer ID. In-memory only: this is a
	// live-status view, not authoritative state, so it's fine to lose on
	// restart - every node re-reports on its own next periodic push.
	catalogMu sync.RWMutex
	catalog   map[string]nodeCatalogEntry

	// metricsRegistry holds this server's store-backed mesh state collector;
	// see metricsHandler.
	metricsRegistry *prometheus.Registry

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

func parseWorkloadIssuers(raw string) (map[string]bool, map[string][]string) {
	issuers := make(map[string]bool)
	suffixes := make(map[string][]string)
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if iss, suffix, ok := strings.Cut(entry, "="); ok {
			iss = strings.TrimSpace(iss)
			suffix = strings.TrimSpace(suffix)
			if iss != "" && suffix != "" {
				suffixes[iss] = append(suffixes[iss], suffix)
			}
			continue
		}
		issuers[entry] = true
	}
	return issuers, suffixes
}

// NewServer initializes the control plane server and stores configuration.
func NewServer(config Options, store storage.Store) (*Server, error) {
	config.Default()
	if err := config.Validate(); err != nil {
		return nil, err
	}

	var tlsReloader *tlsconfig.CertReloader
	if config.TLSCertPath != "" {
		var err error
		tlsReloader, err = tlsconfig.NewCertReloader(config.TLSCertPath, config.TLSKeyPath, tlsconfig.ReloaderOptions{
			OnReload: func(leaf *x509.Certificate) {
				tlsCertExpiryTimestampSeconds.Set(float64(leaf.NotAfter.Unix()))
				logger.Infow("Server TLS certificate reloaded",
					"cert_path", config.TLSCertPath,
					"subject", leaf.Subject.String(),
					"serial", leaf.SerialNumber.String(),
					"not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
			},
			OnError: func(err error) {
				tlsCertReloadErrors.Inc()
				logger.Warnw("Server TLS certificate not reloaded; keeping the certificate in use",
					"cert_path", config.TLSCertPath,
					"key_path", config.TLSKeyPath,
					"error", err)
			},
			OnWarn: func(msg string) {
				logger.Warn(msg)
			},
		})
		if err != nil {
			return nil, fmt.Errorf("server TLS: %w", err)
		}
		if leaf := tlsReloader.Leaf(); leaf != nil {
			tlsCertExpiryTimestampSeconds.Set(float64(leaf.NotAfter.Unix()))
		}
	}

	var operatorKeys *operatorSigningKeys
	if config.SigningKeyPath != "" {
		var err error
		operatorKeys, err = loadOperatorSigningKeys(config.SigningKeyPath)
		if err != nil {
			return nil, err
		}
		if err := reconcileES256Keyring(context.Background(), store, operatorKeys.es256, config.KeyGracePeriod); err != nil {
			return nil, fmt.Errorf("operator signing keys: %w", err)
		}
	}

	signer := config.OIDCSigner
	if signer == nil {
		var err error
		signer, err = NewLocalES256SignerWithStore(store)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize OIDC signer: %w", err)
		}
	}
	stsLimiter, err := ratelimit.NewPeerRateLimiterWithRate(1000, config.STSRateLimit, config.STSRateBurst)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize STS rate limiter: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	reg := prometheus.NewRegistry()
	reg.MustRegister(newMeshStateCollector(store))

	workloadIssuers, workloadEmailSuffixes := parseWorkloadIssuers(config.WorkloadIssuer)
	oauthCSRFKey := make([]byte, 32)
	if _, err := rand.Read(oauthCSRFKey); err != nil {
		cancel()
		return nil, fmt.Errorf("failed to initialize OAuth CSRF key: %w", err)
	}

	return &Server{
		config:                config,
		store:                 store,
		tlsReloader:           tlsReloader,
		mesh:                  NewNopMeshAdapter(),
		limiter:               rate.NewLimiter(rate.Limit(EnrollRateLimit), EnrollBurst),
		stsLimiter:            stsLimiter,
		oidcSigner:            signer,
		revokedBiscuits:       make(map[string]time.Time),
		revokedPruneAt:        revokedPruneMin,
		bannedNodeRevIDs:      make(map[string]string),
		oauthCodes:            make(map[string]*oauthAuthCode),
		oauthPendingConsents:  make(map[string]*oauthPendingConsent),
		oauthCSRFKey:          oauthCSRFKey,
		providers:             make(map[string]*oidc.Provider),
		workloadIssuers:       workloadIssuers,
		operatorKeys:          operatorKeys,
		workloadEmailSuffixes: workloadEmailSuffixes,
		catalog:               make(map[string]nodeCatalogEntry),
		metricsRegistry:       reg,
		ctx:                   ctx,
		cancel:                cancel,
	}, nil
}

// SetMeshAdapter sets a custom MeshAdapter implementation for the control plane.
func (s *Server) SetMeshAdapter(m MeshAdapter) {
	if m != nil {
		s.meshMu.Lock()
		s.mesh = m
		s.meshMu.Unlock()
	}
}

func (s *Server) getMeshAdapter() MeshAdapter {
	s.meshMu.RLock()
	defer s.meshMu.RUnlock()
	return s.mesh
}

// Start boots up HTTP services, sets up OIDC providers, loads initial keys and policies, and schedules rotations.
// Start boots up HTTP services, sets up OIDC providers, loads initial keys and policies, and schedules rotations.
func (s *Server) Start() error {
	if err := s.Init(); err != nil {
		return err
	}

	// Setup listener
	l, err := net.Listen("tcp", s.config.ListenAddr)
	if err != nil {
		return err
	}
	s.listener = l

	mux := http.NewServeMux()
	s.RegisterRoutes(mux)

	s.httpServer = &http.Server{
		Handler: mux,
		// Mitigate Slowloris-style resource exhaustion from slow/malicious clients.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	if s.tlsReloader != nil {
		tlsCfg, err := fipsmode.TLSConfigForMode(s.tlsReloader.ServerTLSConfig(), s.fipsActive())
		if err != nil {
			_ = l.Close()
			return fmt.Errorf("control plane TLS config: %w", err)
		}
		s.httpServer.TLSConfig = tlsCfg
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.tlsReloader.Start(s.ctx)
		}()
		leaf := s.tlsReloader.Leaf()
		logger.Infow("Agent Mesh Control Plane listening with TLS",
			"url", "https://"+l.Addr().String(),
			"cert_path", s.config.TLSCertPath,
			"subject", leaf.Subject.String(),
			"not_after", leaf.NotAfter.UTC().Format(time.RFC3339),
			"reload_interval", tlsconfig.DefaultReloadInterval.String())
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if err := s.httpServer.ServeTLS(l, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Errorw("HTTPS Server error", "error", err)
			}
		}()
		return nil
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		logger.Infow("Agent Mesh Control Plane listening", "url", "http://"+s.config.ListenAddr)
		if err := s.httpServer.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Errorw("HTTP Server error", "error", err)
		}
	}()

	return nil
}

// ReloadTLSCertificate performs one synchronous reload pass of the server TLS
// certificate/key pair. No-op when TLS is not enabled.
func (s *Server) ReloadTLSCertificate() error {
	if s.tlsReloader == nil {
		return nil
	}
	return s.tlsReloader.Reload()
}

// Init prepares the control plane without binding a listener: it bootstraps
// the signing keyring, discovers OIDC providers and starts the key-rotation
// loop. Embedders that own their own listener call Init + RegisterRoutes
// instead of Start.
func (s *Server) Init() error {
	// Initialize Keyring
	ctx := context.Background()
	s.operatorKeysMu.Lock()
	initialOperatorKeys := s.operatorKeys
	s.operatorKeysMu.Unlock()
	operatorManaged := initialOperatorKeys != nil
	if operatorManaged {
		// The ES256 half was installed in NewServer, before the signer loaded
		// from the store; this installs the Ed25519 half and is a no-op for
		// the other.
		if _, err := s.installOperatorSigningKeys(ctx, initialOperatorKeys); err != nil {
			return fmt.Errorf("operator signing keys: %w", err)
		}
		logger.Infow("Signing keys are operator-managed; automatic key rotation is off",
			"path", s.config.SigningKeyPath,
			"ed25519_keys", len(initialOperatorKeys.ed25519),
			"es256_keys", len(initialOperatorKeys.es256),
			"reload_interval", operatorSigningKeysReloadInterval.String(),
			"rotation", "put the new key first in the file and keep the previous one until every credential it signed has expired")
	}
	_, _, err := s.store.GetCurrentKey(ctx)
	if err == nil && !operatorManaged {
		// Keys in the store and no --signing-key-path: either this control
		// plane generated them, or an operator used to supply them and the
		// flag is gone. Rotation is about to be automatic either way; say so
		// when no rotation was ever scheduled, which is how the second case
		// looks.
		if next, nerr := s.store.NextKeyRotation(ctx); nerr == nil && next.IsZero() && s.config.KeyRotationInterval > 0 {
			logger.Warnw("Signing keys found in the store with no rotation schedule; automatic rotation takes over. If these keys were operator-managed, restore --signing-key-path", "first_rotation_in", s.config.KeyRotationInterval.String())
		}
	}
	if err == storage.ErrNotFound {
		logger.Info("Generating initial control plane signing keys...")
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return fmt.Errorf("failed to generate initial key: %w", err)
		}
		if err := s.store.SaveInitialKey(ctx, priv, pub); err != nil {
			return fmt.Errorf("failed to save initial key: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("failed to query initial keyring status: %w", err)
	}
	// The rotation deadline lives in the store, shared by the replicas and
	// kept across restarts; a store that never had one gets its first an
	// interval from now. Operator-managed keys rotate when the operator
	// publishes a new file, never here.
	if interval := s.config.KeyRotationInterval; interval > 0 && !operatorManaged {
		first := time.Now().Add(interval)
		scheduled, err := s.store.ScheduleKeyRotationIfUnset(ctx, first)
		if err != nil {
			return fmt.Errorf("failed to schedule the first key rotation: %w", err)
		}
		if scheduled {
			logger.Infow("First key rotation scheduled", "first_rotation", first.UTC().Format(time.RFC3339))
		}
	}

	// Bootstrap Policy is now disabled; starting default closed.

	// Initialize OIDC Providers
	if err := s.discoverProviders(); err != nil {
		return fmt.Errorf("failed OIDC discovery: %w", err)
	}

	// Start background key management loops only after synchronous Init steps
	// complete, avoiding both data races on s.operatorKeys and goroutine leaks
	// when discoverProviders fails.
	if operatorManaged {
		s.wg.Add(1)
		go s.watchOperatorSigningKeys()
	} else {
		s.wg.Add(1)
		go s.runKeyRotationLoop()
	}

	s.wg.Add(1)
	go s.runNodeGCLoop()

	return nil
}

// RegisterRoutes registers every control-plane HTTP handler on mux. Probes
// and /metrics are left uncounted so scrapers do not dominate the figures.
func (s *Server) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/healthz", s.HandleHealthz)
	mux.HandleFunc("/readyz", s.HandleReadyz)
	mux.Handle("/metrics", s.metricsHandler())

	handle := func(pattern string, h http.HandlerFunc) {
		mux.Handle(pattern, observeRoute(pattern, h))
	}
	handle("/info", meshSurface(s.HandleInfo))
	handle("/register", meshSurface(noStore(s.HandleRegister)))
	handle("/keys", meshSurface(s.HandleKeys))
	handle("/routers/lease", s.HandleRouterLease)
	handle("/policies", meshSurface(s.HandlePolicies))
	handle("/egress", meshSurface(s.HandleEgress))
	handle("/enroll", meshSurface(noStore(s.HandleEnroll)))
	handle("/enroll/status", meshSurface(noStore(s.HandleEnrollStatus)))
	handle("/refresh", meshSurface(noStore(s.HandleRefresh)))
	handle("/token/exchange", meshSurface(noStore(s.HandleTokenExchange)))
	handle("/sts/token", meshSurface(noStore(s.HandleSTSToken)))
	handle("/revocations", meshSurface(noStore(s.HandleRevocations)))
	handle("/.well-known/openid-configuration", meshSurface(s.HandleOpenIDConfiguration))
	handle("/.well-known/oauth-authorization-server", meshSurface(s.HandleOAuthAuthorizationServer))
	handle("/jwks", meshSurface(s.HandleJWKS))
	handle("/oauth/authorize", noStore(s.HandleOAuthAuthorize))
	handle("/oauth/token", meshSurface(noStore(s.HandleOAuthToken)))
	handle("/nodes/catalog", s.HandleNodeCatalog)
	handle("/admin/bootstrap-tokens", noStore(s.HandleAdminBootstrapTokens))
	handle("/admin/bootstrap-tokens/", noStore(s.HandleAdminBootstrapTokenAction))
	handle("/admin/enrollments", noStore(s.HandleAdminEnrollments))
	handle("/admin/enrollments/", noStore(s.HandleAdminEnrollmentAction))
	handle("/admin/nodes/", noStore(s.HandleAdminNodeAction))
	handle("/admin/revoke", noStore(s.HandleAdminRevoke))
	handle("/admin/status", noStore(s.HandleAdminStatus))
	handle("/admin/policy", noStore(s.HandleAdminPolicy))
	handle("/user/status", noStore(s.HandleUserStatus))
	handle("/user/nodes", noStore(s.HandleListNodes))
	handle("/user/bootstrap-tokens", noStore(s.HandleUserBootstrapTokens))
	handle("/user/revoke", noStore(s.HandleUserRevoke))
}

// noStore marks responses that carry credentials (biscuits, bootstrap tokens,
// enrolled-node records) as uncacheable by any intermediary or browser.
func noStore(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		h(w, r)
	}
}

// meshSurface lets a member running in a browser call an endpoint of the
// mesh protocol from any origin. These endpoints authenticate by what the
// request carries, a bootstrap token or an OIDC token in the body or a
// biscuit as a bearer, never by a cookie, so a page on another origin can
// send nothing a program could not send already. The operator plane
// (/admin, /user) is cookie-authenticated and gets no such header.
func meshSurface(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Expose-Headers", "Date")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", strings.Join([]string{"Authorization", "Content-Type", api.HeaderChallengeTimestamp, api.HeaderChallengeSignature}, ", "))
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h(w, r)
	}
}

// discoverProviders resolves the OpenID discovery document of every issuer.
//
// The login issuers (--issuer) are operator-fixed and the control plane is
// useless without them, so a failure there, after a bounded retry, is fatal:
// a typo must stop the process where it is seen. The workload issuers
// (--workload-issuer) come and go with the platforms that use them, often
// in another cluster or cloud, and one being unreachable must not take down
// enrollment, policy sync and token minting for everyone else. Those get one
// bounded attempt here and, on failure, a background resolver that keeps
// trying; until it succeeds a token from that issuer is refused with a line
// that names it, and the gauge agentmesh_control_plane_workload_issuer_ready
// says so.
func (s *Server) discoverProviders() error {
	var required, deferred []string
	seen := make(map[string]bool)
	for _, iss := range strings.Split(s.config.OIDCIssuer, ",") {
		iss = strings.TrimSpace(iss)
		if iss != "" && !seen[iss] {
			seen[iss] = true
			required = append(required, iss)
		}
	}
	addWorkload := func(iss string) {
		iss = strings.TrimSpace(iss)
		if iss != "" && !seen[iss] {
			seen[iss] = true
			deferred = append(deferred, iss)
		}
	}
	for iss := range s.workloadIssuers {
		addWorkload(iss)
	}
	for iss := range s.workloadEmailSuffixes {
		addWorkload(iss)
	}
	sort.Strings(deferred)

	for _, iss := range required {
		provider, err := s.discoverProvider(iss)
		if err != nil {
			return fmt.Errorf("failed to create provider for %s: %w", iss, err)
		}
		s.setProvider(iss, provider)
	}
	for _, iss := range deferred {
		if s.providerKnown(iss) {
			continue
		}
		workloadIssuerReady.WithLabelValues(iss).Set(0)
		provider, err := s.discoverProvider(iss)
		if err != nil {
			logger.Warnw("Workload issuer not resolved; tokens from it are refused until it answers", "issuer", iss, "error", err)
			if s.markResolving(iss) {
				s.wg.Add(1)
				go s.resolveWorkloadIssuer(iss)
			}
			continue
		}
		s.setProvider(iss, provider)
	}
	return nil
}

// providerKnown reports whether iss is resolved or has a resolver running.
func (s *Server) providerKnown(iss string) bool {
	s.providersMu.RLock()
	defer s.providersMu.RUnlock()
	_, resolved := s.providers[iss]
	return resolved || s.resolving[iss]
}

// markResolving records that a resolver for iss is starting and reports
// whether the caller is the one that should start it.
func (s *Server) markResolving(iss string) bool {
	s.providersMu.Lock()
	defer s.providersMu.Unlock()
	if s.resolving == nil {
		s.resolving = make(map[string]bool)
	}
	if s.resolving[iss] {
		return false
	}
	s.resolving[iss] = true
	return true
}

func (s *Server) fipsActive() bool {
	return s.config.FIPS || fipsmode.Active()
}

// discoverProvider runs one bounded discovery of iss with the server's HTTP
// settings.
func (s *Server) discoverProvider(iss string) (*oidc.Provider, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tlsCfg, err := fipsmode.TLSConfigForMode(&tls.Config{InsecureSkipVerify: s.config.InsecureSkipTLSVerify}, s.fipsActive())
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery TLS config: %w", err)
	}
	tr.TLSClientConfig = tlsCfg
	// The transport is per attempt and the resolver calls this for as long
	// as the issuer stays down; release its idle connections each time.
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: tr,
	}
	providerCtx := oidc.ClientContext(s.ctx, client)
	return discoverProviderWithRetry(providerCtx, iss, oidcDiscoveryMaxAttempts, oidcDiscoveryBaseDelay, oidcDiscoveryMaxDelay)
}

func (s *Server) setProvider(iss string, provider *oidc.Provider) {
	s.providersMu.Lock()
	defer s.providersMu.Unlock()
	s.providers[iss] = provider
	delete(s.resolving, iss)
	if s.workloadIssuers[iss] || len(s.workloadEmailSuffixes[iss]) > 0 {
		workloadIssuerReady.WithLabelValues(iss).Set(1)
	}
}

// Backoff for the background resolver of a workload issuer that did not
// answer at start-up. Package variables so a test can shorten them.
var (
	workloadIssuerRetryBase = 5 * time.Second
	workloadIssuerRetryMax  = 5 * time.Minute
)

// resolveWorkloadIssuer keeps trying the discovery of iss until it succeeds
// or the server stops, with exponential backoff capped at
// workloadIssuerRetryMax. It does not give up: the issuer is configured, so
// the only ways out are that it answers or that the operator removes it, and
// stopping would leave a provider silently dead behind green probes (the
// failure #266 fixed in the console). At the cap this is one request per
// issuer per workloadIssuerRetryMax; each failure is logged so the gap is
// readable from the logs as well as from the gauge.
func (s *Server) resolveWorkloadIssuer(iss string) {
	defer s.wg.Done()
	delay := workloadIssuerRetryBase
	for attempt := 1; ; attempt++ {
		timer := time.NewTimer(delay)
		select {
		case <-s.ctx.Done():
			timer.Stop()
			s.providersMu.Lock()
			delete(s.resolving, iss)
			s.providersMu.Unlock()
			return
		case <-timer.C:
		}
		provider, err := s.discoverProvider(iss)
		if err == nil {
			s.setProvider(iss, provider)
			logger.Infow("Workload issuer resolved; tokens from it are accepted", "issuer", iss, "attempts", attempt)
			return
		}
		if delay *= 2; delay > workloadIssuerRetryMax {
			delay = workloadIssuerRetryMax
		}
		logger.Warnw("Workload issuer still not resolved", "issuer", iss, "attempt", attempt, "next_retry", delay.String(), "error", err)
	}
}

// jwtRefusalMessage turns a VerifyJWT error into the message the caller
// receives, distinguishing a configured workload issuer whose discovery has
// not succeeded yet from an issuer that was never configured.
func (s *Server) jwtRefusalMessage(err error) string {
	var unknown *identity.UnknownIssuerError
	if errors.As(err, &unknown) && (s.workloadIssuers[unknown.Issuer] || len(s.workloadEmailSuffixes[unknown.Issuer]) > 0) {
		return fmt.Sprintf("JWT validation failed: workload issuer %s is configured but its discovery document has not been resolved yet", unknown.Issuer)
	}
	return "JWT validation failed: " + err.Error()
}

// isWorkloadClaims reports whether verified JWT claims belong to a machine or
// workload identity rather than a human operator:
//  1. The token's iss is a dedicated workload issuer (--workload-issuer=<iss>),
//  2. The token's iss has a configured email suffix (--workload-issuer=<iss>=<suffix>)
//     matched by the token's email claim, or
//  3. The token was issued by https://accounts.google.com and carries a
//     google.compute_engine attestation claim (GCE / Cloud Run format=full).
func (s *Server) isWorkloadClaims(claims jwt.MapClaims) bool {
	if claims == nil {
		return false
	}
	iss, _ := claims["iss"].(string)
	iss = strings.TrimSpace(iss)
	if s.workloadIssuers[iss] {
		return true
	}
	if suffixes := s.workloadEmailSuffixes[iss]; len(suffixes) > 0 {
		email, _ := claims["email"].(string)
		for _, suffix := range suffixes {
			if strings.HasSuffix(email, suffix) {
				return true
			}
		}
	}
	if iss == "https://accounts.google.com" {
		if g, ok := claims["google"].(map[string]any); ok && g["compute_engine"] != nil {
			return true
		}
	}
	return false
}

func (s *Server) sessionTTLForClaims(claims jwt.MapClaims) time.Duration {
	if s.isWorkloadClaims(claims) {
		return s.config.WorkloadSessionTTL
	}
	return s.config.OIDCSessionTTL
}

// Defaults for discoverProviderWithRetry; kept small enough that a real outage still
// surfaces quickly (worst case ~15s) while riding out a transient hiccup during rollouts.
// Package variables so a test can shorten them.
var (
	oidcDiscoveryMaxAttempts = 5
	oidcDiscoveryBaseDelay   = 1 * time.Second
	oidcDiscoveryMaxDelay    = 8 * time.Second
)

// discoverProviderWithRetry retries OIDC discovery with exponential backoff so a transient
// upstream hiccup (e.g. the identity provider mid-rollout) doesn't crash the control plane.
func discoverProviderWithRetry(ctx context.Context, issuer string, maxAttempts int, baseDelay, maxDelay time.Duration) (*oidc.Provider, error) {
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			delay := baseDelay * time.Duration(1<<uint(attempt-1))
			if delay > maxDelay {
				delay = maxDelay
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
		}
		provider, err := oidc.NewProvider(ctx, issuer)
		if err == nil {
			return provider, nil
		}
		lastErr = err
		logger.Warnw("OIDC discovery attempt failed", "issuer", issuer, "attempt", attempt+1, "max_attempts", maxAttempts, "error", err)
	}
	return nil, lastErr
}

func (s *Server) getProviders() map[string]*oidc.Provider {
	s.providersMu.RLock()
	defer s.providersMu.RUnlock()

	pCopy := make(map[string]*oidc.Provider)
	for k, v := range s.providers {
		pCopy[k] = v
	}
	return pCopy
}

// keyRotationCheckInterval is how often a replica asks the store whether a
// rotation is due: a tenth of the interval, at most once a minute. The
// deadline itself lives in the store, so a replica that restarts more often
// than the interval still rotates on time.
func keyRotationCheckInterval(interval time.Duration) time.Duration {
	return min(time.Minute, interval/10)
}

// runKeyRotationLoop rotates the signing keys when the deadline the store
// holds (set by Init, advanced by each rotation) has passed. The check runs
// well within the interval, so a control plane that restarts more often
// than it rotates still rotates on time instead of never.
func (s *Server) runKeyRotationLoop() {
	defer s.wg.Done()
	interval := s.config.KeyRotationInterval
	if interval <= 0 {
		return
	}

	ticker := time.NewTicker(keyRotationCheckInterval(interval))
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			s.rotateKeysIfDue(time.Now())
		case <-s.ctx.Done():
			return
		}
	}
}

// rotateKeysIfDue claims the rotation window and rotates when it is due.
// Replicas share one store and check independently; only the one that wins
// the claim rotates for this window.
func (s *Server) rotateKeysIfDue(now time.Time) {
	interval := s.config.KeyRotationInterval
	claimed, err := s.store.ClaimKeyRotation(s.ctx, now, interval)
	if err != nil {
		logger.Errorw("Failed to claim key rotation window", "error", err)
		return
	}
	if !claimed {
		return
	}

	logger.Info("Rotating Biscuit signing keys...")
	newPub, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		logger.Errorw("Failed to generate key pair for rotation", "error", err)
		// Give up the window so a retry isn't stuck waiting a full interval.
		if relErr := s.store.ReleaseKeyRotationClaim(s.ctx, now, interval); relErr != nil {
			logger.Errorw("Failed to release key rotation claim", "error", relErr)
		}
		return
	}
	if err := s.store.RotateKeys(s.ctx, newPriv, newPub, s.config.KeyGracePeriod); err != nil {
		logger.Errorw("Failed to rotate keyring", "error", err)
		// Same as above: don't let a failed rotation strand the mesh
		// on unrotated keys until the next full interval.
		if relErr := s.store.ReleaseKeyRotationClaim(s.ctx, now, interval); relErr != nil {
			logger.Errorw("Failed to release key rotation claim", "error", relErr)
		}
		return
	}
	logger.Infow("Key rotation committed", "public_key", hex.EncodeToString(newPub), "next_rotation", now.Add(interval).UTC().Format(time.RFC3339))
	if _, oidcErr := s.RotateOIDCKey(s.config.KeyGracePeriod); oidcErr != nil {
		logger.Warnw("Failed to rotate OIDC signing key", "error", oidcErr)
	}
	if err := s.getMeshAdapter().PublishEvent(s.ctx, api.MeshEvent_KEY_ROTATION, "", newPub); err != nil {
		logger.Warnw("Failed to publish KEY_ROTATION event to mesh", "error", err)
	}
}

// HandleHealthz HTTP GET `/healthz`
func (s *Server) HandleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// HandleReadyz HTTP GET `/readyz`
func (s *Server) HandleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.store != nil {
		if err := s.store.Ping(r.Context()); err != nil {
			// The DSN, host names and driver errors are operator material; the
			// probe is unauthenticated.
			logger.Errorw("Readiness probe: database unreachable", "error", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"error","message":"database unavailable"}`))
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ready"}`))
}

// HandleInfo HTTP GET `/info`
func (s *Server) HandleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var issuer string
	var firstIssuer string
	for _, part := range strings.Split(s.config.OIDCIssuer, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if firstIssuer == "" {
			firstIssuer = part
		}
		if !s.workloadIssuers[part] {
			issuer = part
			break
		}
	}
	if issuer == "" {
		issuer = firstIssuer
	}

	aud := api.DefaultAudience
	if len(s.config.AllowedAudiences) > 0 {
		aud = s.config.AllowedAudiences[0]
	}

	// aud == client_id only holds for id_token-model IdPs (dex, Google); an
	// explicit client id supports providers where the two differ.
	clientID := s.config.OIDCClientID
	if clientID == "" {
		clientID = aud
	}

	// Fetch active routers
	activeRouters, err := s.store.GetActiveRouters(r.Context())
	if err != nil {
		logger.Errorw("Failed to retrieve active routers", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	routerAddrs := routerAddresses(activeRouters)

	// The ban set is published here, rather than only as a MeshEvent, because
	// the event is broadcast once and gossip has no replay: a node or router
	// that restarted or was offline at the time would otherwise never learn
	// the ban. A failure to read it must not be served as an empty list --
	// that would read as "nothing is banned" and unban everyone -- so it is
	// treated like any other failure to build this response.
	bannedPeerIDs, err := s.store.ListBannedPeerIDs(r.Context())
	if err != nil {
		logger.Errorw("Failed to retrieve banned peers", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	resp := &api.ControlPlaneInfoResponse{
		OidcIssuer:      issuer,
		ClientId:        clientID,
		Audience:        aud,
		RouterAddresses: routerAddrs, // Reused this field for back-compatibility with bootstrap routers list
		Routers:         s.routerInfos(r.Context(), activeRouters),
		BannedPeerIds:   bannedPeerIDs,
		Directory:       api.NewDirectoryParameters(s.config.DHTReplication, s.config.DHTReprovideInterval),
	}

	respData, err := proto.Marshal(resp)
	if err != nil {
		http.Error(w, "Failed to serialize response", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respData)
}

// HandleRegister HTTP POST `/register`
func (s *Server) HandleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read body", http.StatusBadRequest)
		return
	}
	defer func() { _ = r.Body.Close() }()

	var req api.EnrollRequest
	if err := proto.Unmarshal(body, &req); err != nil {
		http.Error(w, "Invalid request format", http.StatusBadRequest)
		return
	}

	if !s.limiter.Allow() {
		tooManyRequests(w)
		return
	}

	loggedPeerID := truncateForLog(req.PeerId, maxLogPeerIDLen)
	logger.Infow("New enrollment request", "peer_id", loggedPeerID)

	ctx, cancel := context.WithTimeout(r.Context(), JWTVerificationTimeout)
	defer cancel()

	claims, token, err := identity.VerifyJWT(ctx, req.Jwt, s.config.AllowedAudiences, s.getProviders())
	if err != nil {
		logger.Warnw("JWT verification failed", "peer_id", loggedPeerID, "error", truncateForLog(err.Error(), maxLogErrLen))
		http.Error(w, s.jwtRefusalMessage(err), http.StatusUnauthorized)
		return
	}
	// Bans and ownership are keyed on issuer|subject; a token without a
	// subject would enroll an identity that can never be banned.
	if oidcIdentityKey(claims) == "" {
		logger.Warnw("JWT without a subject refused", "peer_id", loggedPeerID)
		http.Error(w, "JWT validation failed: token has no sub claim", http.StatusUnauthorized)
		return
	}
	// An email the issuer marks unverified must not resolve bindings or be
	// minted as an email() fact.
	if verifiedEmail(claims) == "" {
		delete(claims, "email")
	}

	pID, err := peer.Decode(req.PeerId)
	if err != nil {
		http.Error(w, "Invalid Peer ID", http.StatusBadRequest)
		return
	}
	canonical := pID.String()

	// Proof of possession, as at /enroll: the JWT says who is asking, this
	// says they hold the key they are binding. Without it any identity with
	// a node binding could register a victim's peer_id and overwrite its
	// record. peer_id must be the key's own, so the same peer_id always
	// means the same key and a record can only ever be overwritten by its
	// owner.
	enrolleeKey, err := crypto.UnmarshalPublicKey(req.PublicKey)
	if err != nil {
		http.Error(w, "Invalid public key", http.StatusBadRequest)
		return
	}
	if err := fipsp2p.ValidatePublicKey(enrolleeKey, s.fipsActive()); err != nil {
		logger.Warnw("Registration rejected non-FIPS public key", "peer_id", canonical, "error", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !pID.MatchesPublicKey(enrolleeKey) {
		logger.Warnw("Registration peer_id does not match public_key", "peer_id", canonical)
		http.Error(w, "peer_id is not derived from public_key", http.StatusBadRequest)
		return
	}
	if err := verifyFreshChallenge(enrolleeKey, api.RegisterChallenge(canonical, req.ChallengeUnixMs), req.ChallengeUnixMs, req.ChallengeSignature); err != nil {
		logger.Warnw("Register challenge verification failed", "peer_id", canonical, "error", err)
		writeChallengeError(w, "Invalid registration challenge: "+err.Error())
		return
	}

	// A ban names the device key and the identity behind it; check both, or
	// a banned node re-enrolls from a freshly generated keypair.
	if banned, err := s.store.IsNodeBanned(ctx, canonical); err != nil {
		logger.Errorw("Failed to check node ban", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	} else if banned {
		logger.Warnw("Banned node attempted enrollment", "peer_id", canonical)
		http.Error(w, "Node is banned", http.StatusForbidden)
		return
	}
	if key := oidcIdentityKey(claims); key != "" {
		if banned, err := s.store.IsIdentityBanned(ctx, key); err != nil {
			logger.Errorw("Failed to check identity ban", "peer_id", canonical, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		} else if banned {
			logger.Warnw("Banned identity attempted enrollment", "peer_id", canonical, "identity", key)
			http.Error(w, "Identity is banned", http.StatusForbidden)
			return
		}
	}

	// Mesh policy is distributed dynamically to the target nodes, no need to inject into token.

	// Fetch current signing private key
	privKey, pubKey, err := s.store.GetCurrentKey(ctx)
	if err != nil {
		logger.Errorw("Failed to retrieve current signing key", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if req.RequestedRole == "" {
		http.Error(w, "requested_role must be specified", http.StatusBadRequest)
		return
	}

	// Fail closed on malformed labels; they get attested into the biscuit
	// and persisted for refreshes.
	if err := api.ValidateLabels(req.Labels); err != nil {
		http.Error(w, "Invalid labels: "+err.Error(), http.StatusBadRequest)
		return
	}

	policyRoles, bindings, err := s.store.GetMeshPolicy(ctx)
	if err != nil && err != storage.ErrNotFound {
		logger.Errorw("Failed to load policy for registration", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	resolvedRoles := resolveRoles(canonical, claims, bindings)
	var customAccessRoles []string
	resolvedMap := make(map[string]bool)
	for _, r := range resolvedRoles {
		resolvedMap[r] = true
		if !strings.HasPrefix(r, "mesh:role:") && r != req.RequestedRole {
			customAccessRoles = append(customAccessRoles, r)
		}
	}

	// Enrollment is a policy decision like any other: the requested role must
	// resolve from an explicit binding. There is deliberately no fallback for
	// mesh:role:node — a mesh that wants open enrollment says so by binding it
	// to mesh:system:authenticated, instead of getting it by omission.
	if !resolvedMap[req.RequestedRole] {
		logger.Warnw("Rejected enrollment for a role not bound to the identity", "peer_id", canonical, "requested_role", req.RequestedRole, "identity", oidcIdentityKey(claims), "resolved_roles", resolvedRoles)
		http.Error(w, fmt.Sprintf("requested role %q is not bound to this identity; bind it in mesh policy (to mesh:system:authenticated to open enrollment to every authenticated identity)", req.RequestedRole), http.StatusForbidden)
		return
	}

	finalRoles := []string{req.RequestedRole}
	finalRoles = append(finalRoles, customAccessRoles...)

	// The node declared these labels itself, so they are only worth signing if
	// a role it resolves to says it may carry them.
	if err := api.LabelPatternsAllow(allowedLabelPatterns(finalRoles, policyRoles), req.Labels); err != nil {
		logger.Warnw("Rejected undeclarable label at enrollment", "peer_id", canonical, "error", err)
		http.Error(w, "Label not permitted: "+err.Error(), http.StatusForbidden)
		return
	}

	// The session bounds how long refresh works without the identity proving
	// itself to the issuer again, so its length is the operator's re-auth
	// cadence decision (--oidc-session-ttl for human identities,
	// --workload-session-ttl for workload identities), not a constant.
	sessionExpiresAt := time.Now().Add(s.sessionTTLForClaims(claims))

	// Mint token. A biscuit must never outlive the OIDC token that vouched
	// for it, nor the session it belongs to; its expiration is capped at
	// whichever comes first.
	biscuitExpiry := time.Now().Add(s.config.BiscuitTTL)
	if token.Expiry.Before(biscuitExpiry) {
		biscuitExpiry = token.Expiry
	}
	if sessionExpiresAt.Before(biscuitExpiry) {
		biscuitExpiry = sessionExpiresAt
	}
	attestedClaims, err := s.extractPolicyClaims(ctx, claims, bindings, canonical)
	if err != nil {
		logger.Errorw("Failed to load attested claims for registration", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	biscuitData, _, err := identity.MintBiscuitTokenWithClaims(privKey, claims, token, pID, biscuitExpiry, finalRoles, s.mintRoles(r.Context(), policyRoles, finalRoles, req.Labels), req.Labels, attestedClaims)
	if err != nil {
		logger.Errorw("Biscuit minting failed", "peer_id", canonical, "error", err)
		http.Error(w, "Failed to mint biscuit: "+err.Error(), http.StatusForbidden)
		return
	}

	primaryRole := req.RequestedRole

	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		logger.Errorw("Failed to marshal OIDC claims", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	var ownerID string
	if !s.isWorkloadClaims(claims) {
		if sub, _ := claims["sub"].(string); sub != "" {
			if u, uErr := s.store.GetUser(ctx, sub); uErr == nil && u != nil {
				iss, _ := claims["iss"].(string)
				if u.Issuer == "" || iss == "" || u.Issuer == iss {
					ownerID = u.ID
				}
			}
		}
	}

	nodeRecord := &storage.EnrolledNode{
		PeerID:         canonical,
		PublicKey:      req.PublicKey,
		Biscuit:        biscuitData,
		Role:           primaryRole,
		EnrollmentType: "OIDC",
		ClaimsJSON:     string(claimsBytes),
		OwnerID:        ownerID,
		Labels:         req.Labels,
		EnrolledAt:     time.Now(),
		ExpiresAt:      sessionExpiresAt,
	}

	// Save to DB
	if err := s.store.EnrollNode(ctx, nodeRecord); err != nil {
		logger.Errorw("Failed to persist node enrollment", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Fetch active routers
	activeRouters, err := s.store.GetActiveRouters(ctx)
	if err != nil {
		logger.Errorw("Failed to retrieve active routers", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	routerAddrs := routerAddresses(activeRouters)

	resp := &api.EnrollResponse{
		BiscuitToken:          biscuitData,
		ControlPlanePublicKey: pubKey,
		RouterAddresses:       routerAddrs, // routers nodes multiaddresses
		ExpireTime:            timestamppb.New(biscuitExpiry),
	}

	respData, err := proto.Marshal(resp)
	if err != nil {
		http.Error(w, "Failed to serialize response", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respData)
}

// HandleRefresh HTTP POST `/refresh`
func (s *Server) HandleRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ctx := r.Context()
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Bearer ") {
		http.Error(w, "Missing current Biscuit token in Authorization header", http.StatusUnauthorized)
		return
	}
	currentBiscuitBase64 := strings.TrimPrefix(authHeader, "Bearer ")
	currentBiscuitBytes, err := base64.StdEncoding.DecodeString(currentBiscuitBase64)
	if err != nil {
		http.Error(w, "Malformed base64 token", http.StatusBadRequest)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read body", http.StatusBadRequest)
		return
	}

	var req api.TokenRefreshRequest
	if err := proto.Unmarshal(body, &req); err != nil {
		http.Error(w, "Invalid request format", http.StatusBadRequest)
		return
	}

	// Fetch all valid signing keys
	trustedKeys, err := s.store.GetAllValidPublicKeys(ctx)
	if err != nil {
		logger.Errorw("Failed to retrieve valid signing keys", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Verify current biscuit signature and extract peer ID. Expiry is not
	// enforced here: a node refreshes because its token lapsed. The session
	// record and the signed challenge below are what bound this request.
	pID, verifyErr := identity.VerifyExpiredAndExtractPeerID(trustedKeys, currentBiscuitBytes, s.config.BiscuitTimeout)
	// recovering marks the retired-key fallback (#367): the biscuit cannot be
	// verified, most likely because its signing key rotated out past grace
	// while the node was offline. The peer is then taken from the body and
	// the biscuit is authenticated below by byte-matching the last one this
	// control plane issued to that peer, which only the control plane and the
	// peer ever held.
	recovering := false
	if verifyErr != nil {
		if req.PeerId == "" {
			logger.Warnw("Invalid biscuit presented for refresh", "error", verifyErr)
			http.Error(w, "Invalid biscuit: "+verifyErr.Error(), http.StatusUnauthorized)
			return
		}
		claimed, err := peer.Decode(req.PeerId)
		if err != nil {
			http.Error(w, "Invalid Peer ID", http.StatusBadRequest)
			return
		}
		pID = claimed
		recovering = true
	} else if req.PeerId != "" {
		if claimed, err := peer.Decode(req.PeerId); err != nil || claimed != pID {
			logger.Warnw("Refresh peer_id does not match the presented biscuit", "peer_id", req.PeerId)
			http.Error(w, "peer_id does not match the presented biscuit", http.StatusUnauthorized)
			return
		}
	}
	canonical := pID.String()

	// Until the byte-match and challenge below succeed, a recovering caller
	// has proven nothing, so every refusal short of the ban check must read
	// exactly like the plain bad-biscuit one above: the fallback must not
	// become an oracle for which peer IDs are enrolled.
	unauthorized := func(msg string) {
		if recovering {
			msg = "Invalid biscuit: " + verifyErr.Error()
		}
		writeChallengeError(w, msg)
	}

	// Fetch node record
	nodeRecord, err := s.store.GetNode(ctx, canonical)
	if err == storage.ErrNotFound {
		logger.Warnw("Node not found for refresh", "peer_id", canonical)
		unauthorized("Node not enrolled")
		return
	} else if err != nil {
		logger.Errorw("Failed to retrieve node record", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if err := nodeRecord.CheckAdmission(time.Now()); err != nil {
		if errors.Is(err, storage.ErrNodeBanned) {
			logger.Warnw("Banned node attempted refresh", "peer_id", canonical)
			http.Error(w, "Node is banned", http.StatusForbidden)
			return
		}
		// When a fresh platform JWT is presented on an OIDC enrollment, a
		// lapsed session can be renewed in place once the challenge, last
		// biscuit, and JWT identity all verify below.
		if req.Jwt == "" || nodeRecord.EnrollmentType != "OIDC" {
			logger.Warnw("Session expired for node", "peer_id", canonical, "expires_at", nodeRecord.ExpiresAt)
			unauthorized("Session expired, please re-enroll interactively")
			return
		}
	}

	// Verify challenge signature using stored node public key
	pubKey, err := crypto.UnmarshalPublicKey(nodeRecord.PublicKey)
	if err != nil {
		logger.Errorw("Corrupted public key stored for node", "peer_id", nodeRecord.PeerID, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if err := fipsp2p.ValidatePublicKey(pubKey, s.fipsActive()); err != nil {
		logger.Warnw("Refresh rejected non-FIPS public key", "peer_id", canonical, "error", err)
		unauthorized(err.Error())
		return
	}

	if err := verifyFreshChallenge(pubKey, api.RefreshChallenge(canonical, req.ChallengeUnixMs), req.ChallengeUnixMs, req.ChallengeSignature); err != nil {
		logger.Warnw("Refresh challenge verification failed", "peer_id", canonical, "error", err)
		unauthorized("Challenge verification failed: " + err.Error())
		return
	}

	// Rotation with reuse detection: every issuance path persists the latest
	// biscuit, so only that one token is redeemable. A replayed refresh
	// presents an already-rotated biscuit and is refused; a node that lost the
	// rotated token recovers through its re-enrollment fallback. In the
	// retired-key fallback this is also what authenticates the biscuit at
	// all, standing in for the signature that could not be checked.
	if subtle.ConstantTimeCompare(currentBiscuitBytes, nodeRecord.Biscuit) != 1 {
		logger.Warnw("Refresh presented an already-rotated biscuit (possible replay)", "peer_id", nodeRecord.PeerID)
		unauthorized("Biscuit already rotated: only the latest issued token can be refreshed, re-enroll instead")
		return
	}

	// The caller has now proven it holds both the node key and the last
	// issued biscuit. Whether that is enough to survive the retired signing
	// key is the operator's call: off by default, because a node that can
	// always come back on its own private key holds a credential that never
	// expires, and the key grace period is what otherwise puts a deadline on
	// a stolen or forgotten machine.
	if recovering {
		if !nodeRecord.AutonomousRecovery {
			logger.Warnw("Refused retired-key refresh: node is not opted in to autonomous recovery", "peer_id", canonical, "error", verifyErr)
			http.Error(w, "Biscuit signing key has been retired and this node is not opted in to autonomous recovery: re-enroll with a new bootstrap token", http.StatusUnauthorized)
			return
		}
		logger.Infow("Autonomous recovery: re-issuing a biscuit whose signing key was retired", "peer_id", canonical, "error", verifyErr)
	}

	// Continuous platform attestation: when the node presents a fresh JWT on
	// refresh, verify it against the configured OIDC providers, require the
	// same iss|sub identity as the enrolled node record, and renew ClaimsJSON
	// and the session expiry in place.
	if req.Jwt != "" {
		if nodeRecord.EnrollmentType != "OIDC" {
			http.Error(w, "JWT refresh attestation is only supported for OIDC-enrolled nodes", http.StatusBadRequest)
			return
		}
		verifyCtx, cancel := context.WithTimeout(ctx, JWTVerificationTimeout)
		freshClaims, _, err := identity.VerifyJWT(verifyCtx, req.Jwt, s.config.AllowedAudiences, s.getProviders())
		cancel()
		if err != nil {
			logger.Warnw("Refresh JWT verification failed", "peer_id", canonical, "error", err)
			http.Error(w, s.jwtRefusalMessage(err), http.StatusUnauthorized)
			return
		}
		if verifiedEmail(freshClaims) == "" {
			delete(freshClaims, "email")
		}
		var storedClaims jwt.MapClaims
		if err := json.Unmarshal([]byte(nodeRecord.ClaimsJSON), &storedClaims); err != nil {
			logger.Errorw("Failed to unmarshal stored OIDC claims for node", "peer_id", nodeRecord.PeerID, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		freshKey := oidcIdentityKey(freshClaims)
		storedKey := oidcIdentityKey(storedClaims)
		if freshKey == "" || freshKey != storedKey {
			logger.Warnw("Refresh JWT identity mismatch", "peer_id", canonical, "expected", storedKey, "got", freshKey)
			http.Error(w, "JWT identity does not match enrolled node identity", http.StatusForbidden)
			return
		}
		if banned, err := s.store.IsIdentityBanned(ctx, freshKey); err != nil {
			logger.Errorw("Failed to check identity ban", "peer_id", canonical, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		} else if banned {
			logger.Warnw("Banned identity attempted refresh", "peer_id", canonical, "identity", freshKey)
			http.Error(w, "Identity is banned", http.StatusForbidden)
			return
		}
		claimsBytes, err := json.Marshal(freshClaims)
		if err != nil {
			logger.Errorw("Failed to marshal refreshed OIDC claims for node", "peer_id", nodeRecord.PeerID, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		nodeRecord.ClaimsJSON = string(claimsBytes)
		nodeRecord.ExpiresAt = time.Now().Add(s.sessionTTLForClaims(freshClaims))
	} else if nodeRecord.ClaimsJSON != "" {
		var storedClaims jwt.MapClaims
		if err := json.Unmarshal([]byte(nodeRecord.ClaimsJSON), &storedClaims); err != nil {
			logger.Errorw("Failed to unmarshal stored OIDC claims for node", "peer_id", nodeRecord.PeerID, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		if storedKey := oidcIdentityKey(storedClaims); storedKey != "" {
			if banned, err := s.store.IsIdentityBanned(ctx, storedKey); err != nil {
				logger.Errorw("Failed to check identity ban", "peer_id", canonical, "error", err)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			} else if banned {
				logger.Warnw("Banned identity attempted refresh without JWT", "peer_id", canonical, "identity", storedKey)
				http.Error(w, "Identity is banned", http.StatusForbidden)
				return
			}
		}
	}

	if nodeRecord.OwnerID != "" {
		owner, uErr := s.store.GetUser(ctx, nodeRecord.OwnerID)
		if uErr != nil && !errors.Is(uErr, storage.ErrNotFound) {
			logger.Errorw("Failed to look up node owner for ban check", "peer_id", canonical, "owner_id", nodeRecord.OwnerID, "error", uErr)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		if owner != nil && owner.Issuer != "" {
			if banned, bErr := s.store.IsIdentityBanned(ctx, owner.IdentityKey()); bErr != nil {
				logger.Errorw("Failed to check owner ban", "peer_id", canonical, "error", bErr)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			} else if banned {
				logger.Warnw("Node owned by banned user attempted refresh", "peer_id", canonical, "owner_id", nodeRecord.OwnerID)
				http.Error(w, "Node owner is banned", http.StatusForbidden)
				return
			}
		}
	}

	// Fetch current signing private key and policy config
	privKey, _, err := s.store.GetCurrentKey(ctx)
	if err != nil {
		logger.Errorw("Failed to retrieve current signing key", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	policyRoles, bindings, err := s.store.GetMeshPolicy(ctx)
	if err != nil && err != storage.ErrNotFound {
		logger.Errorw("Failed to load policy for node refresh", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	var biscuitBytes []byte
	// Unless a live OIDC token just renewed it above, the session record is
	// what vouches for this node. The biscuit must not outlive it.
	biscuitExpiry := time.Now().Add(s.config.BiscuitTTL)
	if !nodeRecord.ExpiresAt.IsZero() && nodeRecord.ExpiresAt.Before(biscuitExpiry) {
		biscuitExpiry = nodeRecord.ExpiresAt
	}

	if nodeRecord.EnrollmentType == "OIDC" {
		var claims jwt.MapClaims
		if err := json.Unmarshal([]byte(nodeRecord.ClaimsJSON), &claims); err != nil {
			logger.Errorw("Failed to unmarshal OIDC claims for node", "peer_id", nodeRecord.PeerID, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		resolvedRoles := resolveRoles(canonical, claims, bindings)
		var customAccessRoles []string
		resolvedMap := make(map[string]bool)
		for _, r := range resolvedRoles {
			resolvedMap[r] = true
			if !strings.HasPrefix(r, "mesh:role:") && r != nodeRecord.Role {
				customAccessRoles = append(customAccessRoles, r)
			}
		}

		// Same rule as enrollment, re-evaluated against current policy: a mesh
		// that unbinds the role revokes the identity's seat at the next refresh.
		if !resolvedMap[nodeRecord.Role] {
			http.Error(w, fmt.Sprintf("role %q is no longer bound to this identity", nodeRecord.Role), http.StatusForbidden)
			return
		}

		finalRoles := []string{nodeRecord.Role}
		finalRoles = append(finalRoles, customAccessRoles...)
		nodeRecord.Labels = labelsStillAllowed(canonical, allowedLabelPatterns(finalRoles, policyRoles), nodeRecord.Labels)

		attestedClaims, err := s.extractPolicyClaims(ctx, claims, bindings, canonical)
		if err != nil {
			logger.Errorw("Failed to load attested claims for node refresh", "peer_id", nodeRecord.PeerID, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		bBytes, _, err := identity.MintBiscuitTokenWithClaims(privKey, claims, nil, pID, biscuitExpiry, finalRoles, s.mintRoles(r.Context(), policyRoles, finalRoles, nodeRecord.Labels), nodeRecord.Labels, attestedClaims)
		if err != nil {
			logger.Errorw("Failed to mint refreshed token for node", "peer_id", nodeRecord.PeerID, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		biscuitBytes = bBytes
	} else {
		// Bootstrap node
		finalRoles, _ := nodeRoles(nodeRecord, bindings)
		nodeRecord.Labels = labelsStillAllowed(canonical, allowedLabelPatterns(finalRoles, policyRoles), nodeRecord.Labels)
		bBytes, err := identity.MintBootstrapBiscuitToken(privKey, pID, nodeRecord.Role, biscuitExpiry, s.mintRoles(r.Context(), policyRoles, []string{nodeRecord.Role}, nodeRecord.Labels), nodeRecord.Labels)
		if err != nil {
			logger.Errorw("Failed to mint refreshed token for node", "peer_id", nodeRecord.PeerID, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		biscuitBytes = bBytes
	}

	// Update node record with new biscuit token
	nodeRecord.Biscuit = biscuitBytes
	nodeRecord.EnrolledAt = time.Now()
	if err := s.store.EnrollNode(ctx, nodeRecord); err != nil {
		logger.Errorw("Failed to persist node refresh", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Write response
	resp := &api.TokenRefreshResponse{
		BiscuitToken: biscuitBytes,
		ExpireTime:   timestamppb.New(biscuitExpiry),
	}

	respData, err := proto.Marshal(resp)
	if err != nil {
		http.Error(w, "Failed to serialize response", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respData)
}

// HandleKeys HTTP GET `/keys`
func (s *Server) HandleKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	validKeys, err := s.store.GetAllValidKeys(r.Context())
	if err != nil {
		logger.Errorw("Failed to retrieve valid keys", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	resp := &api.KeysResponse{}
	privs := make([]ed25519.PrivateKey, 0, len(validKeys))
	for _, k := range validKeys {
		resp.PublicKeys = append(resp.PublicKeys, k.Public)
		privs = append(privs, k.Private)
	}
	// Signed by every valid key: a receiver still on a key in its grace
	// period verifies with that one and learns the new one from the set.
	if err := api.SignKeysResponse(resp, privs, time.Now()); err != nil {
		logger.Errorw("Failed to sign keys response", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	respData, err := proto.Marshal(resp)
	if err != nil {
		http.Error(w, "Failed to serialize response", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respData)
}

// HandleRouterLease HTTP POST `/routers/lease`
func (s *Server) HandleRouterLease(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read body", http.StatusBadRequest)
		return
	}
	defer func() { _ = r.Body.Close() }()

	var req api.RouterLeaseRequest
	if err := proto.Unmarshal(body, &req); err != nil {
		http.Error(w, "Invalid request format", http.StatusBadRequest)
		return
	}

	pID, err := peer.Decode(req.PeerId)
	if err != nil {
		http.Error(w, "Invalid Peer ID", http.StatusBadRequest)
		return
	}
	canonical := pID.String()

	// Fetch all valid public keys from CP to authorize router biscuit
	cpPubKeys, err := s.store.GetAllValidPublicKeys(r.Context())
	if err != nil {
		logger.Errorw("Failed to retrieve valid keys", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Verify Biscuit and enforce expected remote peer id
	b, verifyingKey, err := identity.VerifyBiscuitAndGetKey(req.Biscuit, pID, cpPubKeys, s.config.BiscuitTimeout)
	if err != nil {
		logger.Warnw("Router failed biscuit verification", "peer_id", canonical, "error", err)
		http.Error(w, "Biscuit verification failed: "+err.Error(), http.StatusUnauthorized)
		return
	}

	// Enforce role("router") inside the biscuit
	if err := identity.RequireRole(b, verifyingKey, api.RoleRouter, s.config.BiscuitTimeout); err != nil {
		logger.Warnw("Router lacks router role in its biscuit", "peer_id", canonical, "error", err)
		http.Error(w, "Unauthorized: entity is not a router", http.StatusForbidden)
		return
	}

	// A lease is what /info serves to every joining node, and biscuits stay
	// valid offline until their TTL: revocation has to cut off renewals here,
	// as /refresh and /policies already do.
	routerRecord, err := s.store.GetNode(r.Context(), canonical)
	if err == storage.ErrNotFound {
		http.Error(w, "Router not enrolled", http.StatusUnauthorized)
		return
	} else if err != nil {
		logger.Errorw("Failed to retrieve router record", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if err := routerRecord.CheckAdmission(time.Now()); err != nil {
		if errors.Is(err, storage.ErrNodeBanned) {
			logger.Warnw("Revoked router attempted lease renewal", "peer_id", canonical)
			http.Error(w, "Router is banned", http.StatusForbidden)
			return
		}
		logger.Warnw("Router with expired session attempted lease renewal", "peer_id", canonical)
		http.Error(w, "Session expired, please re-enroll", http.StatusUnauthorized)
		return
	}
	// The biscuit's role() fact was checked above; this is the control
	// plane's own record of what it enrolled this peer as.
	if routerRecord.Role != api.RoleRouter {
		logger.Warnw("Lease renewal from a peer not enrolled as a router", "peer_id", canonical, "role", routerRecord.Role)
		http.Error(w, "Unauthorized: entity is not a router", http.StatusForbidden)
		return
	}

	// Proof of possession. The biscuit is not it: routers send theirs to
	// every peer they authenticate, so any enrolled node holds a router's
	// biscuit and could otherwise rewrite that router's lease (empty or
	// attacker addresses, false telemetry) for every joining peer.
	routerKey, err := crypto.UnmarshalPublicKey(routerRecord.PublicKey)
	if err != nil {
		logger.Errorw("Router has an unparseable enrolled public key", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if err := fipsp2p.ValidatePublicKey(routerKey, s.fipsActive()); err != nil {
		logger.Warnw("Router lease rejected non-FIPS public key", "peer_id", canonical, "error", err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if err := verifyFreshChallenge(routerKey, api.RouterLeaseChallenge(canonical, req.ChallengeUnixMs), req.ChallengeUnixMs, req.ChallengeSignature); err != nil {
		logger.Warnw("Router lease challenge verification failed", "peer_id", canonical, "error", err)
		writeChallengeError(w, "Invalid lease challenge: "+err.Error())
		return
	}

	// Advertised addresses are served verbatim to joining peers via /info and
	// /enroll: accept only well-formed multiaddrs terminating at the
	// authenticated router itself.
	for _, addrStr := range req.Addresses {
		ma, err := multiaddr.NewMultiaddr(addrStr)
		if err != nil {
			http.Error(w, "Invalid multiaddr in addresses: "+addrStr, http.StatusBadRequest)
			return
		}
		if _, last := peer.SplitAddr(ma); last != pID {
			http.Error(w, "Address does not terminate at the authenticated router: "+addrStr, http.StatusBadRequest)
			return
		}
	}
	if err := fipsp2p.ValidateListenAddrs(req.Addresses, s.fipsActive()); err != nil {
		logger.Warnw("Router lease rejected non-FIPS multiaddr", "peer_id", canonical, "error", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Connections < 0 || req.ConnectionLimit < 0 {
		http.Error(w, "Invalid load: connections and connection_limit must not be negative", http.StatusBadRequest)
		return
	}
	ingressURL, err := api.ValidateIngressURL(req.IngressUrl)
	if err != nil {
		http.Error(w, "Invalid ingress_url: "+err.Error(), http.StatusBadRequest)
		return
	}
	if len(req.Addresses) == 0 {
		logger.Warnw("Router leased without addresses: it is listed but members cannot reach it", "peer_id", canonical)
	}

	// The lease lasts the control plane's duration unless the router asked
	// for less: a router that is stopping says how long it expects to be
	// away, and zero takes it out of /info with this very request.
	ttl := s.config.LeaseDuration
	if req.Ttl != nil {
		requested := req.Ttl.AsDuration()
		if requested < 0 {
			http.Error(w, "Invalid ttl: must not be negative", http.StatusBadRequest)
			return
		}
		if requested < ttl {
			ttl = requested
		}
		if requested == 0 {
			logger.Infow("Router withdrew its lease", "peer_id", canonical)
		} else if requested < s.config.LeaseDuration {
			logger.Infow("Router shortened its lease", "peer_id", canonical, "ttl", requested)
		}
	}
	now := time.Now()
	expiresAt := now.Add(ttl)
	lease := &storage.RouterLease{
		PeerID:          canonical,
		Addresses:       req.Addresses,
		LastRenewal:     now,
		ExpiresAt:       expiresAt,
		ConnectedPeers:  req.ConnectedPeers,
		DHTSize:         int(req.DhtSize),
		Connections:     int(req.Connections),
		ConnectionLimit: int(req.ConnectionLimit),
		IngressURL:      ingressURL,
	}

	if err := s.store.UpsertRouterLease(r.Context(), lease); err != nil {
		logger.Errorw("Failed to upsert router lease", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	resp := &api.RouterLeaseResponse{
		Success:    true,
		ExpireTime: timestamppb.New(expiresAt),
	}

	respData, err := proto.Marshal(resp)
	if err != nil {
		http.Error(w, "Failed to serialize response", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respData)
}

// HandlePolicies HTTP GET/POST/PUT `/policies`
func (s *Server) HandlePolicies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		// Mesh protocol: an admitted member fetches the policy with its biscuit
		// and signed challenge and receives it as Datalog text only. Operators
		// read the document at GET /admin/policy.
		if s.admittedNodeWithChallenge(w, r, api.PoliciesChallenge) == nil {
			return
		}

		roles, bindings, err := s.store.GetMeshPolicy(r.Context())
		if err != nil && err != storage.ErrNotFound {
			logger.Errorw("Failed to load policy", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		egress, err := s.store.GetEgressDestinations(r.Context())
		if err != nil && err != storage.ErrNotFound {
			logger.Errorw("Failed to load egress destinations", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		policyRules, warnings := api.BuildPolicyRules(roles, bindings)
		for _, warning := range warnings {
			logger.Warnw("mesh policy: rule warning", "warning", warning)
		}
		// The nodes that serve a destination are granted it, so the serving
		// node authorizes local requests with its own credential.
		policyRules = append(policyRules, api.BuildEgressServingRules(egress)...)
		gatewayPolicy, err := s.store.GetGatewayPolicy(r.Context())
		if err != nil && err != storage.ErrNotFound {
			logger.Errorw("Failed to load gateway policy", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		respData, err := proto.Marshal(&api.PolicyConfigGetResponse{
			DatalogRules:  api.PolicyRuleTexts(policyRules),
			GatewayPolicy: gatewayPolicy,
		})
		if err != nil {
			logger.Errorw("Failed to marshal policy response", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respData)

	case http.MethodPost, http.MethodPut:
		if !s.checkAdminAuth(w, r) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "Failed to read body", http.StatusBadRequest)
			return
		}
		defer func() { _ = r.Body.Close() }()

		req := &api.PolicyConfig{}
		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		isJSON := strings.HasPrefix(ct, "application/json")
		isProto := strings.HasPrefix(ct, "application/x-protobuf") || strings.HasPrefix(ct, "application/protobuf")
		if !isJSON && !isProto {
			http.Error(w, "Unsupported Content-Type: must be application/json or application/x-protobuf", http.StatusUnsupportedMediaType)
			return
		}
		if isJSON {
			// Strict: an unknown field here is a typo like "allowed_service", and
			// discarding it would quietly drop the permission it was meant to grant.
			if err := protojson.Unmarshal(body, req); err != nil {
				http.Error(w, "Invalid JSON format: "+err.Error(), http.StatusBadRequest)
				return
			}
		} else {
			if err := proto.Unmarshal(body, req); err != nil {
				http.Error(w, "Invalid request format", http.StatusBadRequest)
				return
			}
		}

		if err := validatePolicyConfig(req); err != nil {
			http.Error(w, "Invalid policy configuration: "+err.Error(), http.StatusBadRequest)
			return
		}

		if err := s.store.SavePolicyConfig(r.Context(), req); err != nil {
			logger.Errorw("Failed to save policy", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		s.warnUnservedEgress(r.Context(), req)

		if err := s.getMeshAdapter().PublishEvent(r.Context(), api.MeshEvent_POLICY_UPDATE, "", nil); err != nil {
			logger.Warnw("Failed to publish POLICY_UPDATE event to mesh", "error", err)
		}

		resp := &api.PolicyConfigUpdateResponse{Success: true}
		if isJSON {
			writeProtoJSON(w, resp)
			return
		}
		respData, _ := proto.Marshal(resp)
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respData)

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// warnUnservedEgress logs each destination of a just-posted policy that no
// enrolled, admitted node is selected to serve. A selector with a typo is
// valid in form and would otherwise fail silently, as a 404 to every caller.
// A warning and not an error: the node it selects may enroll later.
func (s *Server) warnUnservedEgress(ctx context.Context, policy *api.PolicyConfig) {
	unserved, unresolved, err := s.unservedEgress(ctx, policy)
	if err != nil {
		logger.Warnw("mesh policy: cannot check egress selectors against enrolled nodes", "error", err)
		return
	}
	// Named before the destinations: one that only this node would serve
	// otherwise reads as a selector that matches nothing.
	for _, n := range unresolved {
		logger.Warnw("mesh policy: roles of a node cannot be resolved, so it serves no egress destination", "peer_id", n.peerID, "error", n.err)
	}
	for _, d := range unserved {
		logger.Warnw("mesh policy: egress destination is served by no enrolled node; callers get 404 until one matches", "destination", d.GetName(), "served_by", d.GetServedBy())
	}
}

// unresolvedNode is an admitted node whose roles could not be resolved.
type unresolvedNode struct {
	peerID string
	err    error
}

// unservedEgress returns the destinations of policy whose served_by selects
// no enrolled, admitted node, with roles resolved as a refresh would. An
// admitted node whose roles cannot be resolved is refused its assignments at
// GET /egress, so it is not counted as serving anything either; it is
// returned as unresolved so that the caller can say why.
func (s *Server) unservedEgress(ctx context.Context, policy *api.PolicyConfig) ([]*api.EgressDestination, []unresolvedNode, error) {
	if len(policy.GetEgress()) == 0 {
		return nil, nil, nil
	}
	nodes, err := s.store.ListNodes(ctx, storage.NodeFilter{States: []storage.NodeState{storage.NodeAdmitted}})
	if err != nil {
		return nil, nil, err
	}
	// Roles belong to the node, not to the destination, so each node is
	// settled once and an unresolved one is reported once.
	type candidate struct {
		roles  []string
		labels map[string]string
	}
	var candidates []candidate
	var unresolved []unresolvedNode
	for i := range nodes {
		node := &nodes[i]
		roles, err := nodeRoles(node, policy.GetBindings())
		if err != nil {
			unresolved = append(unresolved, unresolvedNode{peerID: node.PeerID, err: err})
			continue
		}
		candidates = append(candidates, candidate{roles: roles, labels: node.Labels})
	}
	var unserved []*api.EgressDestination
	for _, d := range policy.GetEgress() {
		served := false
		for _, c := range candidates {
			if api.EgressServedBy(d, c.roles, c.labels) {
				served = true
				break
			}
		}
		if !served {
			unserved = append(unserved, d)
		}
	}
	return unserved, unresolved, nil
}

// admittedNodeWithChallenge returns the enrolled, admitted node whose biscuit
// the request bears after verifying the signed freshness challenge in
// HeaderChallengeTimestamp and HeaderChallengeSignature against the node's
// stored public key. A credential that does not verify writes a uniform 401
// Unauthorized; a store that could not be read writes 503, so that a member
// retries instead of taking a database outage for a revocation.
func (s *Server) admittedNodeWithChallenge(w http.ResponseWriter, r *http.Request, challengeFn func(peerID string, ts int64) []byte) *storage.EnrolledNode {
	nodeRecord, err := s.admittedNode(r)
	if err != nil {
		writeStoreUnavailable(w, r, err)
		return nil
	}
	if nodeRecord == nil {
		writeChallengeError(w, "Unauthorized: node credential required")
		return nil
	}
	ts, tsErr := strconv.ParseInt(r.Header.Get(api.HeaderChallengeTimestamp), 10, 64)
	sig, sigErr := base64.RawURLEncoding.DecodeString(r.Header.Get(api.HeaderChallengeSignature))
	if tsErr != nil || sigErr != nil || len(sig) == 0 {
		writeChallengeError(w, "Missing or invalid challenge headers: signed challenge required")
		return nil
	}
	pubKey, err := crypto.UnmarshalPublicKey(nodeRecord.PublicKey)
	if err != nil {
		logger.Errorw("Corrupted public key stored for node", "peer_id", nodeRecord.PeerID, "error", err)
		writeChallengeError(w, "Unauthorized")
		return nil
	}
	if err := fipsp2p.ValidatePublicKey(pubKey, s.fipsActive()); err != nil {
		logger.Warnw("Node challenge rejected non-FIPS public key", "path", r.URL.Path, "peer_id", nodeRecord.PeerID, "error", err)
		writeChallengeError(w, err.Error())
		return nil
	}
	if err := verifyFreshChallenge(pubKey, challengeFn(nodeRecord.PeerID, ts), ts, sig); err != nil {
		logger.Warnw("Node challenge verification failed", "path", r.URL.Path, "peer_id", nodeRecord.PeerID, "error", err)
		writeChallengeError(w, "Challenge verification failed: "+err.Error())
		return nil
	}
	return nodeRecord
}

// admittedNode returns the enrolled, admitted node whose biscuit the request
// bears, or nil when the request carries no such credential. The error is a
// store that could not be read, which says nothing about the credential;
// the caller answers it as an outage, not as a refusal. A credential that
// was presented and not accepted is counted and logged with its reason, so
// that a member's 401 can be read from the control plane and not inferred
// from the member.
func (s *Server) admittedNode(r *http.Request) (*storage.EnrolledNode, error) {
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return nil, nil
	}
	biscuitBytes, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(authHeader, "Bearer "))
	if err != nil {
		refuseMember(r, refusalMalformed, "", err)
		return nil, nil
	}
	trustedKeys, err := s.store.GetAllValidPublicKeys(r.Context())
	if err != nil {
		return nil, fmt.Errorf("signing keys: %w", err)
	}
	peerID, err := identity.VerifyAndExtractPeerID(trustedKeys, biscuitBytes, s.config.BiscuitTimeout)
	if err != nil {
		// For the log line only: a credential this control plane signed
		// and that has since expired still names its node.
		var signedBy string
		if pID, signedErr := identity.VerifyExpiredAndExtractPeerID(trustedKeys, biscuitBytes, s.config.BiscuitTimeout); signedErr == nil {
			signedBy = pID.String()
		}
		refuseMember(r, refusalInvalidBiscuit, signedBy, err)
		return nil, nil
	}
	nodeRecord, err := s.store.GetNode(r.Context(), peerID.String())
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return nil, fmt.Errorf("node %s: %w", peerID, err)
	}
	if nodeRecord == nil {
		refuseMember(r, refusalUnknownNode, peerID.String(), errors.New("no enrollment record: the store was reset or the node was removed"))
		return nil, nil
	}
	if err := nodeRecord.CheckAdmission(time.Now()); err != nil {
		reason := refusalSessionExpired
		if errors.Is(err, storage.ErrNodeBanned) {
			reason = refusalBanned
		}
		refuseMember(r, reason, peerID.String(), err)
		return nil, nil
	}
	if s.fipsActive() {
		pubKey, err := crypto.UnmarshalPublicKey(nodeRecord.PublicKey)
		if err != nil {
			refuseMember(r, refusalNonFIPSKey, peerID.String(), fmt.Errorf("invalid stored public key: %w", err))
			return nil, nil
		}
		if err := fipsp2p.ValidatePublicKey(pubKey, true); err != nil {
			refuseMember(r, refusalNonFIPSKey, peerID.String(), err)
			return nil, nil
		}
	}
	return nodeRecord, nil
}

// refuseMember records a member credential that was presented and not
// accepted. A credential the keys do not verify or a session that lapsed
// is the member's to renew; a node this store does not know, or has
// banned, is the operator's to look at.
func refuseMember(r *http.Request, reason, peerID string, err error) {
	memberAuthRefusalsTotal.WithLabelValues(reason).Inc()
	switch reason {
	case refusalUnknownNode, refusalBanned, refusalNonFIPSKey:
		logger.Warnw("Member credential refused", "reason", reason, "path", r.URL.Path, "peer_id", peerID, "error", err)
	case refusalMalformed:
		logger.Debugw("Member credential refused", "reason", reason, "path", r.URL.Path, "error", err)
	default:
		logger.Infow("Member credential refused", "reason", reason, "path", r.URL.Path, "peer_id", peerID, "error", err)
	}
}

// writeStoreUnavailable answers a mesh request the control plane could not
// authenticate because its own store did not answer: 503, so the member
// retries at its next sync, and a log line, so the outage is read from the
// control plane and not inferred from members reporting 401.
func writeStoreUnavailable(w http.ResponseWriter, r *http.Request, err error) {
	logger.Errorw("Store unavailable while authenticating a member", "path", r.URL.Path, "error", err)
	http.Error(w, "Service unavailable: control plane store did not answer", http.StatusServiceUnavailable)
}

// HandleEgress HTTP GET `/egress`: the egress destinations the requesting
// node serves, selected by its roles and labels (see EgressDestination).
// Mesh protocol, biscuit-authenticated with signed challenge, binary protobuf.
func (s *Server) HandleEgress(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nodeRecord := s.admittedNodeWithChallenge(w, r, api.EgressChallenge)
	if nodeRecord == nil {
		return
	}
	_, bindings, err := s.store.GetMeshPolicy(r.Context())
	if err != nil && err != storage.ErrNotFound {
		logger.Errorw("Failed to load policy", "peer_id", nodeRecord.PeerID, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	egress, err := s.store.GetEgressDestinations(r.Context())
	if err != nil && err != storage.ErrNotFound {
		logger.Errorw("Failed to load egress destinations", "peer_id", nodeRecord.PeerID, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	roles, err := nodeRoles(nodeRecord, bindings)
	if err != nil {
		logger.Errorw("Failed to resolve roles for node", "peer_id", nodeRecord.PeerID, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	resp := &api.EgressAssignmentsResponse{}
	for _, d := range egress {
		if api.EgressServedBy(d, roles, nodeRecord.Labels) {
			resp.Egress = append(resp.Egress, d)
		}
	}
	respData, err := proto.Marshal(resp)
	if err != nil {
		http.Error(w, "Failed to serialize response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respData)
}

// mintRoles is policyRoles as a credential for a member with these roles
// and labels is minted from: with the egress destinations served_by grants
// it added to what it may publish. A failure to read the destinations
// mints without them; the next refresh tries again.
func (s *Server) mintRoles(ctx context.Context, policyRoles []*api.PolicyRole, roles []string, labels map[string]string) []*api.PolicyRole {
	egress, err := s.store.GetEgressDestinations(ctx)
	if err != nil {
		logger.Warnw("Minting without egress publish grants: destinations not read", "error", err)
		return policyRoles
	}
	return api.WithEgressPublish(policyRoles, egress, roles, labels)
}

// nodeRoles is the role set a refresh would mint for the node: the enrolled
// role plus the custom roles its identity resolves to, from the bindings.
func nodeRoles(nodeRecord *storage.EnrolledNode, bindings []*api.PolicyBinding) ([]string, error) {
	roles := []string{nodeRecord.Role}
	var claims jwt.MapClaims
	if nodeRecord.EnrollmentType == "OIDC" && nodeRecord.ClaimsJSON != "" {
		if err := json.Unmarshal([]byte(nodeRecord.ClaimsJSON), &claims); err != nil {
			return nil, err
		}
	}
	for _, r := range resolveRoles(nodeRecord.PeerID, claims, bindings) {
		if !strings.HasPrefix(r, "mesh:role:") && r != nodeRecord.Role {
			roles = append(roles, r)
		}
	}
	return roles, nil
}

// nodeRoles is the role set of the node from the stored bindings. When it
// cannot resolve the custom roles it logs the cause and returns the enrolled
// role alone. That set is never wider than the full one and each caller
// grants per role, so the fallback cannot grant more.
func (s *Server) nodeRoles(ctx context.Context, nodeRecord *storage.EnrolledNode) []string {
	if nodeRecord == nil {
		return nil
	}
	_, bindings, err := s.store.GetMeshPolicy(ctx)
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			logger.Warnw("Custom roles not resolved, using the enrolled role alone: mesh policy not read", "peer_id", nodeRecord.PeerID, "role", nodeRecord.Role, "error", err)
		}
		return []string{nodeRecord.Role}
	}
	roles, err := nodeRoles(nodeRecord, bindings)
	if err != nil {
		logger.Warnw("Custom roles not resolved, using the enrolled role alone: enrollment claims not parsed", "peer_id", nodeRecord.PeerID, "role", nodeRecord.Role, "error", err)
		return []string{nodeRecord.Role}
	}
	return roles
}

// HandleAdminPolicy HTTP GET `/admin/policy`: the mesh policy as the operator
// wrote it, protojson of PolicyConfig, the same document POST /policies takes.
func (s *Server) HandleAdminPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkAdminAuth(w, r) {
		return
	}
	policy, err := s.loadPolicyConfig(r.Context())
	if err != nil {
		logger.Errorw("Failed to load policy", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	writeProtoJSON(w, policy)
}

// writeProtoJSON answers an operator-plane request with protojson of msg,
// using the proto field names the console and the docs show.
func writeProtoJSON(w http.ResponseWriter, msg proto.Message) {
	writeProtoJSONStatus(w, http.StatusOK, msg)
}

func writeProtoJSONStatus(w http.ResponseWriter, status int, msg proto.Message) {
	out, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(msg)
	if err != nil {
		logger.Errorw("Failed to render response", "message_type", fmt.Sprintf("%T", msg), "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(out)
}

// readProtoJSON decodes an operator-plane request body into msg. Unknown
// fields are an error: a misspelled field would otherwise silently become
// the default. Writes the 400 itself and reports false on failure.
func readProtoJSON(w http.ResponseWriter, r *http.Request, msg proto.Message) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	defer func() { _ = r.Body.Close() }()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
			return false
		}
		http.Error(w, "Failed to read body", http.StatusBadRequest)
		return false
	}
	if err := protojson.Unmarshal(body, msg); err != nil {
		http.Error(w, "Invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

// Close shuts down background loops and HTTP server. Safe for concurrent calls.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()

		var errs []error
		if s.httpServer != nil {
			// Bounded: a stuck connection must not hold the drain past what the
			// orchestrator allows before it kills the process anyway.
			ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
			defer cancel()
			if err := s.httpServer.Shutdown(ctx); err != nil {
				errs = append(errs, err)
			}
		}
		s.wg.Wait()
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

// shutdownTimeout bounds the HTTP drain in Close; it stays under the 30s
// Kubernetes grants a pod by default.
const shutdownTimeout = 20 * time.Second

// Addr returns the network address the server is listening on.
func (s *Server) Addr() string {
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

func cryptoRandUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func (s *Server) writeEnrollResponse(w http.ResponseWriter, resp *api.BootstrapEnrollResponse) {
	w.Header().Set("Cache-Control", "no-store")
	respData, err := proto.Marshal(resp)
	if err != nil {
		http.Error(w, "Failed to serialize response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respData)
}

func (s *Server) writeEnrollError(w http.ResponseWriter, status api.EnrollmentStatus, errMsg string) {
	s.writeEnrollResponse(w, &api.BootstrapEnrollResponse{
		Status:       status,
		ErrorMessage: errMsg,
	})
}

// HandleEnroll HTTP POST `/enroll`
func (s *Server) HandleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read body", http.StatusBadRequest)
		return
	}
	defer func() { _ = r.Body.Close() }()

	var req api.BootstrapEnrollRequest
	if err := proto.Unmarshal(body, &req); err != nil {
		http.Error(w, "Invalid request format", http.StatusBadRequest)
		return
	}

	if !s.limiter.Allow() {
		tooManyRequests(w)
		return
	}

	ctx := r.Context()
	loggedPeerID := truncateForLog(req.PeerId, maxLogPeerIDLen)
	tokenID := fmt.Sprintf("%x", sha256.Sum256([]byte(req.BootstrapToken)))

	// 1. Get and validate bootstrap token
	tokenRecord, err := s.store.GetBootstrapToken(ctx, tokenID)
	if err == storage.ErrNotFound {
		logger.Warnw("Invalid bootstrap token attempt", "peer_id", loggedPeerID)
		s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "Invalid bootstrap token")
		return
	} else if err != nil {
		logger.Errorw("Failed to retrieve bootstrap token", "peer_id", req.PeerId, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if time.Now().After(tokenRecord.ExpiresAt) {
		logger.Warnw("Expired bootstrap token used", "peer_id", loggedPeerID, "token_id", tokenRecord.ID)
		s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "Bootstrap token expired")
		return
	}

	if tokenRecord.IsRevoked() {
		logger.Warnw("Revoked bootstrap token used", "peer_id", loggedPeerID, "token_id", tokenRecord.ID)
		s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "Bootstrap token revoked")
		return
	}

	if tokenRecord.UsagesCount >= tokenRecord.MaxUsages {
		logger.Warnw("Max usages exceeded for bootstrap token", "peer_id", loggedPeerID, "token_id", tokenRecord.ID)
		s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "Bootstrap token max usages exceeded")
		return
	}

	// A token is only as welcome as the identity that minted it.
	if banned, err := s.tokenOwnerBanned(ctx, tokenRecord); err != nil {
		logger.Errorw("Failed to check token owner ban", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	} else if banned {
		logger.Warnw("Bootstrap token from a banned identity used", "peer_id", loggedPeerID, "token_id", tokenRecord.ID, "owner", tokenRecord.OwnerID)
		s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "Bootstrap token owner is banned")
		return
	}

	if req.RequestedRole == "" {
		s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "requested_role must be specified")
		return
	}

	if req.RequestedRole != tokenRecord.Role {
		logger.Warnw("Requested role does not match bootstrap token role", "peer_id", loggedPeerID, "requested", req.RequestedRole, "token_role", tokenRecord.Role)
		s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, fmt.Sprintf("requested role %q does not match bootstrap token role %q", req.RequestedRole, tokenRecord.Role))
		return
	}

	if err := api.ValidateLabels(req.Labels); err != nil {
		s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "Invalid labels: "+err.Error())
		return
	}

	pID, err := peer.Decode(req.PeerId)
	if err != nil {
		http.Error(w, "Invalid Peer ID", http.StatusBadRequest)
		return
	}
	canonical := pID.String()

	// Proof of possession: peer_id must be the submitted key's own, and the
	// caller must hold its private half. This gates the existing-request
	// branch below — a bootstrap token alone must not re-fetch another
	// peer's biscuit.
	enrolleeKey, err := crypto.UnmarshalPublicKey(req.PublicKey)
	if err != nil {
		s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "Invalid public key")
		return
	}
	if err := fipsp2p.ValidatePublicKey(enrolleeKey, s.fipsActive()); err != nil {
		logger.Warnw("Enrollment rejected non-FIPS public key", "peer_id", canonical, "error", err)
		s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, err.Error())
		return
	}
	if !pID.MatchesPublicKey(enrolleeKey) {
		logger.Warnw("Enrollment peer_id does not match public_key", "peer_id", canonical)
		s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "peer_id is not derived from public_key")
		return
	}
	if err := verifyFreshChallenge(enrolleeKey, api.EnrollChallenge(canonical, req.ChallengeUnixMs), req.ChallengeUnixMs, req.ChallengeSignature); err != nil {
		logger.Warnw("Enroll challenge verification failed", "peer_id", canonical, "error", err)
		if errors.Is(err, errStaleChallengeTimestamp) {
			writeChallengeError(w, "Invalid enrollment challenge: "+err.Error())
			return
		}
		s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "Invalid enrollment challenge: "+err.Error())
		return
	}

	// Bootstrap enrollments carry no OIDC identity, but the device-key ban
	// still applies, and before the existing-request lookup: a banned node
	// must not replay its old approved enrollment either.
	if banned, err := s.store.IsNodeBanned(ctx, canonical); err != nil {
		logger.Errorw("Failed to check node ban", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	} else if banned {
		logger.Warnw("Banned node attempted bootstrap enrollment", "peer_id", canonical)
		s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "Node is banned")
		return
	}

	// 2. Check for existing enrollment request
	existingReq, err := s.store.GetEnrollmentRequest(ctx, canonical)
	if err == nil {
		// Request already exists, return status
		var resp *api.BootstrapEnrollResponse
		if existingReq.Status == api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED {
			biscuitToken, resolvedAt, refreshErr := s.remintApprovedBootstrapBiscuit(ctx, existingReq, tokenRecord)
			if refreshErr != nil {
				if errors.Is(refreshErr, storage.ErrNodeBanned) || errors.Is(refreshErr, storage.ErrNodeSessionExpired) || errors.Is(refreshErr, errBootstrapRoleMismatch) || errors.Is(refreshErr, storage.ErrBootstrapTokenUnusable) {
					logger.Warnw("Refused bootstrap re-enrollment", "peer_id", canonical, "error", refreshErr)
					s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "Enrollment no longer valid: "+refreshErr.Error())
					return
				}
				logger.Errorw("Failed to re-mint approved enrollment biscuit", "peer_id", canonical, "error", refreshErr)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			resp, err = s.buildApprovedBootstrapEnrollResponse(ctx, biscuitToken, resolvedAt)
			if err != nil {
				logger.Errorw("Failed to build approved response", "peer_id", canonical, "error", err)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
		} else {
			resp = &api.BootstrapEnrollResponse{
				Status:       existingReq.Status,
				BiscuitToken: existingReq.BiscuitToken,
			}
		}
		s.writeEnrollResponse(w, resp)
		return
	} else if err != storage.ErrNotFound {
		logger.Errorw("Failed to query enrollment request", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// 3. Create new enrollment request
	enrollReq := &storage.EnrollmentRequest{
		ID:        cryptoRandUUID(),
		PeerID:    canonical,
		PublicKey: req.PublicKey,
		TokenID:   tokenRecord.ID,
		Status:    api.EnrollmentStatus_ENROLLMENT_STATUS_PENDING,
		Labels:    req.Labels,
		CreatedAt: time.Now(),
	}

	// No policy needed in token.

	// Fetch current signing private key
	privKey, _, err := s.store.GetCurrentKey(ctx)
	if err != nil {
		logger.Errorw("Failed to retrieve signing key", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if s.config.AutoApproveEnrollment {
		// Mode A: Auto-Approve
		policyRoles, _, err := s.store.GetMeshPolicy(ctx)
		if err != nil && err != storage.ErrNotFound {
			logger.Errorw("Failed to retrieve mesh policy", "peer_id", canonical, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		// Nobody reviews an auto-approved enrollment, so the role's
		// allowed_labels is the only thing standing between a self-declared
		// label and a signed one. Manual approval attests them separately.
		if err := api.LabelPatternsAllow(allowedLabelPatterns([]string{tokenRecord.Role}, policyRoles), req.Labels); err != nil {
			logger.Warnw("Rejected undeclarable label at bootstrap enrollment", "peer_id", canonical, "error", err)
			s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "Label not permitted: "+err.Error())
			return
		}
		tNow := time.Now()
		biscuitBytes, err := identity.MintBootstrapBiscuitToken(privKey, pID, tokenRecord.Role, tNow.Add(s.config.BiscuitTTL), s.mintRoles(ctx, policyRoles, []string{tokenRecord.Role}, req.Labels), req.Labels)
		if err != nil {
			logger.Errorw("Failed to mint bootstrap biscuit", "peer_id", canonical, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		enrollReq.Status = api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED
		enrollReq.BiscuitToken = biscuitBytes
		enrollReq.ResolvedAt = &tNow
		enrollReq.ResolvedBy = "auto-approver"

		nodeRecord := &storage.EnrolledNode{
			PeerID:             canonical,
			PublicKey:          req.PublicKey,
			Biscuit:            biscuitBytes,
			Role:               tokenRecord.Role,
			OwnerID:            tokenRecord.OwnerID,
			EnrollmentType:     "BOOTSTRAP",
			Labels:             req.Labels,
			EnrolledAt:         tNow,
			ExpiresAt:          time.Time{},
			AutonomousRecovery: tokenRecord.AutonomousRecovery,
			Ephemeral:          tokenRecord.Ephemeral,
		}
		// Atomically insert the enrollment request, verify the peer is not
		// banned, spend one token usage, and upsert nodes in one transaction
		// so concurrent /enroll calls for the same peer cannot double-spend
		// token usages or overwrite nodes.biscuit_token.
		savedReq, created, err := s.store.AutoApproveEnrollment(ctx, enrollReq, tokenRecord.ID, tNow, nodeRecord)
		if err != nil {
			if errors.Is(err, storage.ErrNodeBanned) {
				logger.Warnw("Banned node attempted bootstrap enrollment", "peer_id", canonical)
				s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "Node is banned")
				return
			}
			if errors.Is(err, storage.ErrBootstrapTokenUnusable) {
				logger.Warnw("Bootstrap token no longer usable at enrollment", "peer_id", canonical, "token_id", tokenRecord.ID)
				s.writeEnrollError(w, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, "Bootstrap token expired, revoked or exhausted")
				return
			}
			logger.Errorw("Failed to auto-approve bootstrap enrollment", "peer_id", canonical, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		if !created {
			if savedReq.Status == api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED {
				resp, err := s.buildApprovedBootstrapEnrollResponse(ctx, savedReq.BiscuitToken, savedReq.ResolvedAt)
				if err != nil {
					logger.Errorw("Failed to build approved response", "peer_id", canonical, "error", err)
					http.Error(w, "Internal server error", http.StatusInternalServerError)
					return
				}
				s.writeEnrollResponse(w, resp)
				return
			}
			s.writeEnrollResponse(w, &api.BootstrapEnrollResponse{
				Status:       savedReq.Status,
				BiscuitToken: savedReq.BiscuitToken,
			})
			return
		}

		resp, err := s.buildApprovedBootstrapEnrollResponse(ctx, biscuitBytes, enrollReq.ResolvedAt)
		if err != nil {
			logger.Errorw("Failed to build approved response", "peer_id", canonical, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		s.writeEnrollResponse(w, resp)
		return
	}

	// Mode B: Manual approval queue
	if err := s.store.CreateEnrollmentRequest(ctx, enrollReq); err != nil {
		logger.Errorw("Failed to save pending enrollment request", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	resp := &api.BootstrapEnrollResponse{
		Status:              api.EnrollmentStatus_ENROLLMENT_STATUS_PENDING,
		PollIntervalSeconds: 30,
	}
	s.writeEnrollResponse(w, resp)
}

// challengeMaxAge bounds the freshness window of every signed timestamp
// challenge on the control plane's credentialed endpoints.
const challengeMaxAge = 5 * time.Minute

var errStaleChallengeTimestamp = errors.New(api.ErrStaleChallengeTimestampMessage)

func verifyChallengeTimestamp(ts int64) error {
	if ts <= 0 {
		return errors.New("missing or invalid challenge timestamp")
	}
	challengeTime := time.UnixMilli(ts)
	now := time.Now()
	if now.Sub(challengeTime) > challengeMaxAge || challengeTime.Sub(now) > challengeMaxAge {
		return errStaleChallengeTimestamp
	}
	return nil
}

// verifyFreshChallenge checks a signed timestamp challenge: ts must be within
// challengeMaxAge of now and sig must verify over payload with pub. The
// payload binds the peer and the endpoint, so a signature captured from one
// request verifies nowhere else.
func verifyFreshChallenge(pub crypto.PubKey, payload []byte, ts int64, sig []byte) error {
	if err := verifyChallengeTimestamp(ts); err != nil {
		return err
	}
	ok, err := pub.Verify(payload, sig)
	if err != nil || !ok {
		return errors.New("challenge signature verification failed")
	}
	return nil
}

func writeChallengeError(w http.ResponseWriter, msg string) {
	if w.Header().Get("Date") == "" {
		w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
	}
	http.Error(w, msg, http.StatusUnauthorized)
}

// tooManyRequests answers a request the enrollment limiter refused. The
// limiter admits EnrollRateLimit a second for the whole mesh, so a fleet
// that joins at once is told when to come back; the wait spreads the fleet
// over the seconds the limiter needs for it. Clients that retry read it.
func tooManyRequests(w http.ResponseWriter) {
	w.Header().Set("Retry-After", strconv.Itoa(max(1, EnrollBurst/EnrollRateLimit)))
	http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
}

// HandleEnrollStatus HTTP GET `/enroll/status`
//
// The approved response carries the enrollee's Biscuit, so polling requires
// proof of possession of the key submitted at /enroll: the
// api.HeaderChallengeTimestamp header (unix milliseconds) and the
// api.HeaderChallengeSignature header (unpadded base64url signature over
// api.EnrollStatusChallenge) must accompany `peer_id`. Every failure mode
// after the header parse answers a uniform 401 so the endpoint is not a
// peer-ID existence oracle for anonymous callers.
func (s *Server) HandleEnrollStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !s.limiter.Allow() {
		tooManyRequests(w)
		return
	}

	peerID := r.URL.Query().Get("peer_id")
	if peerID == "" {
		http.Error(w, "Missing peer_id parameter", http.StatusBadRequest)
		return
	}

	ts, tsErr := strconv.ParseInt(r.Header.Get(api.HeaderChallengeTimestamp), 10, 64)
	sig, sigErr := base64.RawURLEncoding.DecodeString(r.Header.Get(api.HeaderChallengeSignature))
	if tsErr != nil || sigErr != nil || len(sig) == 0 {
		writeChallengeError(w, "Missing or invalid challenge headers: signed challenge required")
		return
	}
	if err := verifyChallengeTimestamp(ts); err != nil {
		writeChallengeError(w, "Challenge verification failed: "+err.Error())
		return
	}

	pID, err := peer.Decode(peerID)
	if err != nil {
		writeChallengeError(w, "Unauthorized, Invalid Peer ID")
		return
	}
	canonical := pID.String()

	ctx := r.Context()
	enrollReq, err := s.store.GetEnrollmentRequest(ctx, canonical)
	if err == storage.ErrNotFound {
		writeChallengeError(w, "Unauthorized")
		return
	} else if err != nil {
		logger.Errorw("Failed to retrieve enrollment status", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	pubKey, err := crypto.UnmarshalPublicKey(enrollReq.PublicKey)
	if err != nil {
		logger.Errorw("Corrupted public key stored for enrollment", "peer_id", canonical, "error", err)
		writeChallengeError(w, "Unauthorized")
		return
	}
	if err := fipsp2p.ValidatePublicKey(pubKey, s.fipsActive()); err != nil {
		logger.Warnw("Rejected enroll status poll for non-FIPS public key", "peer_id", canonical, "error", err)
		writeChallengeError(w, "Unauthorized")
		return
	}
	if err := verifyFreshChallenge(pubKey, api.EnrollStatusChallenge(canonical, ts), ts, sig); err != nil {
		logger.Warnw("Enroll status challenge verification failed", "peer_id", canonical, "error", err)
		writeChallengeError(w, "Unauthorized")
		return
	}

	var resp *api.BootstrapEnrollResponse
	if enrollReq.Status == api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED {
		// A GET status poll must not mint credentials: unlike /enroll, this
		// endpoint checks neither a live bootstrap token nor the node
		// record's ban/admission state (banNode only flips nodes.banned; the
		// enrollment request stays APPROVED), so a banned peer or one that
		// lost its bootstrap token could otherwise poll forever for a fresh,
		// verifying biscuit using nothing but its own private key. Re-minting
		// belongs only on /enroll, where a currently-valid bootstrap token is
		// the operator's lever - see remintApprovedBootstrapBiscuit.
		resp, err = s.buildApprovedBootstrapEnrollResponse(ctx, enrollReq.BiscuitToken, enrollReq.ResolvedAt)
		if err != nil {
			logger.Errorw("Failed to build approved response", "peer_id", canonical, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
	} else {
		resp = &api.BootstrapEnrollResponse{
			Status:       enrollReq.Status,
			BiscuitToken: enrollReq.BiscuitToken,
		}
		if enrollReq.Status == api.EnrollmentStatus_ENROLLMENT_STATUS_PENDING {
			resp.PollIntervalSeconds = 30
		}
	}
	s.writeEnrollResponse(w, resp)
}

// errIdentityBanned is authenticateUser's answer for a valid ID token whose
// issuer|subject has been banned. Callers map it to 403, not 401: the token
// is fine, the identity is not welcome.
var errIdentityBanned = errors.New("identity is banned")

// errWorkloadIdentity is authenticateUser's answer for a valid OIDC token from
// a workload issuer or workload claim subset. Workload tokens may enroll and
// refresh nodes or exchange at /token/exchange, never act as a human user on
// /user/* or /admin/*.
var errWorkloadIdentity = errors.New("workload tokens are not permitted on user endpoints")

// rootAdminID is the user ID of the --admin-token holder. It has no users row and,
// unlike every OIDC user, no issuer, which tells it apart from an OIDC subject that
// happens to be named root-admin.
const rootAdminID = "root-admin"

func (s *Server) authenticateUserWithClaims(r *http.Request) (*storage.User, jwt.MapClaims, error) {
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return nil, nil, errors.New("missing or invalid authorization header")
	}
	tokenStr := strings.TrimPrefix(authHeader, "Bearer ")
	if tokenStr == "" {
		return nil, nil, errors.New("empty authorization token")
	}

	// 1. Check root admin token backdoor
	if s.config.AdminToken != "" {
		tokenHash := sha256.Sum256([]byte(tokenStr))
		adminHash := sha256.Sum256([]byte(s.config.AdminToken))
		if subtle.ConstantTimeCompare(tokenHash[:], adminHash[:]) == 1 {
			return &storage.User{
				ID:        rootAdminID,
				Email:     "admin@agentmesh.local",
				Role:      "admin",
				CreatedAt: time.Now(),
			}, nil, nil
		}
	}

	// 2. Validate OIDC token
	ctx := r.Context()
	claims, _, err := identity.VerifyJWT(ctx, tokenStr, s.config.AllowedAudiences, s.getProviders())
	if err != nil {
		logger.Debugw("OIDC token verification failed", "error", truncateForLog(err.Error(), maxLogErrLen))
		return nil, nil, fmt.Errorf("failed to verify OIDC token: %w", err)
	}

	sub, _ := claims["sub"].(string)
	if sub == "" {
		return nil, nil, errors.New("token subject (sub) claim is empty")
	}
	iss, _ := claims["iss"].(string)
	email := verifiedEmail(claims)
	if email == "" {
		delete(claims, "email")
	}

	// A revoked node bans the identity behind it (banNode), and that has to
	// hold on every surface the identity can drive with its ID token, or it
	// mints itself a bootstrap token and re-enrolls a fresh device.
	if banned, err := s.store.IsIdentityBanned(ctx, oidcIdentityKey(claims)); err != nil {
		return nil, nil, fmt.Errorf("failed to check identity ban: %w", err)
	} else if banned {
		logger.Warnw("Banned identity presented a valid ID token", "identity", oidcIdentityKey(claims))
		return nil, nil, errIdentityBanned
	}

	if s.isWorkloadClaims(claims) {
		logger.Warnw("Workload token presented on user endpoint", "issuer", iss, "sub", sub, "email", email)
		return nil, nil, errWorkloadIdentity
	}

	// Fetch or auto-register user
	user, err := s.store.GetUser(ctx, sub)
	switch {
	case err == storage.ErrNotFound:
		user = &storage.User{
			ID:        sub,
			Issuer:    iss,
			Email:     email,
			Role:      "user",
			CreatedAt: time.Now(),
		}
		if err := s.store.SaveUser(ctx, user); err != nil {
			return nil, nil, fmt.Errorf("failed to register user: %w", err)
		}
		logger.Infow("Auto-registered new OIDC user", "id", sub, "issuer", iss, "email", email)
	case err != nil:
		return nil, nil, fmt.Errorf("failed to get user: %w", err)
	case user.Issuer == "":
		// Row from before issuers were recorded: adopt this one.
		user.Issuer = iss
		if err := s.store.SaveUser(ctx, user); err != nil {
			return nil, nil, fmt.Errorf("failed to record user issuer: %w", err)
		}
	case user.Issuer != iss:
		// Users are keyed on the subject alone; two issuers handing out the
		// same subject would otherwise share one account and its nodes.
		logger.Warnw("ID token subject collides with a user from another issuer", "sub", sub, "issuer", iss, "user_issuer", user.Issuer)
		return nil, nil, errors.New("subject is registered under a different issuer")
	}

	return user, claims, nil
}

// verifiedEmail returns the email claim unless the issuer marked it
// unverified. Absent email_verified is kept (many issuers never emit it and
// several emit no email at all); an explicit false is not an identity.
func verifiedEmail(claims jwt.MapClaims) string {
	if v, ok := claims["email_verified"].(bool); ok && !v {
		return ""
	}
	email, _ := claims["email"].(string)
	return email
}

// requireUser authenticates the caller for a user- or admin-facing route and
// writes the failure itself. Internal failures are logged, not echoed: the
// body says only whether the caller is unauthenticated or banned.
func (s *Server) requireUser(w http.ResponseWriter, r *http.Request) (*storage.User, bool) {
	user, _, ok := s.requireUserWithClaims(w, r)
	return user, ok
}

func (s *Server) requireUserWithClaims(w http.ResponseWriter, r *http.Request) (*storage.User, jwt.MapClaims, bool) {
	user, claims, err := s.authenticateUserWithClaims(r)
	if err == nil {
		return user, claims, true
	}
	if errors.Is(err, errIdentityBanned) {
		http.Error(w, "Forbidden: identity is banned", http.StatusForbidden)
		return nil, nil, false
	}
	if errors.Is(err, errWorkloadIdentity) {
		http.Error(w, "Forbidden: workload tokens are not permitted on user endpoints", http.StatusForbidden)
		return nil, nil, false
	}
	logger.Debugw("User authentication failed", "error", truncateForLog(err.Error(), maxLogErrLen))
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
	return nil, nil, false
}

func (s *Server) checkAdminAuth(w http.ResponseWriter, r *http.Request) bool {
	user, ok := s.requireUser(w, r)
	if !ok {
		return false
	}
	if user.Role != "admin" {
		http.Error(w, "Forbidden: Admin role required", http.StatusForbidden)
		return false
	}
	return true
}

// HandleAdminBootstrapTokens HTTP POST/GET `/admin/bootstrap-tokens`
func (s *Server) HandleAdminBootstrapTokens(w http.ResponseWriter, r *http.Request) {
	if !s.checkAdminAuth(w, r) {
		return
	}

	if r.Method == http.MethodGet {
		list, err := s.store.ListBootstrapTokens(r.Context())
		if err != nil {
			logger.Errorw("Failed to list bootstrap tokens", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		writeProtoJSON(w, &api.BootstrapTokenListResponse{Tokens: bootstrapTokenViews(list)})
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	req := &api.BootstrapTokenCreateRequest{}
	if !readProtoJSON(w, r, req) {
		return
	}

	if req.GetRole() == "" {
		// No silent default: the old one was router, the most privileged
		// role a token can carry.
		http.Error(w, "role is required (e.g. \"mesh:role:node\")", http.StatusBadRequest)
		return
	}
	if err := api.ValidateBootstrapTokenRole(req.GetRole()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.GetTtlHours() <= 0 {
		req.TtlHours = 24
	}
	if req.GetMaxUsages() <= 0 {
		req.MaxUsages = 1
	}

	randBytes := make([]byte, 16)
	if _, err := rand.Read(randBytes); err != nil {
		http.Error(w, "Internal keygen error", http.StatusInternalServerError)
		return
	}
	tokenVal := fmt.Sprintf("mesh-bt-%x", randBytes)
	tokenID := fmt.Sprintf("%x", sha256.Sum256([]byte(tokenVal)))

	tokenRecord := &storage.BootstrapToken{
		ID:                 tokenID,
		TokenHash:          tokenID,
		Role:               req.GetRole(),
		MaxUsages:          int(req.GetMaxUsages()),
		UsagesCount:        0,
		Description:        req.GetDescription(),
		CreatedAt:          time.Now(),
		ExpiresAt:          time.Now().Add(time.Duration(req.GetTtlHours()) * time.Hour),
		AutonomousRecovery: req.GetAutonomousRecovery(),
		Ephemeral:          req.GetEphemeral(),
	}

	if err := s.store.SaveBootstrapToken(r.Context(), tokenRecord); err != nil {
		logger.Errorw("Failed to save bootstrap token", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	writeProtoJSONStatus(w, http.StatusCreated, &api.BootstrapTokenCreateResponse{
		Id:         tokenRecord.ID,
		Token:      tokenVal,
		Role:       tokenRecord.Role,
		ExpireTime: timestamppb.New(tokenRecord.ExpiresAt),
	})
}

// HandleAdminBootstrapTokenAction HTTP DELETE `/admin/bootstrap-tokens/{id}`
// soft-revokes a token (see storage.BootstrapToken.RevokedAt): idempotent,
// and 404 only when the id names no token at all, per #368.
func (s *Server) HandleAdminBootstrapTokenAction(w http.ResponseWriter, r *http.Request) {
	if !s.checkAdminAuth(w, r) {
		return
	}

	if r.Method != http.MethodDelete {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	id := strings.TrimPrefix(r.URL.Path, "/admin/bootstrap-tokens/")
	if id == "" || strings.Contains(id, "/") {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	ctx := r.Context()
	if _, err := s.store.GetBootstrapToken(ctx, id); err == storage.ErrNotFound {
		http.Error(w, "Bootstrap token not found", http.StatusNotFound)
		return
	} else if err != nil {
		logger.Errorw("Failed to look up bootstrap token", "token_id", id, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if err := s.store.RevokeBootstrapToken(ctx, id); err != nil {
		logger.Errorw("Failed to revoke bootstrap token", "token_id", id, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// HandleAdminEnrollments HTTP GET `/admin/enrollments`
func (s *Server) HandleAdminEnrollments(w http.ResponseWriter, r *http.Request) {
	if !s.checkAdminAuth(w, r) {
		return
	}

	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	list, err := s.store.ListEnrollmentRequests(r.Context())
	if err != nil {
		logger.Errorw("Failed to list enrollment requests", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	writeProtoJSON(w, &api.EnrollmentRequestListResponse{Requests: enrollmentRequestViews(list)})
}

// HandleAdminEnrollmentAction HTTP POST `/admin/enrollments/{id}/approve` or `/admin/enrollments/{id}/reject`
func (s *Server) HandleAdminEnrollmentAction(w http.ResponseWriter, r *http.Request) {
	if !s.checkAdminAuth(w, r) {
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/admin/enrollments/")
	parts := strings.Split(path, "/")
	if len(parts) != 2 {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	id := parts[0]
	action := parts[1]

	ctx := r.Context()
	enrollReq, err := s.store.GetEnrollmentRequestByID(ctx, id)
	if err == storage.ErrNotFound {
		http.Error(w, "Enrollment request not found", http.StatusNotFound)
		return
	} else if err != nil {
		logger.Errorw("Failed to query enrollment request", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if enrollReq.Status != api.EnrollmentStatus_ENROLLMENT_STATUS_PENDING {
		http.Error(w, "Enrollment request is already resolved", http.StatusConflict)
		return
	}

	adminIdentity := "admin"

	if action == "reject" {
		err = s.store.ResolveEnrollmentRequest(ctx, id, api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED, nil, adminIdentity)
		if errors.Is(err, storage.ErrEnrollmentAlreadyResolved) {
			http.Error(w, "Enrollment request is already resolved", http.StatusConflict)
			return
		}
		if err != nil {
			logger.Errorw("Failed to reject enrollment", "peer_id", enrollReq.PeerID, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Enrollment rejected"))
		return
	}

	if action == "approve" {
		tokenRecord, err := s.store.GetBootstrapToken(ctx, enrollReq.TokenID)
		if err != nil {
			logger.Errorw("Failed to retrieve token for request", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		// The token was checked when the request was queued; it may have been
		// revoked, expired or run out since, and its owner may have been
		// banned. Approval is where it is spent, so it is re-checked here.
		switch {
		case tokenRecord.IsRevoked():
			http.Error(w, "Bootstrap token has been revoked since this request was queued", http.StatusGone)
			return
		case time.Now().After(tokenRecord.ExpiresAt):
			http.Error(w, "Bootstrap token has expired since this request was queued", http.StatusGone)
			return
		case tokenRecord.UsagesCount >= tokenRecord.MaxUsages:
			http.Error(w, "Bootstrap token has no usages left", http.StatusGone)
			return
		}
		if banned, err := s.tokenOwnerBanned(ctx, tokenRecord); err != nil {
			logger.Errorw("Failed to check token owner ban", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		} else if banned {
			http.Error(w, "Bootstrap token owner is banned", http.StatusForbidden)
			return
		}

		pID, err := peer.Decode(enrollReq.PeerID)
		if err != nil {
			http.Error(w, "Invalid Peer ID stored in request", http.StatusInternalServerError)
			return
		}
		canonical := pID.String()

		enrollPubKey, err := crypto.UnmarshalPublicKey(enrollReq.PublicKey)
		if err != nil {
			logger.Errorf("Corrupted public key stored for enrollment %s: %v", canonical, err)
			http.Error(w, "Invalid public key stored in request", http.StatusInternalServerError)
			return
		}
		if err := fipsp2p.ValidatePublicKey(enrollPubKey, s.fipsActive()); err != nil {
			logger.Warnw("Refused to approve enrollment with non-FIPS public key", "peer_id", canonical, "error", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// Advisory fail-closed ban check before minting; ApproveEnrollmentRequest
		// enforces the authoritative check inside the transaction.
		if banned, err := s.store.IsNodeBanned(ctx, canonical); err != nil {
			logger.Errorf("Failed to check node ban for %s: %v", canonical, err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		} else if banned {
			logger.Warnw("Refused to approve queued enrollment for banned peer", "peer_id", canonical, "request_id", id)
			http.Error(w, "peer is banned; unban it first or reject the request", http.StatusConflict)
			return
		}

		privKey, _, err := s.store.GetCurrentKey(ctx)
		if err != nil {
			logger.Errorw("Failed to retrieve signing key", "peer_id", canonical, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		policyRoles, _, err := s.store.GetMeshPolicy(ctx)
		if err != nil && err != storage.ErrNotFound {
			logger.Errorw("Failed to retrieve mesh policy", "peer_id", canonical, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		// Approval attests that this identity may join, but the labels came
		// from the node and nothing makes an admin read them before clicking
		// approve. Bound them by the role's grant like the other two
		// enrollment paths, so all three agree on what a node may claim.
		if err := api.LabelPatternsAllow(allowedLabelPatterns([]string{tokenRecord.Role}, policyRoles), enrollReq.Labels); err != nil {
			logger.Warnw("Refused to approve enrollment declaring an ungranted label",
				"peer_id", canonical, "role", tokenRecord.Role, "error", err)
			http.Error(w, "Label not permitted: "+err.Error(), http.StatusForbidden)
			return
		}

		tNow := time.Now()
		biscuitBytes, err := identity.MintBootstrapBiscuitToken(privKey, pID, tokenRecord.Role, tNow.Add(s.config.BiscuitTTL), s.mintRoles(ctx, policyRoles, []string{tokenRecord.Role}, enrollReq.Labels), enrollReq.Labels)
		if err != nil {
			logger.Errorw("Failed to mint bootstrap biscuit", "peer_id", canonical, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		nodeRecord := &storage.EnrolledNode{
			PeerID:             canonical,
			PublicKey:          enrollReq.PublicKey,
			Biscuit:            biscuitBytes,
			Role:               tokenRecord.Role,
			OwnerID:            tokenRecord.OwnerID,
			EnrollmentType:     "BOOTSTRAP",
			Labels:             enrollReq.Labels,
			EnrolledAt:         tNow,
			ExpiresAt:          time.Time{},
			AutonomousRecovery: tokenRecord.AutonomousRecovery,
			Ephemeral:          tokenRecord.Ephemeral,
		}
		// Atomically resolve the pending request, verify the peer is not
		// banned, spend one bootstrap token usage, and upsert nodes in one
		// transaction so concurrent approve/approve and approve/reject races
		// cannot double-spend usages, diverge biscuits, or admit rejected peers.
		err = s.store.ApproveEnrollmentRequest(ctx, id, tokenRecord.ID, tNow, nodeRecord, adminIdentity)
		if errors.Is(err, storage.ErrNotFound) {
			http.Error(w, "Enrollment request not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, storage.ErrEnrollmentAlreadyResolved) {
			http.Error(w, "Enrollment request is already resolved", http.StatusConflict)
			return
		}
		if errors.Is(err, storage.ErrNodeBanned) {
			logger.Warnw("Refused to approve queued enrollment for banned peer", "peer_id", canonical, "request_id", id)
			http.Error(w, "peer is banned; unban it first or reject the request", http.StatusConflict)
			return
		}
		if errors.Is(err, storage.ErrBootstrapTokenUnusable) {
			http.Error(w, "Bootstrap token expired, revoked or exhausted", http.StatusGone)
			return
		}
		if err != nil {
			logger.Errorw("Failed to approve enrollment request in DB", "peer_id", canonical, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Enrollment approved"))
		return
	}

	http.Error(w, "Invalid action", http.StatusBadRequest)
}

// HandleAdminNodeAction HTTP POST `/admin/nodes/{peer_id}/autonomous-recovery`
// with body {"enabled": bool} toggles storage.EnrolledNode.AutonomousRecovery
// for one enrolled node. This is the per-node counterpart of the flag on a
// bootstrap token, for a node that is already enrolled.
func (s *Server) HandleAdminNodeAction(w http.ResponseWriter, r *http.Request) {
	if !s.checkAdminAuth(w, r) {
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/admin/nodes/"), "/")
	if len(parts) != 2 {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	pID, err := peer.Decode(parts[0])
	if err != nil {
		http.Error(w, "Invalid Peer ID", http.StatusBadRequest)
		return
	}
	canonical := pID.String()

	switch parts[1] {
	case adminNodeActionUnban:
		// The inverse of /admin/revoke: lifts the device-key ban and the
		// identity ban together, so the human behind the node can enroll
		// again. Until this existed an identity ban was permanent short of
		// editing the database.
		node, err := s.store.GetNode(r.Context(), canonical)
		if err == storage.ErrNotFound {
			http.Error(w, "Node not found", http.StatusNotFound)
			return
		} else if err != nil {
			logger.Errorw("Failed to retrieve node", "peer_id", canonical, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		if err := SetNodeBan(r.Context(), s.store, node, false); err != nil {
			logger.Errorw("Failed to unban node", "peer_id", canonical, "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		s.clearBannedNodeRevocationID(node.PeerID)
		logger.Infow("Node and identity unbanned", "peer_id", canonical)
		w.WriteHeader(http.StatusNoContent)
		return
	case adminNodeActionAutonomousRecovery:
	default:
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	var req struct {
		Enabled *bool `json:"enabled"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	defer func() { _ = r.Body.Close() }()
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "Invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.Enabled == nil {
		http.Error(w, "Invalid JSON body: enabled field is required", http.StatusBadRequest)
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		http.Error(w, "Invalid JSON body: unexpected trailing data", http.StatusBadRequest)
		return
	}

	err = s.store.SetNodeAutonomousRecovery(r.Context(), canonical, *req.Enabled)
	if err == storage.ErrNotFound {
		http.Error(w, "Node not found", http.StatusNotFound)
		return
	} else if err != nil {
		logger.Errorw("Failed to set autonomous recovery for node", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	logger.Infow("Autonomous recovery toggled", "peer_id", canonical, "enabled", *req.Enabled)
	w.WriteHeader(http.StatusNoContent)
}

// HandleAdminRevoke HTTP POST `/admin/revoke`
func (s *Server) HandleAdminRevoke(w http.ResponseWriter, r *http.Request) {
	if !s.checkAdminAuth(w, r) {
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ctx := r.Context()
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read body", http.StatusBadRequest)
		return
	}

	var req api.TokenRevokeRequest
	isJSON := strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "application/json")
	if isJSON {
		if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(body, &req); err != nil {
			http.Error(w, "Invalid request format", http.StatusBadRequest)
			return
		}
	} else if err := proto.Unmarshal(body, &req); err != nil {
		if jsonErr := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(body, &req); jsonErr != nil {
			http.Error(w, "Invalid request format", http.StatusBadRequest)
			return
		}
		isJSON = true
	}

	if req.PeerId == "" {
		http.Error(w, "peer_id is required", http.StatusBadRequest)
		return
	}

	pID, err := peer.Decode(req.PeerId)
	if err != nil {
		http.Error(w, "Invalid Peer ID", http.StatusBadRequest)
		return
	}
	canonical := pID.String()

	// Retrieve the node from storage to verify it exists
	node, err := s.store.GetNode(ctx, canonical)
	if err == storage.ErrNotFound {
		http.Error(w, "Node not found", http.StatusNotFound)
		return
	} else if err != nil {
		logger.Errorw("Failed to retrieve node record for revocation", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if err := s.banNode(ctx, node); err != nil {
		logger.Errorw("Failed to ban/revoke node", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if err := s.getMeshAdapter().PublishEvent(ctx, api.MeshEvent_BANNED, node.PeerID, nil); err != nil {
		logger.Warnw("Failed to publish BANNED event for node to mesh", "peer_id", node.PeerID, "error", err)
	}

	resp := &api.TokenRevokeResponse{
		Success: true,
	}
	if isJSON {
		writeProtoJSON(w, resp)
		return
	}
	respData, err := proto.Marshal(resp)
	if err != nil {
		http.Error(w, "Failed to serialize response", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respData)
}

// errBootstrapRoleMismatch guards remintApprovedBootstrapBiscuit's role
// check: the bootstrap token presented at /enroll must match the role the
// peer was actually admitted under, or a stale or reused token could re-mint
// a biscuit for a role the node's enrollment record never granted it.
var errBootstrapRoleMismatch = errors.New("bootstrap token role does not match enrolled node role")

// remintApprovedBootstrapBiscuit re-mints and persists a fresh biscuit for an
// already-approved bootstrap enrollment request, sourcing role and labels
// from the enrolled node record - never from the request or the bootstrap
// token - since that record is what both approval paths wrote before ever
// returning this enrollment request as APPROVED.
//
// This runs unconditionally on every hit of the existing-request branch, not
// behind a "has the stored token aged past BiscuitTTL" check: that heuristic
// missed a router that refreshed (B1->B2 in the node record) and then
// restarted inside the TTL - it would get stale B1 back from this request and
// still 401 on every future /refresh - and it missed a biscuit that is still
// within its TTL but was signed by a key retired past its rotation grace
// period. Always re-minting here sidesteps all three by construction. It is
// safe to do unconditionally because the only caller, HandleEnroll's
// existing-request branch, already sits behind a fresh proof-of-possession
// signature and a currently-valid, non-exhausted bootstrap token - an
// operator-controlled lever. HandleEnrollStatus (a GET status poll) must
// never call this: it has no equivalent gate, only a signature check, so
// minting there would hand any peer a forever-renewable credential.
func (s *Server) remintApprovedBootstrapBiscuit(ctx context.Context, existingReq *storage.EnrollmentRequest, tokenRecord *storage.BootstrapToken) ([]byte, *time.Time, error) {
	pID, err := peer.Decode(existingReq.PeerID)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid stored peer id %q: %w", existingReq.PeerID, err)
	}

	// Look up by pID.String() (canonical), not the raw existingReq.PeerID,
	// matching every other GetNode call site (e.g. HandleRefresh) - the two
	// need not be byte-identical strings for the same peer.
	nodeRecord, err := s.store.GetNode(ctx, pID.String())
	if err != nil {
		return nil, nil, fmt.Errorf("failed to retrieve enrolled node %s: %w", pID, err)
	}

	if tokenRecord.Role != nodeRecord.Role {
		return nil, nil, fmt.Errorf("%w: token role %q, node role %q", errBootstrapRoleMismatch, tokenRecord.Role, nodeRecord.Role)
	}
	if err := nodeRecord.CheckAdmission(time.Now()); err != nil {
		return nil, nil, err
	}

	// Re-minting consumes a use of the bootstrap token, the same as the
	// original enrollment did - it is the operator's lever on how many times
	// this can happen, per #367/#368. Spent before minting: an exhausted,
	// expired or revoked token re-mints nothing.
	if err := s.store.ConsumeBootstrapTokenUsage(ctx, tokenRecord.ID, time.Now()); err != nil {
		return nil, nil, fmt.Errorf("bootstrap token cannot re-mint for %s: %w", pID, err)
	}

	privKey, _, err := s.store.GetCurrentKey(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to retrieve signing key: %w", err)
	}

	policyRoles, _, err := s.store.GetMeshPolicy(ctx)
	if err != nil && err != storage.ErrNotFound {
		return nil, nil, fmt.Errorf("failed to retrieve mesh policy: %w", err)
	}

	biscuitExpiry := time.Now().Add(s.config.BiscuitTTL)
	allowedLabels := filterAllowedLabels(allowedLabelPatterns(s.nodeRoles(ctx, nodeRecord), policyRoles), nodeRecord.Labels)
	biscuitBytes, err := identity.MintBootstrapBiscuitToken(privKey, pID, nodeRecord.Role, biscuitExpiry, s.mintRoles(ctx, policyRoles, []string{nodeRecord.Role}, allowedLabels), allowedLabels)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to mint refreshed bootstrap biscuit: %w", err)
	}

	if err := s.store.UpdateEnrollmentRequest(ctx, existingReq.ID, api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED, biscuitBytes, existingReq.ResolvedBy); err != nil {
		return nil, nil, fmt.Errorf("failed to persist refreshed enrollment request: %w", err)
	}

	// Keep the node record's biscuit in lockstep: /refresh's reuse-detection
	// compares a presented biscuit against exactly this field.
	nodeRecord.Biscuit = biscuitBytes
	nodeRecord.EnrolledAt = time.Now()
	if err := s.store.EnrollNode(ctx, nodeRecord); err != nil {
		return nil, nil, fmt.Errorf("failed to persist refreshed node record: %w", err)
	}

	resolvedAt := time.Now()
	return biscuitBytes, &resolvedAt, nil
}

// tokenOwnerBanned reports whether the identity that minted a bootstrap
// token has since been banned. Admin-minted tokens have no owner.
func (s *Server) tokenOwnerBanned(ctx context.Context, tok *storage.BootstrapToken) (bool, error) {
	if tok.OwnerID == "" {
		return false, nil
	}
	owner, err := s.store.GetUser(ctx, tok.OwnerID)
	if err == storage.ErrNotFound {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return s.store.IsIdentityBanned(ctx, owner.IdentityKey())
}

func (s *Server) buildApprovedBootstrapEnrollResponse(ctx context.Context, biscuitToken []byte, resolvedAt *time.Time) (*api.BootstrapEnrollResponse, error) {
	_, pubKey, err := s.store.GetCurrentKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve signing key: %w", err)
	}

	activeRouters, err := s.store.GetActiveRouters(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve active routers: %w", err)
	}
	routerAddrs := routerAddresses(activeRouters)

	expiration := time.Now().Add(s.config.BiscuitTTL)
	if resolvedAt != nil {
		expiration = resolvedAt.Add(s.config.BiscuitTTL)
	}

	return &api.BootstrapEnrollResponse{
		Status:                api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED,
		BiscuitToken:          biscuitToken,
		ControlPlanePublicKey: pubKey,
		RouterAddresses:       routerAddrs,
		ExpireTime:            timestamppb.New(expiration),
	}, nil
}

func (s *Server) HandleUserStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	user, ok := s.requireUser(w, r)
	if !ok {
		return
	}

	ctx := r.Context()
	isAdmin := user.Role == "admin"

	// A banned node is out of the mesh and only an administrator can restore
	// it, so only the administrators' list carries banned rows: a user's
	// list would otherwise keep every node they ever revoked, forever.
	filter := storage.NodeFilter{States: statusNodeStates, Now: time.Now()}
	if !isAdmin {
		filter.States = []storage.NodeState{storage.NodeAdmitted}
		filter.OwnerID = &user.ID
	}
	allNodes, err := s.store.ListNodes(ctx, filter)
	if err != nil {
		logger.Errorw("Failed to list nodes", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	nodes := make([]*api.EnrolledNode, 0, len(allNodes))
	for i := range allNodes {
		nodes = append(nodes, enrolledNodeView(&allNodes[i], isAdmin))
	}

	allTokens, err := s.store.ListBootstrapTokens(ctx)
	if err != nil {
		logger.Errorw("Failed to list bootstrap tokens", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	tokens := []*api.BootstrapToken{}
	for i := range allTokens {
		if isAdmin || allTokens[i].OwnerID == user.ID {
			tokens = append(tokens, bootstrapTokenView(&allTokens[i]))
		}
	}

	resp := &api.UserStatusResponse{
		User:            userView(user),
		EnrolledNodes:   nodes,
		BootstrapTokens: tokens,
	}

	// The mesh policy and the router fleet describe the whole mesh, not the
	// caller's nodes; they are admin material.
	if isAdmin {
		routers, err := s.store.GetActiveRouters(ctx)
		if err != nil {
			logger.Errorw("Failed to get active routers", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		resp.ActiveRouters = routerLeaseViews(routers)

		policy, err := s.loadPolicyConfig(ctx)
		if err != nil {
			logger.Errorw("Failed to list policy", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		resp.Policy = policy
	}

	writeProtoJSON(w, resp)
}

// loadPolicyConfig reads the stored mesh policy as the message POST /policies
// accepts; an empty store yields an empty policy.
func (s *Server) loadPolicyConfig(ctx context.Context) (*api.PolicyConfig, error) {
	roles, bindings, err := s.store.GetMeshPolicy(ctx)
	if err != nil && err != storage.ErrNotFound {
		return nil, err
	}
	egress, err := s.store.GetEgressDestinations(ctx)
	if err != nil && err != storage.ErrNotFound {
		return nil, err
	}
	attestedClaims, err := s.store.GetAttestedClaims(ctx)
	if err != nil && err != storage.ErrNotFound {
		return nil, err
	}
	gatewayPolicy, err := s.store.GetGatewayPolicy(ctx)
	if err != nil && err != storage.ErrNotFound {
		return nil, err
	}
	return &api.PolicyConfig{
		Roles:          roles,
		Bindings:       bindings,
		Egress:         egress,
		AttestedClaims: attestedClaims,
		GatewayPolicy:  gatewayPolicy,
	}, nil
}

// extractPolicyClaims extracts verified JWT claim values for the union of
// PolicyConfig.attested_claims and all PolicyBinding.claims keys.
func (s *Server) extractPolicyClaims(ctx context.Context, rawClaims jwt.MapClaims, bindings []*api.PolicyBinding, subject string) (map[string][]string, error) {
	if len(rawClaims) == 0 {
		return nil, nil
	}
	attestedPaths, err := s.store.GetAttestedClaims(ctx)
	if err != nil && err != storage.ErrNotFound {
		return nil, err
	}
	claimPaths, err := api.CollectPolicyClaimPaths(bindings, attestedPaths)
	if err != nil {
		logger.Warnw("Policy claim paths invalid; omitting attested claims", "subject", subject, "error", err)
		return nil, nil
	}
	extracted, warnings := api.ExtractVerifiedClaims(rawClaims, claimPaths)
	for _, warn := range warnings {
		logger.Warnw("OIDC claim extraction warning", "subject", subject, "warning", warn)
	}
	return extracted, nil
}

// Ceilings on what a non-admin may mint for itself: a token is a standing
// invitation into the mesh, and these bound how long and how wide one
// user's invitation can be.
const (
	userTokenMaxTTLHours = 7 * 24
	userTokenMaxUsages   = 10
)

func (s *Server) HandleUserBootstrapTokens(w http.ResponseWriter, r *http.Request) {
	user, claims, ok := s.requireUserWithClaims(w, r)
	if !ok {
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// AutonomousRecovery is admin-only here: it decides whether a lost device
	// can rejoin the mesh on its own.
	req := &api.BootstrapTokenCreateRequest{}
	if !readProtoJSON(w, r, req) {
		return
	}

	if req.GetRole() == "" {
		req.Role = api.RoleNode
	}

	if err := api.ValidateBootstrapTokenRole(req.GetRole()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if user.Role != "admin" && req.GetRole() != api.RoleNode {
		http.Error(w, "Forbidden: Standard users can only generate tokens for node role", http.StatusForbidden)
		return
	}
	if user.Role != "admin" && req.GetAutonomousRecovery() {
		http.Error(w, "Forbidden: only admins can issue tokens with autonomous_recovery", http.StatusForbidden)
		return
	}
	if user.Role != "admin" {
		// Enforce the same policy binding gate as HandleRegister so an OIDC
		// identity that is not bound to mesh:role:node cannot bypass policy
		// bindings by minting a bootstrap token and enrolling via /enroll.
		_, bindings, err := s.store.GetMeshPolicy(r.Context())
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			logger.Errorf("Failed to load policy for bootstrap token request: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		resolvedRoles := resolveRoles("", claims, bindings)
		if !slices.Contains(resolvedRoles, req.GetRole()) {
			logger.Warnw("Rejected bootstrap token request for a role not bound to the identity",
				"requested_role", req.GetRole(), "identity", oidcIdentityKey(claims), "resolved_roles", resolvedRoles)
			http.Error(w, fmt.Sprintf("requested role %q is not bound to this identity; bind it in mesh policy (to mesh:system:authenticated to open enrollment to every authenticated identity)", req.GetRole()), http.StatusForbidden)
			return
		}
	}

	ownerID, status, err := s.resolveTokenOwner(r.Context(), user, req.GetOwnerId())
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}

	if req.GetTtlHours() <= 0 {
		req.TtlHours = 24
	}
	if req.GetMaxUsages() <= 0 {
		req.MaxUsages = 1
	}
	if user.Role != "admin" {
		if req.GetTtlHours() > userTokenMaxTTLHours {
			http.Error(w, fmt.Sprintf("ttl_hours may not exceed %d for non-admin users", userTokenMaxTTLHours), http.StatusBadRequest)
			return
		}
		if req.GetMaxUsages() > userTokenMaxUsages {
			http.Error(w, fmt.Sprintf("max_usages may not exceed %d for non-admin users", userTokenMaxUsages), http.StatusBadRequest)
			return
		}
	}

	randBytes := make([]byte, 16)
	if _, err := rand.Read(randBytes); err != nil {
		http.Error(w, "Internal keygen error", http.StatusInternalServerError)
		return
	}
	tokenVal := fmt.Sprintf("mesh-bt-%x", randBytes)
	tokenID := fmt.Sprintf("%x", sha256.Sum256([]byte(tokenVal)))

	tokenRecord := &storage.BootstrapToken{
		ID:                 tokenID,
		TokenHash:          tokenID,
		Role:               req.GetRole(),
		OwnerID:            ownerID,
		MaxUsages:          int(req.GetMaxUsages()),
		UsagesCount:        0,
		Description:        req.GetDescription(),
		CreatedAt:          time.Now(),
		ExpiresAt:          time.Now().Add(time.Duration(req.GetTtlHours()) * time.Hour),
		AutonomousRecovery: req.GetAutonomousRecovery(),
		Ephemeral:          req.GetEphemeral(),
	}

	if err := s.store.SaveBootstrapToken(r.Context(), tokenRecord); err != nil {
		logger.Errorw("Failed to save bootstrap token", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	writeProtoJSONStatus(w, http.StatusCreated, &api.BootstrapTokenCreateResponse{
		Id:         tokenRecord.ID,
		Token:      tokenVal,
		Role:       tokenRecord.Role,
		OwnerId:    tokenRecord.OwnerID,
		ExpireTime: timestamppb.New(tokenRecord.ExpiresAt),
	})
}

// resolveTokenOwner determines which user a bootstrap token is issued on behalf of.
// The owner defaults to the caller, or to none for the root admin; only admins may
// override it, and only with a user that already exists.
func (s *Server) resolveTokenOwner(ctx context.Context, caller *storage.User, requested string) (string, int, error) {
	requested = strings.TrimSpace(requested)
	if requested == "" || requested == caller.ID {
		if caller.ID == rootAdminID && caller.Issuer == "" {
			return "", 0, nil
		}
		return caller.ID, 0, nil
	}
	if caller.Role != "admin" {
		return "", http.StatusForbidden, errors.New("forbidden: only admins may issue tokens on behalf of another user")
	}
	if _, err := s.store.GetUser(ctx, requested); err != nil {
		if err == storage.ErrNotFound {
			return "", http.StatusBadRequest, fmt.Errorf("unknown owner_id %q: the user must have logged in at least once", requested)
		}
		return "", http.StatusInternalServerError, errors.New("failed to look up owner")
	}
	return requested, 0, nil
}

func (s *Server) HandleUserRevoke(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireUser(w, r)
	if !ok {
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	peerID := r.URL.Query().Get("id")
	if peerID == "" {
		http.Error(w, "Missing id parameter", http.StatusBadRequest)
		return
	}

	pID, err := peer.Decode(peerID)
	if err != nil {
		http.Error(w, "Invalid Peer ID", http.StatusBadRequest)
		return
	}
	canonical := pID.String()

	ctx := r.Context()
	node, err := s.store.GetNode(ctx, canonical)
	if err == storage.ErrNotFound {
		http.Error(w, "Node not found", http.StatusNotFound)
		return
	}
	if err != nil {
		logger.Errorw("Failed to check node owner", "peer_id", canonical, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if node.OwnerID != user.ID && user.Role != "admin" {
		http.Error(w, "Forbidden: You do not own this node", http.StatusForbidden)
		return
	}

	// Revoking one's own device bans only that device key so a user (or OIDC
	// admin) revoking a lost laptop does not ban their own OIDC identity and
	// lock themselves out of the console and their other devices. An admin
	// revoking another user's node bans both the device and the identity.
	var banErr error
	if node.OwnerID == user.ID {
		banErr = s.banNodeDevice(ctx, node)
	} else {
		banErr = s.banNode(ctx, node)
	}
	if banErr != nil {
		logger.Errorw("Failed to revoke node", "peer_id", canonical, "error", banErr)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if err := s.getMeshAdapter().PublishEvent(ctx, api.MeshEvent_BANNED, node.PeerID, nil); err != nil {
		logger.Warnw("Failed to publish BANNED event for node to mesh", "peer_id", node.PeerID, "error", err)
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("Node revoked successfully"))
}

// oidcIdentityKey names an enrolled OIDC identity independently of any
// keypair: issuer and subject, the pair the issuer promises stable. Empty
// when there is no subject (e.g. bootstrap enrollments).
func oidcIdentityKey(claims jwt.MapClaims) string {
	if claims == nil {
		return ""
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return ""
	}
	iss, _ := claims["iss"].(string)
	return iss + "|" + sub
}

// banNodeDevice bans only the device peer ID (leaving any enrolled OIDC
// identity unbanned), updates the revocation cache, and drops catalog state.
func (s *Server) banNodeDevice(ctx context.Context, node *storage.EnrolledNode) error {
	if err := s.store.SetNodeBanned(ctx, node.PeerID, true); err != nil {
		return err
	}
	s.cacheBannedNodeRevocationID(node.PeerID, node.Biscuit)
	s.dropCatalogEntry(node.PeerID)
	return nil
}

// banNode bans the device key and, when the record carries OIDC claims, the
// enrolled identity behind it, so the ban survives keypair regeneration.
func (s *Server) banNode(ctx context.Context, node *storage.EnrolledNode) error {
	if err := SetNodeBan(ctx, s.store, node, true); err != nil {
		return err
	}
	s.cacheBannedNodeRevocationID(node.PeerID, node.Biscuit)
	s.dropCatalogEntry(node.PeerID)
	return nil
}

const (
	maxLogPeerIDLen = 64
	maxLogErrLen    = 256
)

func truncateForLog(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	n := maxLen
	for n > 0 && (s[n]&0xC0) == 0x80 {
		n--
	}
	return fmt.Sprintf("%s...(truncated %d bytes)", s[:n], len(s)-n)
}

// SetNodeBan bans or unbans a node and, when its record carries OIDC claims,
// the identity behind it. The one place both halves are toggled together,
// for the HTTP handlers and the CLI alike: a ban that names only the peer id
// is shed with a new keypair, and an unban that lifts only the peer id leaves
// the human locked out of /register.
func SetNodeBan(ctx context.Context, store storage.Store, node *storage.EnrolledNode, banned bool) error {
	var identity string
	if node.ClaimsJSON != "" {
		var claims jwt.MapClaims
		if err := json.Unmarshal([]byte(node.ClaimsJSON), &claims); err != nil {
			return fmt.Errorf("stored claims for %s are unreadable: %w", node.PeerID, err)
		}
		identity = oidcIdentityKey(claims)
		if identity == "" {
			// /register refuses a token without a subject, so this is a record
			// from before that check. The device ban must still land.
			logger.Warnw("Enrollment record carries claims without a subject; banning the device only", "peer_id", node.PeerID)
		}
	}
	return store.SetNodeAndIdentityBanned(ctx, node.PeerID, identity, banned)
}

// allowedLabelPatterns collects the label grants of every role an identity
// resolves to. A role that names none contributes none, so an identity with no
// grant anywhere may declare no labels at all.
func allowedLabelPatterns(roles []string, policyRoles []*api.PolicyRole) []string {
	wanted := make(map[string]bool, len(roles))
	for _, r := range roles {
		wanted[r] = true
	}
	var patterns []string
	for _, pr := range policyRoles {
		if pr != nil && wanted[pr.Name] {
			patterns = append(patterns, pr.AllowedLabels...)
		}
	}
	return patterns
}

// filterAllowedLabels returns the subset of labels that are still permitted by
// patterns. On /refresh, labels declared at enrollment time whose grant has
// since been removed from the policy are dropped from the re-minted Biscuit.
// labelsStillAllowed is filterAllowedLabels for a credential refresh, where
// a label the policy no longer allows is dropped from the new credential
// rather than ending the session. Nobody asked for the drop, so it is
// logged: a router that loses the label a node's --router-selector names
// stops being chosen, and the operator who narrowed allowed_labels should
// see why.
func labelsStillAllowed(peerID string, patterns []string, labels map[string]string) map[string]string {
	kept := filterAllowedLabels(patterns, labels)
	for k, v := range labels {
		if kept[k] != v {
			logger.Warnw("Label no longer allowed by policy, dropped at refresh", "peer_id", peerID, "label", k+"="+v)
		}
	}
	return kept
}

func filterAllowedLabels(patterns []string, labels map[string]string) map[string]string {
	if len(labels) == 0 {
		return nil
	}
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		if api.LabelPatternsAllow(patterns, map[string]string{k: v}) == nil {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func resolveRoles(peerID string, claims jwt.MapClaims, bindings []*api.PolicyBinding) []string {
	if claims == nil {
		claims = make(jwt.MapClaims)
	}

	// Driven by the same claim->fact map that minting uses, so a claim added
	// there resolves bindings here too instead of being silently ignored.
	factValues := make(map[string][]string)
	for claim, fact := range api.OIDCClaimToFact() {
		factValues[fact] = append(factValues[fact], toStringSlice(claims[claim])...)
	}

	// Extract only the JWT claim paths referenced by bindings so PolicyBinding.claims
	// (including "iss") is enforced identically at mint time and in Datalog rules.
	bindingClaimPaths, err := api.CollectPolicyClaimPaths(bindings, nil)
	if err != nil {
		logger.Warnw("Failed to collect policy claim paths in resolveRoles", "peer_id", peerID, "error", err)
	}
	extractedClaims, claimWarnings := api.ExtractVerifiedClaims(claims, bindingClaimPaths)
	for _, w := range claimWarnings {
		logger.Warnw("Claim extraction warning in resolveRoles", "peer_id", peerID, "warning", w)
	}

	resolvedRoles := make(map[string]bool)
	for _, b := range bindings {
		if b == nil {
			continue
		}
		if !api.MatchBindingClaims(extractedClaims, b.Claims) {
			continue
		}
		for _, m := range b.Members {
			if m == api.SystemAuthenticated {
				resolvedRoles[b.Role] = true
				continue
			}
			parts := strings.SplitN(m, ":", 2)
			if len(parts) != 2 {
				continue
			}
			prefix, value := parts[0], parts[1]
			// node is the peer presenting the request, not an OIDC claim.
			if prefix == api.FactNode {
				if peerID == value {
					resolvedRoles[b.Role] = true
				}
				continue
			}
			if api.MatchBindingMemberValue(factValues[prefix], value) {
				resolvedRoles[b.Role] = true
			}
		}
	}

	var res []string
	for r := range resolvedRoles {
		res = append(res, r)
	}
	return res
}

func toStringSlice(val any) []string {
	if val == nil {
		return nil
	}
	switch v := val.(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []string:
		return v
	case []any:
		var res []string
		for _, item := range v {
			if str, ok := item.(string); ok && str != "" {
				res = append(res, str)
			}
		}
		return res
	}
	return nil
}

// maxIdentityFactBudget bounds the worst-case number of Datalog facts a policy
// config could let a single identity accumulate across all of its resolved
// roles. biscuit-go's authorizer defaults to rejecting worlds beyond ~1000
// facts (datalog.ErrWorldRunLimitMaxFacts); this stays safely under that limit
// so an admin gets a clear validation error instead of users hitting
// unexplained authorization failures later.
const maxIdentityFactBudget = 900

// ValidatePolicyConfig checks a mesh policy the way POST /policies does; any
// other writer of the policy (e.g. a seed file) must run it too.
func ValidatePolicyConfig(req *api.PolicyConfig) error {
	return validatePolicyConfig(req)
}

func validatePolicyConfig(req *api.PolicyConfig) error {
	roleNames := make(map[string]bool)
	factBudget := 0
	for _, r := range req.Roles {
		if r == nil {
			continue
		}
		if err := api.ValidateRoleName(r.Name); err != nil {
			return err
		}
		if roleNames[r.Name] {
			return fmt.Errorf("duplicate role name: %s", r.Name)
		}
		roleNames[r.Name] = true

		for _, svc := range r.AllowedServices {
			if err := api.ValidateServiceFormat(svc); err != nil {
				return fmt.Errorf("invalid allowed_service %q in role %s: %w", svc, r.Name, err)
			}
			if err := api.ValidateEgressServicePattern(svc); err != nil {
				return fmt.Errorf("in role %s: %w", r.Name, err)
			}
		}
		for _, target := range r.AllowedTargets {
			if err := api.ValidateTargetFormat(target); err != nil {
				return fmt.Errorf("invalid allowed_target %q in role %s: %w", target, r.Name, err)
			}
		}
		for _, label := range r.AllowedLabels {
			if err := api.ValidateLabelPattern(label); err != nil {
				return fmt.Errorf("in role %s: %w", r.Name, err)
			}
		}
		for _, svc := range r.AllowedPublish {
			if err := api.ValidateServiceFormat(svc); err != nil {
				return fmt.Errorf("invalid allowed_publish %q in role %s: %w", svc, r.Name, err)
			}
			if err := api.ValidateEgressServicePattern(svc); err != nil {
				return fmt.Errorf("invalid allowed_publish in role %s: %w", r.Name, err)
			}
		}
		if err := api.ValidateHTTPGrants(r.Http, r.AllowedServices); err != nil {
			return fmt.Errorf("in role %s: %w", r.Name, err)
		}
		if err := api.ValidateIngressGrants(r.AllowedIngress, r.Name); err != nil {
			return err
		}
		for _, dl := range r.CustomDatalog {
			trimmed := strings.TrimRight(strings.TrimSpace(dl), ";")
			if trimmed == "" {
				continue
			}
			if _, err := parser.FromStringRule(trimmed); err != nil {
				if _, err := parser.FromStringFact(trimmed); err != nil {
					return fmt.Errorf("invalid custom datalog %q in role %s: %w", dl, r.Name, err)
				}
			}
		}

		// Worst case for fact-count purposes assumes a single identity could be
		// granted every role (e.g. via overlapping group/claim bindings), so we
		// sum each role's contribution rather than relying on assumptions about
		// which roles are mutually exclusive for a given identity.
		factBudget += len(api.BuildServiceDatalogFacts(r.AllowedServices))
		factBudget += len(api.BuildPublishDatalogFacts(r.AllowedPublish))
		factBudget += len(api.BuildIngressDatalogFacts(r.AllowedIngress))
		if r.GetAllowIngressDocuments() {
			factBudget++
		}
		factBudget += len(api.BuildTargetDatalogFacts(r.AllowedTargets))
		factBudget += len(r.CustomDatalog)
		for _, g := range r.Http {
			factBudget += len(api.BuildHTTPGrantFacts(g))
		}
	}

	for _, b := range req.Bindings {
		if b == nil {
			continue
		}
		if strings.TrimSpace(b.Role) == "" {
			return fmt.Errorf("binding role cannot be empty")
		}
		if !roleNames[b.Role] {
			return fmt.Errorf("binding references undefined role: %s", b.Role)
		}
		if len(b.Members) == 0 {
			return fmt.Errorf("binding for role %q must specify at least one member", b.Role)
		}
		for _, member := range b.Members {
			if err := api.ValidateBindingMember(member, b.Role); err != nil {
				return err
			}
		}
		if err := api.ValidateBindingClaims(b.Claims, b.Role); err != nil {
			return err
		}
	}

	if err := api.ValidateAttestedClaims(req.AttestedClaims); err != nil {
		return err
	}
	allClaimPaths, err := api.CollectPolicyClaimPaths(req.Bindings, req.AttestedClaims)
	if err != nil {
		return err
	}
	factBudget += len(allClaimPaths) * api.MaxValuesPerClaim
	if factBudget > maxIdentityFactBudget {
		return fmt.Errorf("policy config would allow a single identity (via overlapping bindings and %d attested claims) to accumulate up to %d Datalog facts across all roles, exceeding the safe budget of %d; biscuit-go's authorizer rejects tokens/checks beyond ~1000 world facts, so requests would start failing at authorization time instead of at config validation. Reduce the number of roles, grants, custom_datalog entries, or attested claims", len(allClaimPaths), factBudget, maxIdentityFactBudget)
	}

	egressNames := make(map[string]bool, len(req.Egress))
	for _, d := range req.Egress {
		if d == nil {
			continue
		}
		if err := api.ValidateEgressDestination(d, roleNames); err != nil {
			return err
		}
		if egressNames[d.Name] {
			return fmt.Errorf("duplicate egress destination: %s", d.Name)
		}
		egressNames[d.Name] = true
	}
	if err := api.ValidateGatewayPolicy(req.GatewayPolicy); err != nil {
		return err
	}
	return nil
}
