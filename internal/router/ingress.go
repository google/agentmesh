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

package router

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/httpsig"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/p2plimits"
	"github.com/google/agentmesh/internal/tlsconfig"
	gostream "github.com/libp2p/go-libp2p-gostream"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"github.com/multiformats/go-multiaddr"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"google.golang.org/protobuf/proto"
)

const (
	ingressModeMetadata = "metadata"
	ingressModeDocument = "document"
	ingressModeUnknown  = "unknown"

	ingressOutcomeAllow           = "allow"
	ingressOutcomeDeny            = "deny"
	ingressOutcomeUnauthenticated = "unauthenticated"
	ingressOutcomeNotFound        = "not_found"
	ingressOutcomeRateLimited     = "rate_limited"
	ingressOutcomeBadGateway      = "bad_gateway"
	ingressOutcomeInvalid         = "invalid"
	ingressOutcomeUnavailable     = "unavailable"

	maxIngressCardBodyBytes = 1 << 20
	a2aAgentCardSubpath     = ".well-known/agent-card.json"
	ingressDialTimeout      = 10 * time.Second
)

var routerIngressRequestsTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "agentmesh_router_ingress_requests_total",
		Help: "External HTTP ingress requests handled by this router, by mode and outcome",
	},
	[]string{"mode", "outcome"},
)

func init() {
	for _, mode := range []string{api.IngressAuthModeStringEdge, api.IngressAuthModeStringPassthrough, ingressModeMetadata, ingressModeDocument, ingressModeUnknown} {
		for _, outcome := range []string{
			ingressOutcomeAllow,
			ingressOutcomeDeny,
			ingressOutcomeUnauthenticated,
			ingressOutcomeNotFound,
			ingressOutcomeRateLimited,
			ingressOutcomeBadGateway,
			ingressOutcomeInvalid,
			ingressOutcomeUnavailable,
		} {
			routerIngressRequestsTotal.WithLabelValues(mode, outcome)
		}
	}
}

// IngressAddr returns the bound TCP address of the standalone HTTP ingress
// listener when IngressAddr was configured, or nil when off or mounted on a
// shared port via IngressHandler.
func (r *Router) IngressAddr() net.Addr {
	if r == nil {
		return nil
	}
	return r.ingressAddr
}

func (r *Router) serveIngress(addr string) error {
	if r.config.Stratum == api.NetworkStratum_NETWORK_STRATUM_0_CORE {
		return errors.New("Stratum-0 core router forbids external HTTP ingress")
	}
	var reloader *tlsconfig.CertReloader
	if r.config.IngressTLSCertPath != "" {
		var err error
		reloader, err = tlsconfig.NewCertReloader(r.config.IngressTLSCertPath, r.config.IngressTLSKeyPath, tlsconfig.ReloaderOptions{
			OnReload: func(leaf *x509.Certificate) {
				logger.Infow("[Ingress] TLS certificate reloaded",
					"cert_path", r.config.IngressTLSCertPath,
					"subject", leaf.Subject.String(),
					"serial", leaf.SerialNumber.String(),
					"not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
			},
			OnError: func(err error) {
				logger.Warnw("[Ingress] TLS certificate not reloaded; keeping the certificate in use",
					"cert_path", r.config.IngressTLSCertPath,
					"key_path", r.config.IngressTLSKeyPath,
					"error", err)
			},
			OnWarn: func(msg string) {
				logger.Warnf("[Ingress] %s", msg)
			},
		})
		if err != nil {
			return fmt.Errorf("ingress TLS: %w", err)
		}
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	r.ingressServer = &http.Server{
		Handler:           r.IngressHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	r.ingressAddr = listener.Addr()
	if reloader != nil {
		tlsCfg, err := fipsmode.TLSConfigForMode(reloader.ServerTLSConfig(), r.fipsActive())
		if err != nil {
			_ = listener.Close()
			return fmt.Errorf("router ingress TLS config: %w", err)
		}
		r.ingressServer.TLSConfig = tlsCfg
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			reloader.Start(r.ctx)
		}()
		go func() {
			if err := r.ingressServer.ServeTLS(listener, "", ""); err != nil && err != http.ErrServerClosed {
				logger.Errorf("[Ingress] HTTPS server error: %v", err)
			}
		}()
		logger.Infof("Router HTTPS ingress listening on https://%s/ingress", r.ingressAddr)
		return nil
	}
	go func() {
		if err := r.ingressServer.Serve(listener); err != nil && err != http.ErrServerClosed {
			logger.Errorf("[Ingress] HTTP server error: %v", err)
		}
	}()
	logger.Infof("Router HTTP ingress listening on http://%s/ingress", r.ingressAddr)
	return nil
}

// IngressHandler returns the HTTP handler for /ingress/ and
// /ingress/.well-known/oauth-protected-resource, suitable either for a
// dedicated listener (--ingress-addr) or for single-port mounting in
// agentmesh-one.
func (r *Router) IngressHandler() http.Handler {
	if r.config.Stratum == api.NetworkStratum_NETWORK_STRATUM_0_CORE {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		deny := func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "external ingress is forbidden on Stratum-0 core routers", http.StatusForbidden)
		}
		mux.HandleFunc("/ingress", deny)
		mux.HandleFunc("/ingress/", deny)
		return mux
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			peerStr := addr
			if h, _, err := net.SplitHostPort(addr); err == nil {
				peerStr = h
			}
			pid, err := peer.Decode(peerStr)
			if err != nil {
				return nil, fmt.Errorf("invalid target peer %q: %w", peerStr, err)
			}
			if r.gated == nil {
				return nil, errors.New("router host is not initialized")
			}
			// The inbound request carries no deadline, so an unresponsive
			// provider or a hung stream negotiation would hold this
			// goroutine for as long as the client waits. The stream, once
			// open, outlives dialCtx.
			dialCtx, cancel := context.WithTimeout(ctx, ingressDialTimeout)
			defer cancel()
			conn, err := gostream.Dial(network.WithAllowLimitedConn(dialCtx, "ingress"), r.gated, pid, api.IngressProtocolID)
			if err != nil {
				return nil, err
			}
			return p2plimits.WrapResetOnClose(conn), nil
		},
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 5 * time.Minute,
	}
	r.ingressTransportsMu.Lock()
	r.ingressTransports = append(r.ingressTransports, transport)
	r.ingressTransportsMu.Unlock()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /ingress/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /ingress/.well-known/oauth-protected-resource", r.handleIngressProtectedResourceMetadata)
	mux.HandleFunc("/ingress/", func(w http.ResponseWriter, req *http.Request) {
		r.handleIngressRequest(w, req, transport)
	})
	return mux
}

func isUnspecifiedBindHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsUnspecified()
}

func (r *Router) singlePortWSPort() string {
	if r.Host == nil || r.Host.Network() == nil {
		return ""
	}
	for _, a := range r.Host.Network().ListenAddresses() {
		_, wsErr := a.ValueForProtocol(multiaddr.P_WS)
		_, wssErr := a.ValueForProtocol(multiaddr.P_WSS)
		if wsErr != nil && wssErr != nil {
			continue
		}
		if port, err := a.ValueForProtocol(multiaddr.P_TCP); err == nil {
			return port
		}
	}
	return ""
}

func (r *Router) singlePortScheme() string {
	if r.config.HTTPFallbackTLSConfig != nil {
		return "https"
	}
	return "http"
}

func (r *Router) leasedIngressURL() string {
	if r.config.Stratum == api.NetworkStratum_NETWORK_STRATUM_0_CORE {
		return ""
	}
	if configured := strings.TrimSuffix(strings.TrimSpace(r.config.IngressURL), "/"); configured != "" {
		return configured
	}
	if r.ingressAddr != nil {
		addrStr := r.ingressAddr.String()
		host, _, err := net.SplitHostPort(addrStr)
		if err == nil && !isUnspecifiedBindHost(host) {
			scheme := "http"
			if r.config.IngressTLSCertPath != "" {
				scheme = "https"
			}
			return scheme + "://" + addrStr + "/ingress"
		}
		return ""
	}
	if r.config.AdvertiseSinglePortIngress {
		host := strings.TrimSpace(r.config.SinglePortBindHost)
		if !isUnspecifiedBindHost(host) {
			if port := r.singlePortWSPort(); port != "" {
				return r.singlePortScheme() + "://" + net.JoinHostPort(host, port) + "/ingress"
			}
		}
	}
	return ""
}

// effectiveIngressBaseURL resolves the canonical external /ingress base URL
// from operator configuration or a non-unspecified bound listener, never from
// the untrusted HTTP Host header.
func (r *Router) effectiveIngressBaseURL() string {
	if leased := r.leasedIngressURL(); leased != "" {
		return leased
	}
	if pub := strings.TrimSuffix(strings.TrimSpace(r.config.PublicControlPlaneURL), "/"); pub != "" {
		return pub + "/ingress"
	}
	if r.config.AdvertiseSinglePortIngress {
		if port := r.singlePortWSPort(); port != "" {
			return r.singlePortScheme() + "://" + net.JoinHostPort("127.0.0.1", port) + "/ingress"
		}
	}
	return strings.TrimSuffix(strings.TrimSpace(r.config.ControlPlaneURL), "/") + "/ingress"
}

func (r *Router) effectivePublicControlPlaneURL() string {
	if pub := strings.TrimSuffix(strings.TrimSpace(r.config.PublicControlPlaneURL), "/"); pub != "" {
		return pub
	}
	if r.config.AdvertiseSinglePortIngress || (r.config.IngressURL != "" && r.config.AllowInsecureControlPlane) {
		return strings.TrimSuffix(r.effectiveIngressBaseURL(), "/ingress")
	}
	return strings.TrimSuffix(strings.TrimSpace(r.config.ControlPlaneURL), "/")
}

func (r *Router) effectiveIngressAuthority() string {
	u, err := url.Parse(r.effectiveIngressBaseURL())
	if err != nil {
		return ""
	}
	norm, err := httpsig.NormalizeAuthority(u.Host, u.Scheme)
	if err != nil {
		return strings.ToLower(u.Host)
	}
	return norm
}

const (
	docMissCacheTTL        = 5 * time.Second
	docMissCacheMaxEntries = 4096
	svcMissCacheTTL        = 5 * time.Second
	svcMissCacheMaxEntries = 4096
)

type svcMissKey struct {
	peer peer.ID
	key  string
}

func (r *Router) isServiceMissCached(p peer.ID, key []byte, now time.Time) bool {
	k := svcMissKey{peer: p, key: string(key)}
	r.svcMissMu.Lock()
	defer r.svcMissMu.Unlock()
	if exp, ok := r.svcMissCache[k]; ok {
		if now.Before(exp) {
			return true
		}
		delete(r.svcMissCache, k)
	}
	return false
}

func (r *Router) recordServiceMiss(p peer.ID, key []byte, now time.Time) {
	k := svcMissKey{peer: p, key: string(key)}
	r.svcMissMu.Lock()
	defer r.svcMissMu.Unlock()
	if r.svcMissCache == nil {
		r.svcMissCache = make(map[svcMissKey]time.Time)
	}
	if len(r.svcMissCache) >= svcMissCacheMaxEntries {
		for existingKey, exp := range r.svcMissCache {
			if !now.Before(exp) {
				delete(r.svcMissCache, existingKey)
			}
		}
		if len(r.svcMissCache) >= svcMissCacheMaxEntries {
			clear(r.svcMissCache)
		}
	}
	r.svcMissCache[k] = now.Add(svcMissCacheTTL)
}

func (r *Router) clearServiceMissCache(p peer.ID, key []byte) {
	r.svcMissMu.Lock()
	delete(r.svcMissCache, svcMissKey{peer: p, key: string(key)})
	r.svcMissMu.Unlock()
}

func (r *Router) isDocMissCached(p peer.ID, now time.Time) bool {
	r.docMissMu.Lock()
	defer r.docMissMu.Unlock()
	if exp, ok := r.docMissCache[p]; ok {
		if now.Before(exp) {
			return true
		}
		delete(r.docMissCache, p)
	}
	return false
}

func (r *Router) recordDocMiss(p peer.ID, now time.Time) {
	r.docMissMu.Lock()
	defer r.docMissMu.Unlock()
	if r.docMissCache == nil {
		r.docMissCache = make(map[peer.ID]time.Time)
	}
	if len(r.docMissCache) >= docMissCacheMaxEntries {
		for k, exp := range r.docMissCache {
			if !now.Before(exp) {
				delete(r.docMissCache, k)
			}
		}
		if len(r.docMissCache) >= docMissCacheMaxEntries {
			// Clear bounded negative cache if still saturated under attack.
			clear(r.docMissCache)
		}
	}
	r.docMissCache[p] = now.Add(docMissCacheTTL)
}

func (r *Router) clearDocMissCache(p peer.ID) {
	r.docMissMu.Lock()
	delete(r.docMissCache, p)
	r.docMissMu.Unlock()
}

// handleIngressDocument serves read-only signed documents published by
// targetPeer in the Kademlia directory directly from the router without opening
// an inbound stream to the target node.
func (r *Router) handleIngressDocument(w http.ResponseWriter, req *http.Request, clientIP string, targetPeer peer.ID, docPath string) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		routerIngressRequestsTotal.WithLabelValues(ingressModeDocument, ingressOutcomeInvalid).Inc()
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.ingressLimiter != nil && !r.ingressLimiter.Allow("unauth:"+clientIP) {
		routerIngressRequestsTotal.WithLabelValues(ingressModeDocument, ingressOutcomeRateLimited).Inc()
		logger.Warnf("[Ingress] Rate limit exceeded for document request to %s (%q) from %s", targetPeer, docPath, clientIP)
		http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
		return
	}
	if err := api.ValidateIngressDocumentPath(docPath); err != nil {
		routerIngressRequestsTotal.WithLabelValues(ingressModeDocument, ingressOutcomeInvalid).Inc()
		logger.Debugf("[Ingress] Rejecting invalid document path %q for %s from %s: %v", docPath, targetPeer, clientIP, err)
		http.Error(w, "Invalid document path", http.StatusBadRequest)
		return
	}
	// If this router holds the target peer's live credential, re-check current
	// mesh policy so policy revocations stop serving immediately.
	if _, hasCred := r.credentials.Load(targetPeer); hasCred {
		if err := r.requireIngressDocuments(targetPeer); err != nil {
			routerIngressRequestsTotal.WithLabelValues(ingressModeDocument, ingressOutcomeDeny).Inc()
			logger.Debugf("[Ingress] Refusing document %q for %s: current policy denies ingress documents (%v)", docPath, targetPeer, err)
			http.Error(w, "Document not found", http.StatusNotFound)
			return
		}
	}

	now := time.Now()
	if r.isDocMissCached(targetPeer, now) {
		routerIngressRequestsTotal.WithLabelValues(ingressModeDocument, ingressOutcomeNotFound).Inc()
		logger.Debugf("[Ingress] Negative-cached document miss for %s (%q)", targetPeer, docPath)
		http.Error(w, "Document not found", http.StatusNotFound)
		return
	}

	records, _, err := r.lookupProvidersWithOpts(req.Context(), "", api.PeerKey(targetPeer), directoryMaxLimit, false)
	if err != nil {
		routerIngressRequestsTotal.WithLabelValues(ingressModeDocument, ingressOutcomeBadGateway).Inc()
		logger.Warnf("[Ingress] Directory lookup failed for peer %s documents: %v", targetPeer, err)
		http.Error(w, "Document lookup failed", http.StatusBadGateway)
		return
	}
	var signedDocs *api.SignedIngressDocuments
	var matchedSignedRecord *api.SignedProviderRecord
	for _, rec := range records {
		recPID, decErr := peer.Decode(rec.GetPeerId())
		if decErr != nil {
			logger.Warnf("[Ingress] Ignoring directory record with invalid peer ID %q while serving documents for %s: %v", rec.GetPeerId(), targetPeer, decErr)
			continue
		}
		if recPID == targetPeer && rec.GetDocuments() != nil {
			signedDocs = rec.GetDocuments()
			matchedSignedRecord = rec.GetSignedRecord()
			break
		}
	}
	if signedDocs == nil {
		r.recordDocMiss(targetPeer, now)
		routerIngressRequestsTotal.WithLabelValues(ingressModeDocument, ingressOutcomeNotFound).Inc()
		logger.Debugf("[Ingress] No signed ingress documents found for %s (%q)", targetPeer, docPath)
		http.Error(w, "Document not found", http.StatusNotFound)
		return
	}
	if matchedSignedRecord != nil {
		if err := r.requireSignedRecordIngressDocuments(matchedSignedRecord, targetPeer, now); err != nil {
			routerIngressRequestsTotal.WithLabelValues(ingressModeDocument, ingressOutcomeDeny).Inc()
			logger.Debugf("[Ingress] Refusing document %q for %s: current policy denies signed record ingress documents (%v)", docPath, targetPeer, err)
			http.Error(w, "Document not found", http.StatusNotFound)
			return
		}
	}

	bundle, err := api.VerifySignedIngressDocuments(targetPeer, signedDocs, now)
	if err != nil {
		routerIngressRequestsTotal.WithLabelValues(ingressModeDocument, ingressOutcomeNotFound).Inc()
		logger.Warnf("[Ingress] Refusing unverified or expired documents for peer %s: %v", targetPeer, err)
		http.Error(w, "Document not found", http.StatusNotFound)
		return
	}
	doc := api.FindIngressDocument(bundle, docPath)
	if doc == nil {
		routerIngressRequestsTotal.WithLabelValues(ingressModeDocument, ingressOutcomeNotFound).Inc()
		logger.Debugf("[Ingress] Document %q not found in bundle for %s", docPath, targetPeer)
		http.Error(w, "Document not found", http.StatusNotFound)
		return
	}

	// Enforce strict non-executable response headers to protect the router origin.
	w.Header().Set("Content-Type", strings.ToLower(strings.TrimSpace(doc.GetContentType())))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "public, max-age=300")

	servingAuthority := r.effectiveIngressAuthority()
	sigAuthority := ""
	if rawAuth := strings.TrimSpace(doc.GetSignatureAuthority()); rawAuth != "" {
		if norm, normErr := httpsig.NormalizeAuthority(rawAuth, "https"); normErr == nil {
			sigAuthority = norm
		} else {
			sigAuthority = strings.ToLower(rawAuth)
		}
	}
	allowSigHeaders := sigAuthority == "" || (servingAuthority != "" && sigAuthority == servingAuthority)
	if !allowSigHeaders {
		logger.Debugf("[Ingress] Stripping pre-signed directory headers for %s (%q): signature_authority %q != serving %q", targetPeer, docPath, sigAuthority, servingAuthority)
	}

	hasContentDigest := false
	for k := range doc.GetHeaders() {
		if strings.EqualFold(k, "content-digest") {
			hasContentDigest = true
			break
		}
	}

	for k, v := range doc.GetHeaders() {
		lower := strings.ToLower(k)
		if (lower == "signature" || lower == "signature-input") && !allowSigHeaders {
			continue
		}
		// RFC 9530 §6.3: Content-Digest covers transmitted content (empty on HEAD).
		// Omit Content-Digest on HEAD, and also omit pre-signed Signature /
		// Signature-Input when the document carries Content-Digest so HEAD never
		// serves a signature over an omitted digest.
		if req.Method == http.MethodHead {
			if lower == "content-digest" {
				continue
			}
			if hasContentDigest && (lower == "signature" || lower == "signature-input") {
				continue
			}
		}
		w.Header().Set(k, v)
	}

	routerIngressRequestsTotal.WithLabelValues(ingressModeDocument, ingressOutcomeAllow).Inc()
	logger.Infow("Border Crossing",
		"direction", "inbound",
		"mode", ingressModeDocument,
		"client_ip", clientIP,
		"target_peer_id", targetPeer.String(),
		"document_path", docPath,
		"method", req.Method,
	)
	w.WriteHeader(http.StatusOK)
	if req.Method != http.MethodHead {
		_, _ = w.Write(doc.GetBody())
	}
}

func (r *Router) handleIngressProtectedResourceMetadata(w http.ResponseWriter, _ *http.Request) {
	base := r.effectiveIngressBaseURL()
	var servers []string
	if cp := r.effectivePublicControlPlaneURL(); cp != "" {
		servers = append(servers, cp)
	}
	doc := api.OAuthProtectedResourceMetadata{
		Resource:               base,
		AuthorizationServers:   servers,
		BearerMethodsSupported: []string{"header"},
		ScopesSupported:        []string{"openid", "email", "profile"},
	}
	out, err := json.Marshal(doc)
	if err != nil {
		routerIngressRequestsTotal.WithLabelValues(ingressModeMetadata, ingressOutcomeBadGateway).Inc()
		logger.Errorf("[Ingress] Failed to marshal protected resource metadata: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	routerIngressRequestsTotal.WithLabelValues(ingressModeMetadata, ingressOutcomeAllow).Inc()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(out)
}

func (r *Router) writeIngressUnauthorized(w http.ResponseWriter, modeMetric, message string) {
	routerIngressRequestsTotal.WithLabelValues(modeMetric, ingressOutcomeUnauthenticated).Inc()
	metaURL := r.effectiveIngressBaseURL() + "/.well-known/oauth-protected-resource"
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata=%q`, metaURL))
	http.Error(w, message, http.StatusUnauthorized)
}

func biscuitRateLimitKey(b *biscuit.Biscuit, raw []byte) string {
	if b != nil {
		if ids := b.RevocationIds(); len(ids) > 0 && len(ids[0]) > 0 {
			return "biscuit:" + base64.RawURLEncoding.EncodeToString(ids[0])
		}
	}
	sum := sha256.Sum256(raw)
	return "biscuit:" + hex.EncodeToString(sum[:16])
}

func (r *Router) handleIngressRequest(w http.ResponseWriter, req *http.Request, transport http.RoundTripper) {
	if !r.isReady.Load() || r.shutdown.Load() {
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeUnavailable).Inc()
		logger.Warn("[Ingress] Router is not ready or is shutting down")
		http.Error(w, "Router is not ready", http.StatusServiceUnavailable)
		return
	}

	clientIP := clientIPFromRemoteAddr(req.RemoteAddr)
	req.Body = http.MaxBytesReader(w, req.Body, api.MaxIngressBodyBytes)

	if api.HasDotSegment(req.URL.Path) {
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeInvalid).Inc()
		logger.Debugf("[Ingress] Rejecting dot-segment path from %s", clientIP)
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return
	}

	trimmed := strings.TrimPrefix(req.URL.Path, "/ingress/")
	peerIDStr, rest, hasRest := strings.Cut(trimmed, "/")
	if peerIDStr == "" || !hasRest || rest == "" {
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeInvalid).Inc()
		logger.Debugf("[Ingress] Rejecting malformed ingress path from %s", clientIP)
		http.Error(w, "Invalid ingress path: expected /ingress/<peer_id>/<service_type>/<service_name> or /ingress/<peer_id>/<document_path>", http.StatusBadRequest)
		return
	}

	targetPeer, err := peer.Decode(peerIDStr)
	if err != nil {
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeInvalid).Inc()
		logger.Debugf("[Ingress] Rejecting invalid peer ID from %s: %v", clientIP, err)
		http.Error(w, "Invalid peer ID", http.StatusBadRequest)
		return
	}
	if r.IsPeerBanned(targetPeer) {
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeNotFound).Inc()
		logger.Warnf("[Ingress] Refusing ingress request to banned peer %s", targetPeer)
		http.Error(w, "Service not found", http.StatusNotFound)
		return
	}

	firstSeg, _, _ := strings.Cut(rest, "/")
	if _, svcErr := api.ParseServiceType(strings.ToLower(firstSeg)); svcErr != nil {
		r.handleIngressDocument(w, req, clientIP, targetPeer, rest)
		return
	}

	parts := strings.SplitN(trimmed, "/", 4)
	if len(parts) < 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeInvalid).Inc()
		logger.Debugf("[Ingress] Rejecting malformed ingress path from %s", clientIP)
		http.Error(w, "Invalid ingress path: expected /ingress/<peer_id>/<service_type>/<service_name>", http.StatusBadRequest)
		return
	}
	serviceTypeStr := strings.ToLower(parts[1])
	serviceName := parts[2]
	subpath := ""
	hasTrailingOrSubpath := len(parts) == 4
	if hasTrailingOrSubpath {
		subpath = parts[3]
	}

	svcType, err := api.ParseServiceType(serviceTypeStr)
	if err != nil {
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeInvalid).Inc()
		logger.Debugf("[Ingress] Rejecting invalid service type %q from %s", serviceTypeStr, clientIP)
		http.Error(w, "Invalid service type", http.StatusBadRequest)
		return
	}
	if !api.IsInboundServiceType(svcType) {
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeNotFound).Inc()
		logger.Debugf("[Ingress] Rejecting non-inbound service type %q from %s", serviceTypeStr, clientIP)
		http.Error(w, "Service not found", http.StatusNotFound)
		return
	}
	if err := api.ValidateServiceFormat(serviceTypeStr + "://" + serviceName); err != nil {
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeInvalid).Inc()
		logger.Debugf("[Ingress] Rejecting invalid service name from %s: %v", clientIP, err)
		http.Error(w, "Invalid service name", http.StatusBadRequest)
		return
	}
	if r.IsPeerBanned(targetPeer) {
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeNotFound).Inc()
		logger.Warnf("[Ingress] Refusing ingress request to banned peer %s", targetPeer)
		http.Error(w, "Service not found", http.StatusNotFound)
		return
	}

	key, err := api.ServiceKey(svcType, serviceName)
	if err != nil {
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeInvalid).Inc()
		logger.Debugf("[Ingress] Invalid service key for %s://%s: %v", serviceTypeStr, serviceName, err)
		http.Error(w, "Invalid service key", http.StatusBadRequest)
		return
	}
	// Rate-limit BEFORE any directory lookup, peer-router fanout, or control
	// plane read. Atomically reserve an unauth IP token BEFORE running Biscuit
	// cryptographic verification so concurrent forged-token waves cannot bypass
	// the per-IP limit. If the token verifies as a valid Mesh Biscuit, refund
	// the IP reservation and charge the Biscuit's own bucket so legitimate
	// callers behind a shared NAT IP do not starve one another.
	unauthLimitKey := "unauth:" + clientIP
	var refundUnauth func()
	if r.ingressLimiter != nil {
		var ok bool
		refundUnauth, ok = r.ingressLimiter.TryReserve(unauthLimitKey)
		if !ok {
			routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeRateLimited).Inc()
			logger.Warnf("[Ingress] Pre-auth rate limit exceeded for %s (%s://%s) from %s", targetPeer, serviceTypeStr, serviceName, clientIP)
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}
	}
	bearerToken, hasBearer := extractBearerToken(req.Header.Get("Authorization"))
	var (
		preCompactJWT bool
		preDecodeErr  error
		preVerifyErr  error
		preRawCaller  []byte
		preVerified   *identity.VerifiedBiscuitClaims
	)
	if hasBearer {
		if isCompactJWT(bearerToken) {
			preCompactJWT = true
		} else if rawCaller, decErr := identity.DecodeBase64Biscuit(bearerToken); decErr != nil {
			preDecodeErr = decErr
		} else if verified, verErr := identity.InspectVerifiedBiscuitWithScope(rawCaller, r.config.BiscuitTimeout, r.scopedVerifyOptions(time.Now())); verErr != nil {
			preVerifyErr = verErr
		} else {
			preRawCaller = rawCaller
			preVerified = verified
		}
	}
	if r.ingressLimiter != nil && preVerified != nil {
		if refundUnauth != nil {
			refundUnauth()
		}
		limitKey := biscuitRateLimitKey(preVerified.Biscuit, preRawCaller)
		if !r.ingressLimiter.Allow(limitKey) {
			routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeRateLimited).Inc()
			logger.Warnf("[Ingress] Rate limit exceeded for %s (%s://%s) from %s", targetPeer, serviceTypeStr, serviceName, clientIP)
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}
	}

	now := time.Now()
	if r.isServiceMissCached(targetPeer, key, now) {
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeNotFound).Inc()
		logger.Debugf("[Ingress] Negative-cached service miss for %s (%s://%s)", targetPeer, serviceTypeStr, serviceName)
		http.Error(w, "Service not found", http.StatusNotFound)
		return
	}

	providers, _, err := r.lookupProvidersWithOpts(req.Context(), "", key, directoryMaxLimit, false)
	if err != nil {
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeBadGateway).Inc()
		logger.Warnf("[Ingress] Directory lookup failed for %s://%s: %v", serviceTypeStr, serviceName, err)
		http.Error(w, "Service lookup failed", http.StatusBadGateway)
		return
	}
	var providerRec *api.PeerRecord
	for _, rec := range providers {
		recPID, decErr := peer.Decode(rec.GetPeerId())
		if decErr != nil {
			logger.Warnf("[Ingress] Ignoring provider record with invalid peer ID %q: %v", rec.GetPeerId(), decErr)
			continue
		}
		if recPID == targetPeer {
			providerRec = rec
			break
		}
	}
	if providerRec == nil || providerRec.GetIngress() == nil {
		r.recordServiceMiss(targetPeer, key, now)
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeNotFound).Inc()
		logger.Debugf("[Ingress] No ingress record found for %s (%s://%s)", targetPeer, serviceTypeStr, serviceName)
		http.Error(w, "Service not found", http.StatusNotFound)
		return
	}

	ing := providerRec.GetIngress()
	effectiveMode := api.EffectiveIngressAuthMode(ing)
	modeStr, err := api.IngressAuthModeToString(effectiveMode)
	if err != nil {
		routerIngressRequestsTotal.WithLabelValues(ingressModeUnknown, ingressOutcomeDeny).Inc()
		logger.Warnf("[Ingress] Unsupported ingress auth mode %v for %s", effectiveMode, targetPeer)
		http.Error(w, "Unsupported ingress auth mode", http.StatusForbidden)
		return
	}

	routerBiscuit := r.getSealedBiscuit()
	if len(routerBiscuit) == 0 {
		routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeUnavailable).Inc()
		logger.Warn("[Ingress] Router credential unavailable")
		http.Error(w, "Router credential unavailable", http.StatusServiceUnavailable)
		return
	}
	routerBiscuitHeader := base64.StdEncoding.EncodeToString(routerBiscuit)

	targetURI := serviceTypeStr + "://" + serviceName
	backendPath := "/" + subpath
	isAgentCardGet := svcType == api.ServiceType_SERVICE_TYPE_A2A &&
		req.Method == http.MethodGet &&
		(subpath == "" || subpath == a2aAgentCardSubpath)

	var (
		verifiedCaller   *identity.VerifiedBiscuitClaims
		callerBiscuitHdr string
		evalParams       identity.IngressEvalParams
	)

	// On EDGE ingress (except unauthenticated A2A AgentCard GET), verify the
	// caller's Biscuit, revocation state, actor bans, TAR rules, and
	// ServiceIngress.allow locally BEFORE dialing or authenticating the provider.
	if effectiveMode == api.IngressAuthMode_INGRESS_AUTH_MODE_EDGE && !isAgentCardGet {
		if !hasBearer {
			r.writeIngressUnauthorized(w, modeStr, "Missing or invalid Authorization: Bearer header")
			return
		}
		if preCompactJWT {
			logger.Debugf("[Ingress] Rejecting raw JWT on edge ingress from %s for %s; exchange at /oauth/token required", clientIP, targetURI)
			r.writeIngressUnauthorized(w, modeStr, "Mesh Biscuit required; exchange platform JWT at /oauth/token")
			return
		}
		if preDecodeErr != nil {
			r.writeIngressUnauthorized(w, modeStr, "Invalid Bearer token encoding")
			return
		}
		if preVerifyErr != nil || preVerified == nil {
			logger.Warnf("[Ingress] Biscuit verification failed from %s for %s: %v", clientIP, targetURI, preVerifyErr)
			r.writeIngressUnauthorized(w, modeStr, "Invalid Bearer token")
			return
		}
		verified := preVerified
		rawCaller := preRawCaller
		if r.isBiscuitRevoked(verified.Biscuit) {
			logger.Warnf("[Ingress] Refusing revoked Biscuit from %s for %s", clientIP, targetURI)
			r.writeIngressUnauthorized(w, modeStr, "Token has been revoked")
			return
		}
		now := time.Now()
		for _, pidStr := range verified.PeerIDs() {
			if actorPID, decErr := peer.Decode(pidStr); decErr == nil && r.IsPeerBanned(actorPID) {
				routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeDeny).Inc()
				logger.Warnf("[Ingress] Refusing Biscuit from banned peer %s", actorPID)
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		for _, subjDigest := range verified.SubjectDigests() {
			if r.revocations.IsSubjectDigestRevoked(subjDigest, now) {
				logger.Warnf("[Ingress] Refusing Biscuit for revoked subject from %s for %s", clientIP, targetURI)
				r.writeIngressUnauthorized(w, modeStr, "Token subject has been revoked")
				return
			}
		}
		for _, hwHash := range verified.HWKeyHashes() {
			if r.revocations.IsHWKeyRevoked(hwHash, now) {
				logger.Warnf("[Ingress] Refusing Biscuit for revoked hardware key from %s for %s", clientIP, targetURI)
				r.writeIngressUnauthorized(w, modeStr, "Hardware key has been revoked")
				return
			}
		}

		auditorFloorRank := r.auditorTierFloorForPeers(verified.PeerIDs(), now)
		popTarget := targetURI + backendPath
		if req.URL.RawQuery != "" {
			popTarget += "?" + req.URL.RawQuery
		}
		evalParams = identity.IngressEvalParams{
			ServiceType:          serviceTypeStr,
			ServiceName:          serviceName,
			Method:               req.Method,
			Path:                 backendPath,
			MeshPolicyRules:      r.meshPolicyRules(),
			Allow:                ing.GetAllow(),
			Timeout:              r.config.BiscuitTimeout,
			AuditorTierFloorRank: auditorFloorRank,
			HWPoPTarget:          popTarget,
			HWPoPNonceCache:      r.getHWPoPNonceCache(),
			Now:                  now,
		}
		if svcType == api.ServiceType_SERVICE_TYPE_MCP {
			mcpTool, allowInit, bodyErr := api.InspectMCPHTTPRequestBody(req, api.DefaultMaxMCPBodyInspectBytes)
			if bodyErr != nil {
				routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeInvalid).Inc()
				logger.Warnf("[Ingress] Oversized or unreadable MCP body from %s for %s: %v", clientIP, targetURI, bodyErr)
				http.Error(w, bodyErr.Error(), http.StatusRequestEntityTooLarge)
				return
			}
			evalParams.MCPTool = mcpTool
			evalParams.AllowMCPStreamInit = allowInit
		}
		if _, err := identity.ValidateIngressCallerPreDial(verified, evalParams); err != nil {
			routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeDeny).Inc()
			logger.Warnf("[Ingress] Pre-dial AuthZ denied caller (%s) from %s for %s: %v", verified.Principal(), clientIP, targetURI, err)
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		sealedCaller, sealErr := identity.SealBiscuitForWire(rawCaller)
		if sealErr != nil {
			routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeBadGateway).Inc()
			logger.Errorf("[Ingress] Failed to seal external caller Biscuit for forwarding to %s (%s): %v", targetPeer, targetURI, sealErr)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		verifiedCaller = verified
		callerBiscuitHdr = base64.StdEncoding.EncodeToString(sealedCaller)
	}

	cred, err := r.ensureProviderAuthenticated(req.Context(), targetPeer, providerRec.GetAddrs())
	if err != nil {
		routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeBadGateway).Inc()
		logger.Warnf("[Ingress] Could not reach or authenticate provider %s for %s://%s: %v", targetPeer, serviceTypeStr, serviceName, err)
		http.Error(w, "Bad Gateway: provider unreachable", http.StatusBadGateway)
		return
	}

	// Re-check the provider's role ceiling against current mesh policy so a
	// revoked role grant takes effect at the next sync without waiting for TTL.
	if err := r.requireIngress(targetPeer, svcType, serviceName, effectiveMode); err != nil {
		routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeDeny).Inc()
		logger.Warnf("[Ingress] Provider %s no longer authorized to expose %s://%s (%s): %v", targetPeer, serviceTypeStr, serviceName, modeStr, err)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	// Unauthenticated GET discovery of A2A AgentCard (both well-known path and
	// bare service root GET for resolvers such as a2a-go).
	if isAgentCardGet {
		r.serveIngressAgentCard(w, req, transport, targetPeer, serviceName, effectiveMode, modeStr, routerBiscuitHeader)
		return
	}

	if effectiveMode == api.IngressAuthMode_INGRESS_AUTH_MODE_PASSTHROUGH {
		routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeAllow).Inc()
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"protocol", string(api.IngressProtocolID),
			"mode", api.IngressAuthModeStringPassthrough,
			"client_ip", clientIP,
			"target_peer_id", targetPeer.String(),
			"target", targetURI,
			"method", req.Method,
			"path", backendPath,
		)
		r.forwardIngressHTTP(w, req, transport, targetPeer, serviceTypeStr, serviceName, subpath, hasTrailingOrSubpath, routerBiscuitHeader, api.IngressAuthModeStringPassthrough, "")
		return
	}

	providerRaw := cred.rawBiscuit
	if len(providerRaw) == 0 && cred.biscuit != nil {
		var serErr error
		providerRaw, serErr = cred.biscuit.Serialize()
		if serErr != nil {
			routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeBadGateway).Inc()
			logger.Warnf("[Ingress] Failed to serialize provider biscuit for %s: %v", targetPeer, serErr)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
	}
	targetFacts, err := identity.TargetFactsFromBiscuitWithScope(providerRaw, r.config.BiscuitTimeout, r.scopedVerifyOptions(time.Now()))
	if err != nil {
		routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeBadGateway).Inc()
		logger.Warnf("[Ingress] Failed to extract target facts for %s: %v", targetPeer, err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	evalParams.TargetFacts = targetFacts

	callerRes, err := identity.AuthorizeIngressDelegatedBiscuit(verifiedCaller, evalParams)
	if err != nil {
		routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeDeny).Inc()
		logger.Warnf("[Ingress] Edge AuthZ denied Biscuit caller (%s) from %s for %s: %v", verifiedCaller.Principal(), clientIP, targetURI, err)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeAllow).Inc()
	logger.Infow("Border Crossing",
		"direction", "inbound",
		"protocol", string(api.IngressProtocolID),
		"mode", api.IngressAuthModeStringEdge,
		"client_ip", clientIP,
		"principal", callerRes.Principal,
		"roles", callerRes.Roles,
		"task", callerRes.TaskName,
		"target_peer_id", targetPeer.String(),
		"target", targetURI,
		"method", req.Method,
		"path", backendPath,
	)

	r.forwardIngressHTTP(w, req, transport, targetPeer, serviceTypeStr, serviceName, subpath, hasTrailingOrSubpath, routerBiscuitHeader, api.IngressAuthModeStringEdge, callerBiscuitHdr)
}

func (r *Router) forwardIngressHTTP(
	w http.ResponseWriter,
	req *http.Request,
	transport http.RoundTripper,
	targetPeer peer.ID,
	serviceTypeStr, serviceName, subpath string,
	hasTrailingOrSubpath bool,
	routerBiscuitHeader, modeStr, callerBiscuitHdr string,
) {
	upstreamPath := "/" + serviceTypeStr + "/" + serviceName
	if hasTrailingOrSubpath {
		upstreamPath += "/" + subpath
	}
	stripAuth := modeStr == api.IngressAuthModeStringEdge

	proxy := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = targetPeer.String()
			pr.Out.URL.Path = upstreamPath
			pr.Out.URL.RawPath = ""
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Host = targetPeer.String()

			api.SanitizeExternalIngressHeaders(pr.Out.Header, stripAuth)
			pr.Out.Header.Set(api.HeaderMeshBiscuit, routerBiscuitHeader)
			pr.Out.Header.Set(api.HeaderMeshIngress, modeStr)
			if callerBiscuitHdr != "" {
				pr.Out.Header.Set(api.HeaderMeshIngressCallerBiscuit, callerBiscuitHdr)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			// Sandbox member-served ingress HTTP responses so untrusted member
			// content cannot execute active JS on the router/console origin.
			resp.Header.Set("X-Content-Type-Options", "nosniff")
			resp.Header.Set("Content-Security-Policy", "sandbox")
			resp.Header.Del("Set-Cookie")
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, err error) {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeInvalid).Inc()
				logger.Warnf("[Ingress] Request body to %s (%s://%s) exceeded size limit", targetPeer, serviceTypeStr, serviceName)
				http.Error(rw, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
				return
			}
			routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeBadGateway).Inc()
			logger.Warnf("[Ingress] Upstream stream to %s (%s://%s) failed: %v", targetPeer, serviceTypeStr, serviceName, err)
			http.Error(rw, "Bad Gateway", http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(w, req)
}

func (r *Router) serveIngressAgentCard(
	w http.ResponseWriter,
	req *http.Request,
	transport http.RoundTripper,
	targetPeer peer.ID,
	serviceName string,
	effectiveMode api.IngressAuthMode,
	modeStr string,
	routerBiscuitHeader string,
) {
	cardURL := fmt.Sprintf("http://%s/%s/%s/%s", targetPeer.String(), api.ServiceTypeStringA2A, serviceName, a2aAgentCardSubpath)
	outReq, err := http.NewRequestWithContext(req.Context(), http.MethodGet, cardURL, nil)
	if err != nil {
		routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeBadGateway).Inc()
		logger.Errorf("[Ingress] Failed to build A2A agent card request for %s/%s: %v", targetPeer, serviceName, err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	outReq.Header.Set(api.HeaderMeshBiscuit, routerBiscuitHeader)
	outReq.Header.Set(api.HeaderMeshIngress, modeStr)
	if effectiveMode == api.IngressAuthMode_INGRESS_AUTH_MODE_PASSTHROUGH {
		if authHdr := req.Header.Get("Authorization"); authHdr != "" {
			outReq.Header.Set("Authorization", authHdr)
		}
	}

	client := &http.Client{
		Transport: pinnedPeerRoundTripper{base: transport, targetPeer: targetPeer},
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(outReq)
	if err != nil {
		routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeBadGateway).Inc()
		logger.Warnf("[Ingress] Failed to fetch A2A agent card from %s/%s: %v", targetPeer, serviceName, err)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "sandbox")
		http.Error(w, "Bad Gateway: agent card fetch failed", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeBadGateway).Inc()
		logger.Warnf("[Ingress] Backend returned status %d for A2A agent card %s/%s", resp.StatusCode, targetPeer, serviceName)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "sandbox")
		status := resp.StatusCode
		if status < http.StatusBadRequest || status > 599 {
			status = http.StatusBadGateway
		}
		http.Error(w, http.StatusText(status), status)
		return
	}

	ct := resp.Header.Get("Content-Type")
	mediaType, _, parseErr := mime.ParseMediaType(ct)
	if parseErr != nil || !isJSONMediaType(mediaType) {
		routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeBadGateway).Inc()
		logger.Warnf("[Ingress] Refusing non-JSON Content-Type %q for A2A agent card %s/%s", ct, targetPeer, serviceName)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "sandbox")
		http.Error(w, "Bad Gateway: agent card must be JSON", http.StatusBadGateway)
		return
	}

	body := io.LimitReader(resp.Body, maxIngressCardBodyBytes)

	var card a2a.AgentCard
	if err := json.NewDecoder(body).Decode(&card); err != nil {
		routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeBadGateway).Inc()
		logger.Warnf("[Ingress] Invalid A2A agent card JSON from %s/%s: %v", targetPeer, serviceName, err)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "sandbox")
		http.Error(w, "Bad Gateway: invalid agent card JSON", http.StatusBadGateway)
		return
	}

	serviceBase := fmt.Sprintf("%s/%s/%s/%s", r.effectiveIngressBaseURL(), targetPeer.String(), api.ServiceTypeStringA2A, serviceName)
	if err := r.rewriteAgentCardForIngress(&card, serviceBase, r.effectivePublicControlPlaneURL(), effectiveMode); err != nil {
		routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeBadGateway).Inc()
		logger.Warnf("[Ingress] A2A agent card from %s/%s unusable on ingress: %v", targetPeer, serviceName, err)
		http.Error(w, fmt.Sprintf("Bad Gateway: %v", err), http.StatusBadGateway)
		return
	}

	out, err := json.Marshal(&card)
	if err != nil {
		routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeBadGateway).Inc()
		logger.Errorf("[Ingress] Failed to marshal AgentCard for %s/%s: %v", targetPeer, serviceName, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	for _, h := range []string{"Cache-Control", "Last-Modified"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	sum := sha256.Sum256(out)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	w.Header().Set("ETag", etag)
	if ingressETagMatches(req.Header.Get("If-None-Match"), etag) {
		routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeAllow).Inc()
		w.WriteHeader(http.StatusNotModified)
		return
	}
	routerIngressRequestsTotal.WithLabelValues(modeStr, ingressOutcomeAllow).Inc()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	_, _ = w.Write(out)
}

type pinnedPeerRoundTripper struct {
	base       http.RoundTripper
	targetPeer peer.ID
}

func (p pinnedPeerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || req.URL.Host != p.targetPeer.String() {
		return nil, fmt.Errorf("agent card request host %q does not match target peer %s", req.URL.Host, p.targetPeer)
	}
	return p.base.RoundTrip(req)
}

func isJSONMediaType(mediaType string) bool {
	mt := strings.ToLower(strings.TrimSpace(mediaType))
	return mt == "application/json" || (strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json"))
}

func (r *Router) rewriteAgentCardForIngress(card *a2a.AgentCard, serviceBase, publicControlPlaneURL string, effectiveMode api.IngressAuthMode) error {
	kept := make([]*a2a.AgentInterface, 0, len(card.SupportedInterfaces))
	for _, iface := range card.SupportedInterfaces {
		if iface == nil || !isHTTPTransportBinding(iface.ProtocolBinding) {
			continue
		}
		iface.URL = resolveIngressInterfaceURL(serviceBase, iface.URL)
		kept = append(kept, iface)
	}
	if len(kept) == 0 {
		return fmt.Errorf("agent card advertises no HTTP interface (JSONRPC or HTTP+JSON)")
	}
	card.SupportedInterfaces = kept
	card.Signatures = nil
	if card.Skills == nil {
		card.Skills = []a2a.AgentSkill{}
	}
	if card.DefaultInputModes == nil {
		card.DefaultInputModes = []string{}
	}
	if card.DefaultOutputModes == nil {
		card.DefaultOutputModes = []string{}
	}

	if effectiveMode == api.IngressAuthMode_INGRESS_AUTH_MODE_EDGE {
		cpBase := strings.TrimSuffix(strings.TrimSpace(publicControlPlaneURL), "/")
		schemes := a2a.NamedSecuritySchemes{
			"bearer": a2a.HTTPAuthSecurityScheme{
				Scheme:       "bearer",
				BearerFormat: "Biscuit",
				Description:  "Agent Mesh delegated session or task Biscuit",
			},
		}
		reqs := a2a.SecurityRequirementsOptions{
			{"bearer": {}},
		}
		if cpBase != "" {
			schemes["agentmesh_oauth2"] = a2a.OAuth2SecurityScheme{
				Description:       "Agent Mesh OAuth 2.1 Authorization Server",
				Oauth2MetadataURL: cpBase + "/.well-known/oauth-authorization-server",
				Flows: a2a.AuthorizationCodeOAuthFlow{
					AuthorizationURL: cpBase + "/oauth/authorize",
					TokenURL:         cpBase + "/oauth/token",
					Scopes: map[string]string{
						"openid":  "OpenID Connect identity",
						"email":   "Email claim",
						"profile": "Profile claim",
					},
					PKCERequired: true,
				},
			}
			reqs = append(reqs, a2a.SecurityRequirements{"agentmesh_oauth2": {}})
		}
		card.SecuritySchemes = schemes
		card.SecurityRequirements = reqs
	}
	return nil
}

func (r *Router) ensureProviderAuthenticated(ctx context.Context, targetPeer peer.ID, rawAddrs []string) (memberCredential, error) {
	if r.Host == nil {
		return memberCredential{}, errors.New("router host is not initialized")
	}
	if r.isPeerAuthenticated(targetPeer) && r.Host.Network().Connectedness(targetPeer) == network.Connected {
		if v, ok := r.credentials.Load(targetPeer); ok {
			return v.(memberCredential), nil
		}
	}

	dialCtx, cancel := context.WithTimeout(network.WithAllowLimitedConn(ctx, "ingress"), ingressDialTimeout)
	defer cancel()

	transportAddrs, relayPeers := splitProviderAddrs(targetPeer, rawAddrs)
	for _, relayID := range relayPeers {
		if relayID != r.Host.ID() && !r.isPeerAuthenticated(relayID) {
			r.ensureFederated(dialCtx)
			break
		}
	}
	if len(transportAddrs) > 0 {
		r.Host.Peerstore().AddAddrs(targetPeer, transportAddrs, 2*time.Minute)
	}
	if r.Host.Network().Connectedness(targetPeer) != network.Connected {
		if err := r.Host.Connect(dialCtx, peer.AddrInfo{ID: targetPeer, Addrs: transportAddrs}); err != nil {
			return memberCredential{}, fmt.Errorf("connect to provider %s: %w", targetPeer, err)
		}
	}
	if v, ok := r.credentials.Load(targetPeer); ok && r.isPeerAuthenticated(targetPeer) {
		return v.(memberCredential), nil
	}
	return r.authenticateIngressMember(dialCtx, targetPeer)
}

func (r *Router) authenticateIngressMember(ctx context.Context, targetPeer peer.ID) (memberCredential, error) {
	if r.IsPeerBanned(targetPeer) {
		return memberCredential{}, fmt.Errorf("peer %s is banned", targetPeer)
	}
	ourBiscuit := r.getSealedBiscuit()
	if len(ourBiscuit) == 0 {
		return memberCredential{}, errors.New("router has no credential")
	}

	s, err := r.Host.NewStream(ctx, targetPeer, api.AuthProtocolID)
	if err != nil {
		return memberCredential{}, fmt.Errorf("open auth stream: %w", err)
	}
	defer func() { _ = s.Close() }()
	_ = s.SetDeadline(time.Now().Add(ingressDialTimeout))

	frameBytes, err := proto.Marshal(&api.AuthFrame{Biscuit: ourBiscuit, QuorumMinEpoch: r.QuorumMinEpoch()})
	if err != nil {
		return memberCredential{}, err
	}
	if err := msgio.NewVarintWriter(s).WriteMsg(frameBytes); err != nil {
		_ = s.Reset()
		return memberCredential{}, fmt.Errorf("write auth frame: %w", err)
	}

	reader := msgio.NewVarintReaderSize(s, 1024*64)
	respMsg, err := reader.ReadMsg()
	if err != nil {
		_ = s.Reset()
		return memberCredential{}, fmt.Errorf("read auth response: %w", err)
	}
	defer reader.ReleaseMsg(respMsg)

	var resp api.AuthResponse
	if err := proto.Unmarshal(respMsg, &resp); err != nil {
		return memberCredential{}, fmt.Errorf("unmarshal auth response: %w", err)
	}
	if !resp.Success {
		return memberCredential{}, fmt.Errorf("provider rejected auth handshake: %s", resp.Error)
	}
	if err := r.checkPeerQuorumMinEpoch(resp.GetQuorumMinEpoch()); err != nil {
		return memberCredential{}, fmt.Errorf("provider rejected auth handshake: %w", err)
	}

	now := time.Now()
	claims, err := identity.InspectVerifiedBiscuitWithScope(resp.Biscuit, r.config.BiscuitTimeout, r.scopedVerifyOptions(now))
	if err != nil {
		return memberCredential{}, fmt.Errorf("verify provider biscuit: %w", err)
	}
	b := claims.Biscuit
	if err := identity.RequireAuthorityBinding(b, targetPeer); err != nil {
		return memberCredential{}, fmt.Errorf("verify provider biscuit binding: %w", err)
	}
	verifyingKey := claims.VerifyingPublicKey
	if api.IsNilInterfaceOrValue(verifyingKey) {
		verifyingKey = claims.VerifyingKey
	}
	expiry := claims.Expiration
	if r.isBiscuitRevoked(b) {
		return memberCredential{}, fmt.Errorf("provider %s biscuit is revoked", targetPeer)
	}
	if err := r.checkClaimsNotRevoked(claims, now); err != nil {
		return memberCredential{}, fmt.Errorf("provider %s credential revoked: %w", targetPeer, err)
	}
	peerIDs := claims.PeerIDs()
	if !slices.Contains(peerIDs, targetPeer.String()) {
		peerIDs = append(peerIDs, targetPeer.String())
	}
	var rkidVal uint32
	var hasRKID bool
	if rkid := b.RootKeyID(); rkid != nil {
		rkidVal = *rkid
		hasRKID = true
	}
	cred := memberCredential{
		biscuit:        b,
		rawBiscuit:     slices.Clone(resp.Biscuit),
		key:            verifyingKey,
		tier1Scope:     claims.Tier1Scope,
		rootKeyID:      rkidVal,
		hasRootKeyID:   hasRKID,
		peerIDs:        peerIDs,
		subjectDigests: claims.SubjectDigests(),
		hwKeyHashes:    claims.HWKeyHashes(),
	}
	r.admitPeer(targetPeer, expiry)
	r.credentials.Store(targetPeer, cred)
	// Post-store TOCTOU barrier: evict if revoked concurrently during admission.
	if r.IsPeerBanned(targetPeer) || r.checkClaimsNotRevoked(claims, time.Now()) != nil {
		r.forgetPeer(targetPeer)
		r.records.removePeer(targetPeer)
		if r.Host != nil {
			_ = r.Host.Network().ClosePeer(targetPeer)
		}
		return memberCredential{}, fmt.Errorf("provider %s credential revoked during ingress auth", targetPeer)
	}
	return cred, nil
}

func splitProviderAddrs(targetPeer peer.ID, rawAddrs []string) ([]multiaddr.Multiaddr, []peer.ID) {
	var transport []multiaddr.Multiaddr
	var relays []peer.ID
	for _, s := range rawAddrs {
		ma, err := multiaddr.NewMultiaddr(s)
		if err != nil {
			logger.Debugf("[Ingress] Ignoring invalid provider multiaddr %q for %s: %v", s, targetPeer, err)
			continue
		}
		tAddr, pid := peer.SplitAddr(ma)
		if pid != "" && pid != targetPeer {
			logger.Debugf("[Ingress] Ignoring provider multiaddr %q naming %s instead of %s", s, pid, targetPeer)
			continue
		}
		if tAddr == nil {
			continue
		}
		transport = append(transport, tAddr)
		if _, err := tAddr.ValueForProtocol(multiaddr.P_CIRCUIT); err == nil {
			if relayStr, err := tAddr.ValueForProtocol(multiaddr.P_P2P); err == nil {
				if rpid, err := peer.Decode(relayStr); err == nil {
					relays = append(relays, rpid)
				}
			}
		}
	}
	return transport, relays
}

func extractBearerToken(header string) (string, bool) {
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(parts[1])
	return tok, tok != ""
}

func isCompactJWT(token string) bool {
	return strings.Count(token, ".") == 2
}

func clientIPFromRemoteAddr(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil && host != "" {
		return host
	}
	if remoteAddr != "" {
		return remoteAddr
	}
	return "unknown"
}

func isHTTPTransportBinding(binding a2a.TransportProtocol) bool {
	switch strings.ToUpper(string(binding)) {
	case string(a2a.TransportProtocolJSONRPC), string(a2a.TransportProtocolHTTPJSON):
		return true
	}
	return false
}

func resolveIngressInterfaceURL(base, raw string) string {
	ref, err := url.Parse(raw)
	if err != nil || ref.Scheme != "" || ref.Host != "" || ref.User != nil || ref.Opaque != "" ||
		strings.HasPrefix(ref.Path, "/") || api.HasDotSegment(ref.Path) {
		return base
	}
	out := base
	if ref.Path != "" {
		out += "/" + ref.EscapedPath()
	}
	if ref.RawQuery != "" {
		out += "?" + ref.RawQuery
	}
	return out
}

func ingressETagMatches(header, etag string) bool {
	for _, candidate := range strings.Split(header, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == etag {
			return true
		}
	}
	return false
}
