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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
	jose "github.com/go-jose/go-jose/v4"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	fipsp2p "github.com/google/agentmesh/internal/fipsmode/p2p"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/storage"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	// maxSTSTokenTTL is the maximum lifetime of an outbound border JWT minted by POST /sts/token.
	maxSTSTokenTTL = 15 * time.Minute
	// oauthAuthCodeTTL is the lifetime of a single-use OAuth 2.1 authorization code.
	oauthAuthCodeTTL = 5 * time.Minute
	// maxPendingOAuthCodes caps the in-memory OAuth 2.1 authorization code table.
	maxPendingOAuthCodes = 4096
)

// JSONWebKey represents a single public key in an RFC 7517 JSON Web Key Set.
type JSONWebKey struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// JSONWebKeySet represents an RFC 7517 JSON Web Key Set served at GET /jwks.
type JSONWebKeySet struct {
	Keys []JSONWebKey `json:"keys"`
}

// OIDCSigner signs outbound ES256 border JWTs at POST /sts/token and publishes
// the corresponding public keys at GET /jwks.
type OIDCSigner interface {
	SignJWT(ctx context.Context, claims jwt.MapClaims) (string, error)
	JWKS(ctx context.Context) (*JSONWebKeySet, error)
}

type es256KeyEntry struct {
	kid       string
	priv      *ecdsa.PrivateKey
	jwk       JSONWebKey
	expiresAt time.Time // zero for the currently active signing key
}

const oidcKeyCacheTTL = time.Minute

// LocalES256Signer is the default OIDCSigner using P-256 (ES256) keys
// with overlap grace-period support and optional SQLStore persistence.
type LocalES256Signer struct {
	mu         sync.RWMutex
	store      storage.Store
	current    es256KeyEntry
	retired    []es256KeyEntry
	loadedAt   time.Time
	generation uint64
}

// NewLocalES256SignerWithStore creates a LocalES256Signer backed by store when non-nil.
func NewLocalES256SignerWithStore(store storage.Store) (*LocalES256Signer, error) {
	if store != nil {
		ctx := context.Background()
		dbKeys, err := store.GetAllValidOIDCKeys(ctx)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			return nil, fmt.Errorf("load valid OIDC signing keys: %w", err)
		}
		if len(dbKeys) > 0 {
			var current *es256KeyEntry
			var retired []es256KeyEntry
			for _, k := range dbKeys {
				entry, decErr := decodeOIDCKeyPair(k)
				if decErr != nil {
					logger.Warnw("Skipping unreadable persisted OIDC signing key", "kid", k.Kid, "error", decErr)
					continue
				}
				if k.Expiration.IsZero() && current == nil {
					e := entry
					current = &e
				} else {
					retired = append(retired, entry)
				}
			}
			if current != nil {
				return &LocalES256Signer{
					store:    store,
					current:  *current,
					retired:  retired,
					loadedAt: time.Now(),
				}, nil
			}
		}
	}

	entry, err := generateES256KeyEntry()
	if err != nil {
		return nil, err
	}
	if store != nil {
		ctx := context.Background()
		privBytes, mErr := x509.MarshalECPrivateKey(entry.priv)
		if mErr != nil {
			return nil, fmt.Errorf("marshal initial OIDC signing key: %w", mErr)
		}
		pubBytes, pErr := entry.priv.PublicKey.Bytes()
		if pErr != nil {
			return nil, fmt.Errorf("encode initial OIDC public key: %w", pErr)
		}
		if err := store.SaveInitialOIDCKey(ctx, entry.kid, privBytes, pubBytes); err != nil {
			return nil, fmt.Errorf("persist initial OIDC signing key: %w", err)
		}
		cur, gErr := store.GetCurrentOIDCKey(ctx)
		if gErr != nil {
			return nil, fmt.Errorf("reload persisted OIDC signing key: %w", gErr)
		}
		if cur != nil {
			loaded, dErr := decodeOIDCKeyPair(*cur)
			if dErr != nil {
				return nil, fmt.Errorf("decode persisted OIDC signing key %q: %w", cur.Kid, dErr)
			}
			entry = loaded
		}
	}
	return &LocalES256Signer{store: store, current: entry, loadedAt: time.Now()}, nil
}

func es256PublicJWK(pub *ecdsa.PublicKey, kid string) (JSONWebKey, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return JSONWebKey{}, errors.New("invalid P-256 public key")
	}
	raw, err := (jose.JSONWebKey{
		Key:       pub,
		KeyID:     kid,
		Use:       "sig",
		Algorithm: "ES256",
	}).MarshalJSON()
	if err != nil {
		return JSONWebKey{}, fmt.Errorf("marshal ES256 JWK: %w", err)
	}
	var jwk JSONWebKey
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return JSONWebKey{}, fmt.Errorf("decode ES256 JWK: %w", err)
	}
	return jwk, nil
}

func decodeOIDCKeyPair(k storage.OIDCKeyPair) (es256KeyEntry, error) {
	priv, err := x509.ParseECPrivateKey(k.PrivateKey)
	if err != nil {
		return es256KeyEntry{}, err
	}
	pub := &priv.PublicKey
	if len(k.PublicKey) == 65 {
		if parsed, pErr := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), k.PublicKey); pErr == nil {
			pub = parsed
		}
	}
	jwk, err := es256PublicJWK(pub, k.Kid)
	if err != nil {
		return es256KeyEntry{}, err
	}
	return es256KeyEntry{
		kid:       k.Kid,
		priv:      priv,
		jwk:       jwk,
		expiresAt: k.Expiration,
	}, nil
}

// es256Kid is the key id of an ES256 key: the first 8 bytes of the SHA-256
// of its uncompressed public point, in hex. A verifier that pinned a kid
// from /jwks matches it whether the control plane or the operator made the key.
func es256Kid(uncompressedPub []byte) string {
	sum := sha256.Sum256(uncompressedPub)
	return hex.EncodeToString(sum[:8])
}

func generateES256KeyEntry() (es256KeyEntry, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return es256KeyEntry{}, fmt.Errorf("generate P-256 key: %w", err)
	}
	uncompressed, err := priv.PublicKey.Bytes()
	if err != nil || len(uncompressed) != 65 {
		return es256KeyEntry{}, fmt.Errorf("encode P-256 public key: %w", err)
	}
	kid := es256Kid(uncompressed)
	jwk, err := es256PublicJWK(&priv.PublicKey, kid)
	if err != nil {
		return es256KeyEntry{}, err
	}
	return es256KeyEntry{
		kid:  kid,
		priv: priv,
		jwk:  jwk,
	}, nil
}

// Rotate generates a new active ES256 signing key and retains the previous key
// in JWKS for gracePeriod so in-flight border JWTs remain verifiable.
func (s *LocalES256Signer) Rotate(gracePeriod time.Duration) (string, error) {
	next, err := generateES256KeyEntry()
	if err != nil {
		return "", err
	}
	if s.store != nil {
		privBytes, mErr := x509.MarshalECPrivateKey(next.priv)
		pubBytes, pErr := next.priv.PublicKey.Bytes()
		if mErr != nil || pErr != nil {
			return "", fmt.Errorf("failed to marshal rotated ES256 key")
		}
		if err := s.store.RotateOIDCKeys(context.Background(), next.kid, privBytes, pubBytes, gracePeriod); err != nil {
			return "", err
		}
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.current
	prev.expiresAt = now.Add(gracePeriod)
	var kept []es256KeyEntry
	for _, r := range s.retired {
		if now.Before(r.expiresAt) {
			kept = append(kept, r)
		}
	}
	if gracePeriod > 0 {
		kept = append(kept, prev)
	}
	s.retired = kept
	s.current = next
	s.loadedAt = now
	s.generation++
	return next.kid, nil
}

// SignJWT signs claims with the active ES256 key and sets the "kid" header.
func (s *LocalES256Signer) SignJWT(ctx context.Context, claims jwt.MapClaims) (string, error) {
	s.mu.RLock()
	active := s.current
	gen := s.generation
	stale := s.store != nil && time.Since(s.loadedAt) >= oidcKeyCacheTTL
	s.mu.RUnlock()

	if stale {
		cur, err := s.store.GetCurrentOIDCKey(ctx)
		if err != nil {
			logger.Warnw("Failed to refresh active OIDC signing key from store; using cached key", "kid", active.kid, "error", err)
		} else if cur != nil {
			loaded, dErr := decodeOIDCKeyPair(*cur)
			if dErr != nil {
				logger.Warnw("Failed to decode refreshed OIDC signing key; using cached key", "kid", cur.Kid, "error", dErr)
			} else {
				s.mu.Lock()
				if s.generation == gen {
					s.current = loaded
					s.loadedAt = time.Now()
					s.generation++
					active = loaded
				} else {
					// A concurrent Reload or Rotate installed a newer key while
					// this store read was in flight; use it instead of reverting.
					active = s.current
				}
				s.mu.Unlock()
			}
		}
	}

	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["kid"] = active.kid
	return tok.SignedString(active.priv)
}

// Reload refreshes the signer's cached active and retired ES256 keys from the
// store immediately (called after operator signing-key hot-reload so border
// JWTs switch to the new active kid without waiting for oidcKeyCacheTTL).
func (s *LocalES256Signer) Reload(ctx context.Context) error {
	if s == nil || s.store == nil {
		return nil
	}
	dbKeys, err := s.store.GetAllValidOIDCKeys(ctx)
	if err != nil {
		return fmt.Errorf("load valid OIDC keys: %w", err)
	}
	var current *es256KeyEntry
	var retired []es256KeyEntry
	for _, k := range dbKeys {
		entry, decErr := decodeOIDCKeyPair(k)
		if decErr != nil {
			return fmt.Errorf("decode OIDC key %q: %w", k.Kid, decErr)
		}
		if k.Expiration.IsZero() && current == nil {
			e := entry
			current = &e
		} else {
			retired = append(retired, entry)
		}
	}
	if current == nil {
		return errors.New("no active OIDC signing key in store")
	}
	s.mu.Lock()
	s.current = *current
	s.retired = retired
	s.loadedAt = time.Now()
	s.generation++
	s.mu.Unlock()
	return nil
}

// JWKS returns the active public key plus any retired keys still within their overlap grace window.
func (s *LocalES256Signer) JWKS(ctx context.Context) (*JSONWebKeySet, error) {
	if s.store != nil {
		dbKeys, err := s.store.GetAllValidOIDCKeys(ctx)
		if err != nil {
			logger.Warnw("Failed to load OIDC JWKS from store; falling back to cached keys", "error", err)
		} else if len(dbKeys) > 0 {
			keys := make([]JSONWebKey, 0, len(dbKeys))
			for _, k := range dbKeys {
				entry, dErr := decodeOIDCKeyPair(k)
				if dErr != nil {
					logger.Warnw("Skipping unreadable OIDC JWK from store", "kid", k.Kid, "error", dErr)
					continue
				}
				keys = append(keys, entry.jwk)
			}
			if len(keys) > 0 {
				return &JSONWebKeySet{Keys: keys}, nil
			}
		}
	}
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()

	keys := []JSONWebKey{s.current.jwk}
	for _, r := range s.retired {
		if now.Before(r.expiresAt) {
			keys = append(keys, r.jwk)
		}
	}
	return &JSONWebKeySet{Keys: keys}, nil
}

// RotateOIDCKey rotates the control plane's ES256 OIDC signing key when backed by LocalES256Signer.
func (s *Server) RotateOIDCKey(gracePeriod time.Duration) (string, error) {
	local, ok := s.oidcSigner.(*LocalES256Signer)
	if !ok {
		return "", errors.New("configured OIDCSigner does not support local key rotation")
	}
	return local.Rotate(gracePeriod)
}

func isValidHostHeader(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '.' && c != '-' && c != ':' && c != '[' && c != ']' {
			return false
		}
	}
	return true
}

// oidcIssuerURL returns the canonical OIDC issuer URL for this control plane:
// STSIssuerURL when the operator stated it, else this listener as the
// request reached it. Nothing is read from X-Forwarded-* headers: behind a
// TLS-terminating proxy the operator states the public URL (--sts-issuer-url,
// or --external-url on agentmesh-one), so that the issuer is one value for
// every client and not whatever a request claimed.
func (s *Server) oidcIssuerURL(r *http.Request) string {
	if iss := strings.TrimRight(strings.TrimSpace(s.config.STSIssuerURL), "/"); iss != "" {
		return iss
	}
	scheme := "http"
	if s.tlsReloader != nil {
		scheme = "https"
	}
	if r != nil {
		if r.TLS != nil {
			scheme = "https"
		}
		if host := strings.TrimSpace(r.Host); isValidHostHeader(host) {
			return scheme + "://" + host
		}
	}
	if s.listener != nil {
		return scheme + "://" + s.listener.Addr().String()
	}
	return scheme + "://" + s.config.ListenAddr
}

// HandleOpenIDConfiguration serves GET `/.well-known/openid-configuration`.
func (s *Server) HandleOpenIDConfiguration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	issuer := s.oidcIssuerURL(r)
	doc := map[string]any{
		"issuer":                                issuer,
		"jwks_uri":                              issuer + "/jwks",
		"authorization_endpoint":                issuer + "/oauth/authorize",
		"token_endpoint":                        issuer + "/oauth/token",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"ES256"},
		"grant_types_supported": []string{
			api.GrantTypeAuthorizationCode,
			api.GrantTypeTokenExchange,
		},
		"code_challenge_methods_supported": []string{"S256"},
		"claims_supported": []string{
			"iss", "sub", "aud", "exp", "iat", "jti", "act", "mesh_roles", "mesh_task",
		},
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(doc)
}

// HandleOAuthAuthorizationServer serves GET `/.well-known/oauth-authorization-server` (RFC 8414).
func (s *Server) HandleOAuthAuthorizationServer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	issuer := s.oidcIssuerURL(r)
	doc := api.OAuthAuthorizationServerMetadata{
		Issuer:                        issuer,
		AuthorizationEndpoint:         issuer + "/oauth/authorize",
		TokenEndpoint:                 issuer + "/oauth/token",
		JWKSURI:                       issuer + "/jwks",
		ResponseTypesSupported:        []string{"code"},
		GrantTypesSupported:           []string{api.GrantTypeAuthorizationCode, api.GrantTypeTokenExchange},
		CodeChallengeMethodsSupported: []string{"S256"},
		TokenEndpointAuthMethodsSupported: []string{
			"none",
			"client_secret_post",
			"private_key_jwt",
		},
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(doc)
}

// HandleJWKS serves GET `/jwks`.
func (s *Server) HandleJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	jwks, err := s.oidcSigner.JWKS(r.Context())
	if err != nil {
		logger.Errorw("Failed to build JWKS", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(jwks)
}

func (s *Server) allowNodeSTSRequest(peerID string) bool {
	if s.stsLimiter == nil {
		return true
	}
	return s.stsLimiter.Allow(peerID)
}

// revokedPruneMin is the smallest revocation set RevokeBiscuitID bothers to
// sweep for expired entries.
const revokedPruneMin = 64

// RevokeBiscuitID records a root Biscuit revocation ID (base64url-encoded) as
// revoked until expiry.
func (s *Server) RevokeBiscuitID(revocationID string, expiry time.Time) {
	if err := s.revokeBiscuitID(revocationID, expiry); err != nil {
		logger.Errorw("Failed to persist revoked biscuit ID in store", "revocation_id", revocationID, "error", err)
	}
}

func (s *Server) revokeBiscuitID(revocationID string, expiry time.Time) error {
	if revocationID == "" {
		return nil
	}
	if expiry.IsZero() {
		expiry = time.Now().Add(s.config.BiscuitTTL)
	}
	now := time.Now()
	s.revokedBiscuitsMu.Lock()
	// Expired entries also go on read; dropping them here too keeps the map
	// bounded when nothing polls /revocations.
	if len(s.revokedBiscuits) >= s.revokedPruneAt {
		for id, exp := range s.revokedBiscuits {
			if !now.Before(exp) {
				delete(s.revokedBiscuits, id)
			}
		}
		s.revokedPruneAt = max(revokedPruneMin, 2*len(s.revokedBiscuits))
	}
	s.revokedBiscuits[revocationID] = expiry
	s.revokedBiscuitsMu.Unlock()
	if s.store != nil {
		if err := s.store.SaveRevokedBiscuit(context.Background(), revocationID, expiry); err != nil {
			return fmt.Errorf("persist revoked biscuit %s: %w", revocationID, err)
		}
	}
	return nil
}

func extractRootRevocationID(rawToken []byte) (string, error) {
	b, err := biscuit.Unmarshal(rawToken)
	if err != nil {
		return "", err
	}
	ids := b.RevocationIds()
	if len(ids) == 0 {
		return "", errors.New("biscuit has no revocation IDs")
	}
	return base64.RawURLEncoding.EncodeToString(ids[0]), nil
}

// RevokeBiscuitToken extracts the root (block 0) RevocationId of rawToken and
// records it in the control plane's revocation set.
func (s *Server) RevokeBiscuitToken(rawToken []byte, expiry time.Time) (string, error) {
	revID, err := extractRootRevocationID(rawToken)
	if err != nil {
		return "", err
	}
	if err := s.revokeBiscuitID(revID, expiry); err != nil {
		logger.Errorw("Failed to persist revoked biscuit token in store", "revocation_id", revID, "error", err)
		return revID, err
	}
	return revID, nil
}

func (s *Server) cacheBannedNodeRevocationID(peerID string, rawBiscuit []byte) {
	if peerID == "" || len(rawBiscuit) == 0 {
		return
	}
	revID, err := extractRootRevocationID(rawBiscuit)
	if err != nil || revID == "" {
		return
	}
	s.revokedBiscuitsMu.Lock()
	s.bannedNodeRevIDs[peerID] = revID
	s.revokedBiscuitsMu.Unlock()
}

func (s *Server) clearBannedNodeRevocationID(peerID string) {
	if peerID == "" {
		return
	}
	s.revokedBiscuitsMu.Lock()
	delete(s.bannedNodeRevIDs, peerID)
	s.revokedBiscuitsMu.Unlock()
}

func (s *Server) listRevokedBiscuitIDs(ctx context.Context, bannedPeers []string) ([]string, error) {
	now := time.Now()
	set := make(map[string]bool)

	if s.store != nil {
		dbRev, err := s.store.ListRevokedBiscuits(ctx, now)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			logger.Errorw("Failed to list revoked biscuits from store", "error", err)
			return nil, fmt.Errorf("list revoked biscuits: %w", err)
		}
		for id := range dbRev {
			set[id] = true
		}
	}

	var missingPeers []string
	bannedPeerSet := make(map[string]bool, len(bannedPeers))
	for _, p := range bannedPeers {
		bannedPeerSet[p] = true
	}

	s.revokedBiscuitsMu.Lock()
	for id, exp := range s.revokedBiscuits {
		if now.Before(exp) {
			set[id] = true
		} else {
			delete(s.revokedBiscuits, id)
		}
	}
	for peerID := range s.bannedNodeRevIDs {
		if !bannedPeerSet[peerID] {
			delete(s.bannedNodeRevIDs, peerID)
		}
	}
	for _, peerID := range bannedPeers {
		if revID, ok := s.bannedNodeRevIDs[peerID]; ok {
			if revID != "" {
				set[revID] = true
			}
		} else {
			missingPeers = append(missingPeers, peerID)
		}
	}
	s.revokedBiscuitsMu.Unlock()

	for _, peerID := range missingPeers {
		n, err := s.store.GetNode(ctx, peerID)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				continue
			}
			return nil, err
		}
		var revID string
		if len(n.Biscuit) > 0 {
			revID, _ = extractRootRevocationID(n.Biscuit)
		}
		s.revokedBiscuitsMu.Lock()
		s.bannedNodeRevIDs[peerID] = revID
		s.revokedBiscuitsMu.Unlock()
		if revID != "" {
			set[revID] = true
		}
	}

	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}

func (s *Server) isBiscuitRevoked(ctx context.Context, revocationIDs [][]byte) (bool, error) {
	if len(revocationIDs) == 0 {
		return false, nil
	}
	now := time.Now()
	s.revokedBiscuitsMu.RLock()
	for _, rawID := range revocationIDs {
		encoded := base64.RawURLEncoding.EncodeToString(rawID)
		if exp, ok := s.revokedBiscuits[encoded]; ok && now.Before(exp) {
			s.revokedBiscuitsMu.RUnlock()
			return true, nil
		}
		for _, bannedRevID := range s.bannedNodeRevIDs {
			if bannedRevID != "" && bannedRevID == encoded {
				s.revokedBiscuitsMu.RUnlock()
				return true, nil
			}
		}
	}
	s.revokedBiscuitsMu.RUnlock()

	if s.store != nil {
		for _, rawID := range revocationIDs {
			encoded := base64.RawURLEncoding.EncodeToString(rawID)
			revoked, err := s.store.IsBiscuitRevoked(ctx, encoded, now)
			if err != nil {
				logger.Errorw("Failed to check biscuit revocation in store", "revocation_id", encoded, "error", err)
				return false, fmt.Errorf("failed to check biscuit revocation: %w", err)
			}
			if revoked {
				return true, nil
			}
		}
	}
	return false, nil
}

func (s *Server) configuredIssuers() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(iss string) {
		iss = strings.TrimSpace(iss)
		if iss != "" && !seen[iss] {
			seen[iss] = true
			out = append(out, iss)
		}
	}
	for _, iss := range strings.Split(s.config.OIDCIssuer, ",") {
		add(iss)
	}
	for iss := range s.workloadIssuers {
		add(iss)
	}
	for iss := range s.workloadEmailSuffixes {
		add(iss)
	}
	s.providersMu.RLock()
	for iss := range s.providers {
		add(iss)
	}
	s.providersMu.RUnlock()
	return out
}

func (s *Server) checkBiscuitRevocationAndBans(ctx context.Context, claims *identity.VerifiedBiscuitClaims) (int, error) {
	revoked, err := s.isBiscuitRevoked(ctx, claims.RevocationIDs)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if revoked {
		return http.StatusForbidden, errors.New("caller biscuit is revoked")
	}
	now := time.Now()
	seenPeers := make(map[string]struct{}, 3)
	for _, h := range claims.HWKeyHashes() {
		revoked, err := s.store.IsHWKeyRevoked(ctx, h[:], now)
		if err != nil {
			return http.StatusInternalServerError, fmt.Errorf("failed to check hardware key revocation: %w", err)
		}
		if revoked {
			return http.StatusForbidden, errors.New("hardware key is revoked")
		}
	}
	for _, rawPeerID := range []string{claims.NodePeerID, claims.ActorNodePeerID, claims.ClientPeerID} {
		if rawPeerID == "" {
			continue
		}
		pID, err := peer.Decode(rawPeerID)
		if err != nil {
			return http.StatusForbidden, fmt.Errorf("invalid peer ID %q: %w", rawPeerID, err)
		}
		canonical := pID.String()
		if _, dup := seenPeers[canonical]; dup {
			continue
		}
		seenPeers[canonical] = struct{}{}
		if s.fipsActive() {
			if err := fipsp2p.ValidateInlinePeerID(pID, true); err != nil {
				return http.StatusForbidden, fmt.Errorf("peer %s public key is not FIPS 140-3 compliant: %w", canonical, err)
			}
		}
		banned, err := s.store.IsNodeBanned(ctx, canonical)
		if err != nil {
			return http.StatusInternalServerError, fmt.Errorf("failed to check node ban: %w", err)
		}
		if banned {
			return http.StatusForbidden, fmt.Errorf("peer %s is banned", canonical)
		}
		nodeRec, err := s.store.GetNode(ctx, canonical)
		if err != nil {
			if !errors.Is(err, storage.ErrNotFound) {
				return http.StatusInternalServerError, fmt.Errorf("failed to load node %s: %w", canonical, err)
			}
			continue
		}
		if err := nodeRec.CheckAdmission(now); err != nil {
			return http.StatusForbidden, fmt.Errorf("peer %s is not admitted: %w", canonical, err)
		}
		if s.fipsActive() {
			pubKey, keyErr := crypto.UnmarshalPublicKey(nodeRec.PublicKey)
			if keyErr != nil {
				return http.StatusForbidden, fmt.Errorf("peer %s has invalid stored public key: %w", canonical, keyErr)
			}
			if keyErr := fipsp2p.ValidatePublicKey(pubKey, true); keyErr != nil {
				return http.StatusForbidden, fmt.Errorf("peer %s public key is not FIPS 140-3 compliant: %w", canonical, keyErr)
			}
		}
		if len(nodeRec.HWKeyHash) == sha256.Size {
			revoked, rErr := s.store.IsHWKeyRevoked(ctx, nodeRec.HWKeyHash, now)
			if rErr != nil {
				return http.StatusInternalServerError, fmt.Errorf("failed to check hardware key revocation for peer %s: %w", canonical, rErr)
			}
			if revoked {
				return http.StatusForbidden, fmt.Errorf("hardware key of peer %s is revoked", canonical)
			}
		}
		if nodeRec.OwnerID != "" {
			owner, uErr := s.store.GetUser(ctx, nodeRec.OwnerID)
			if uErr != nil && !errors.Is(uErr, storage.ErrNotFound) {
				logger.Errorw("Failed to load owner for biscuit ban check", "peer_id", canonical, "owner_id", nodeRec.OwnerID, "error", uErr)
				return http.StatusInternalServerError, fmt.Errorf("failed to load owner of peer %s: %w", canonical, uErr)
			}
			if owner != nil && owner.Issuer != "" {
				if ownerBanned, bErr := s.store.IsIdentityBanned(ctx, owner.IdentityKey()); bErr != nil {
					return http.StatusInternalServerError, fmt.Errorf("failed to check owner ban: %w", bErr)
				} else if ownerBanned {
					return http.StatusForbidden, fmt.Errorf("owner of peer %s is banned", canonical)
				}
			}
		}
		if nodeRec.ClaimsJSON != "" {
			var storedClaims jwt.MapClaims
			if json.Unmarshal([]byte(nodeRec.ClaimsJSON), &storedClaims) == nil {
				if key := oidcIdentityKey(storedClaims); key != "" {
					if idBanned, bErr := s.store.IsIdentityBanned(ctx, key); bErr != nil {
						return http.StatusInternalServerError, fmt.Errorf("failed to check identity ban: %w", bErr)
					} else if idBanned {
						return http.StatusForbidden, fmt.Errorf("identity of peer %s is banned", canonical)
					}
				}
			}
		}
	}
	if claims.User != "" {
		user, uErr := s.store.GetUser(ctx, claims.User)
		if uErr != nil && !errors.Is(uErr, storage.ErrNotFound) {
			logger.Errorw("Failed to load user for biscuit ban check", "user", claims.User, "error", uErr)
			return http.StatusInternalServerError, fmt.Errorf("failed to load user %s: %w", claims.User, uErr)
		}
		if user != nil && user.Issuer != "" {
			if banned, bErr := s.store.IsIdentityBanned(ctx, user.IdentityKey()); bErr != nil {
				return http.StatusInternalServerError, fmt.Errorf("failed to check user ban: %w", bErr)
			} else if banned {
				return http.StatusForbidden, fmt.Errorf("user %s is banned", claims.User)
			}
		}
		for _, iss := range s.configuredIssuers() {
			if banned, bErr := s.store.IsIdentityBanned(ctx, iss+"|"+claims.User); bErr != nil {
				return http.StatusInternalServerError, fmt.Errorf("failed to check identity ban: %w", bErr)
			} else if banned {
				return http.StatusForbidden, fmt.Errorf("user %s is banned", claims.User)
			}
		}
	}
	return http.StatusOK, nil
}

// HandleRevocations serves GET `/revocations` (mesh protocol, binary protobuf).
func (s *Server) HandleRevocations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.admittedNodeWithChallenge(w, r, api.RevocationsChallenge) == nil {
		return
	}
	ctx := r.Context()
	// Snapshot the revocation head BEFORE reading DB sets so revocation_head_seq
	// never leads the returned revocation entries.
	epoch, _, revSeq, revHash, err := s.directoryEpochSnapshot(ctx)
	if err != nil {
		logger.Errorf("Failed to load revocation head for /revocations: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	bannedPeers, err := s.store.ListBannedPeerIDs(ctx)
	if err != nil {
		logger.Errorw("Failed to retrieve banned peers for /revocations", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	revocationIDs, err := s.listRevokedBiscuitIDs(ctx, bannedPeers)
	if err != nil {
		logger.Errorw("Failed to retrieve revoked biscuit IDs for /revocations", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	revokedHWMap, err := s.store.ListRevokedHWKeys(ctx, now)
	if err != nil {
		logger.Errorf("Failed to retrieve revoked hardware keys for /revocations: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	revokedHWHashes := make([][]byte, 0, len(revokedHWMap))
	for h := range revokedHWMap {
		hCopy := make([]byte, sha256.Size)
		copy(hCopy, h[:])
		revokedHWHashes = append(revokedHWHashes, hCopy)
	}
	sort.Slice(revokedHWHashes, func(i, j int) bool {
		return string(revokedHWHashes[i]) < string(revokedHWHashes[j])
	})

	nodes, nErr := s.store.ListNodes(ctx, storage.NodeFilter{States: []storage.NodeState{storage.NodeAdmitted}, Now: now})
	if nErr != nil {
		logger.Errorf("Failed to list nodes for /revocations tier downgrades: %v", nErr)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	var downgraded []*api.PeerTierDowngrade
	for i := range nodes {
		if nodes[i].AuditorTierFloor != api.HardwareTier_HARDWARE_TIER_UNSPECIFIED {
			downgraded = append(downgraded, &api.PeerTierDowngrade{
				PeerId:           nodes[i].PeerID,
				DowngradedHwTier: nodes[i].AuditorTierFloor,
			})
		}
	}
	sort.Slice(downgraded, func(i, j int) bool {
		return downgraded[i].PeerId < downgraded[j].PeerId
	})

	bannedIdentities, bErr := s.store.ListBannedIdentities(ctx)
	if bErr != nil {
		logger.Errorf("Failed to list banned identities for /revocations: %v", bErr)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	seenSubjectDigests := make(map[[sha256.Size]byte]struct{}, len(bannedIdentities))
	revokedSubjectDigests := make([][]byte, 0, len(bannedIdentities))
	for _, idKey := range bannedIdentities {
		iss, sub, ok := strings.Cut(idKey, "|")
		if !ok {
			continue
		}
		d, dErr := api.SubjectRevocationDigest(iss, sub)
		if dErr != nil {
			continue
		}
		if _, dup := seenSubjectDigests[d]; dup {
			continue
		}
		seenSubjectDigests[d] = struct{}{}
		dCopy := make([]byte, sha256.Size)
		copy(dCopy, d[:])
		revokedSubjectDigests = append(revokedSubjectDigests, dCopy)
	}
	sort.Slice(revokedSubjectDigests, func(i, j int) bool {
		return string(revokedSubjectDigests[i]) < string(revokedSubjectDigests[j])
	})

	revokedIntermediates, err := s.mergedRevokedIntermediateKeyIDs(ctx, now)
	if err != nil {
		logger.Errorf("Failed to load revoked intermediate key IDs for /revocations: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	resp := &api.RevocationsResponse{
		RevocationIds:             revocationIDs,
		BannedPeerIds:             bannedPeers,
		RevokedHwKeyHashes:        revokedHWHashes,
		RevokedSubjectDigests:     revokedSubjectDigests,
		RevokedIntermediateKeyIds: revokedIntermediates,
		DowngradedPeerTiers:       downgraded,
		QuorumEpoch:               epoch,
		RevocationHeadSeq:         revSeq,
		RevocationHeadHash:        revHash,
	}
	signer, signingKeyID, err := s.signerFor(ctx, PurposeRevocationsResponse)
	if err != nil {
		logger.Errorf("Failed to load signing key for /revocations: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if err := api.SignRevocationsResponse(resp, signingKeyID, signer, time.Now()); err != nil {
		logger.Errorf("Failed to sign /revocations response: %v", err)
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

// HandleTokenExchange serves stateless HTTP POST `/token/exchange` (mesh protocol).
// It verifies the calling agentmesh-node's Biscuit + PoP challenge, verifies the
// inbound subject JWT, resolves subject roles from mesh policy, and mints a
// short-lived Delegated Session Biscuit with zero database writes.
func (s *Server) HandleTokenExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nodeRecord, err := s.admittedNode(r)
	if err != nil {
		writeStoreUnavailable(w, r, err)
		return
	}
	if nodeRecord == nil {
		writeChallengeError(w, "Unauthorized: node credential required")
		return
	}
	if nodeRecord.Role == api.RoleRouter {
		http.Error(w, "Forbidden: router credentials cannot exchange tokens", http.StatusForbidden)
		return
	}
	if !s.allowNodeSTSRequest(nodeRecord.PeerID) {
		http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read body", http.StatusBadRequest)
		return
	}
	defer func() { _ = r.Body.Close() }()

	var req api.TokenExchangeRequest
	if err := proto.Unmarshal(body, &req); err != nil {
		http.Error(w, "Invalid request format", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.SubjectToken) == "" {
		http.Error(w, "subject_token is required", http.StatusBadRequest)
		return
	}

	nodePubKey, err := crypto.UnmarshalPublicKey(nodeRecord.PublicKey)
	if err != nil {
		logger.Errorw("Corrupted public key stored for node", "peer_id", nodeRecord.PeerID, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if err := fipsp2p.ValidatePublicKey(nodePubKey, s.fipsActive()); err != nil {
		logger.Warnw("Token exchange rejected non-FIPS public key", "peer_id", nodeRecord.PeerID, "error", err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	challengePayload := api.TokenExchangeChallenge(nodeRecord.PeerID, req.ChallengeUnixMs)
	if err := verifyFreshChallenge(nodePubKey, challengePayload, req.ChallengeUnixMs, req.ChallengeSignature); err != nil {
		logger.Warnw("Token exchange challenge verification failed", "peer_id", nodeRecord.PeerID, "error", err)
		writeChallengeError(w, "Invalid token exchange challenge: "+err.Error())
		return
	}

	actorPeerID, err := peer.Decode(nodeRecord.PeerID)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	exchangeNow := time.Now()
	// Check persisted enrolled actor hardware key revocation BEFORE processing
	// any newly supplied ActorHardwareEvidence so a revoked actor cannot swap keys.
	if len(nodeRecord.HWKeyHash) == sha256.Size {
		if revoked, rErr := s.store.IsHWKeyRevoked(r.Context(), nodeRecord.HWKeyHash, exchangeNow); rErr != nil {
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		} else if revoked {
			http.Error(w, "Actor hardware key is revoked", http.StatusForbidden)
			return
		}
	}
	if req.ActorHardwareEvidence != nil || req.SubjectHardwareEvidence != nil {
		if err := s.checkHWChallengeNotSeen(challengePayload, exchangeNow); err != nil {
			writeChallengeError(w, "Invalid token exchange challenge: "+err.Error())
			return
		}
	}

	actorHW := PostureFromEnrolledNode(nodeRecord)
	if req.ActorHardwareEvidence != nil {
		freshActor, hwErr := s.VerifyHardwareEvidence(r.Context(), req.ActorHardwareEvidence, HardwareBindingNonceActor(challengePayload), exchangeNow)
		if hwErr != nil {
			http.Error(w, "Actor hardware attestation failed: "+hwErr.Error(), http.StatusForbidden)
			return
		}
		if nodeRecord.AuditorTierFloor != api.HardwareTier_HARDWARE_TIER_UNSPECIFIED &&
			api.HardwareTierRank(nodeRecord.AuditorTierFloor) > api.HardwareTierRank(freshActor.Tier) {
			freshActor.Tier = nodeRecord.AuditorTierFloor
		}
		actorHW = freshActor
	}
	if len(actorHW.HWKeyHash) == sha256.Size {
		if revoked, rErr := s.store.IsHWKeyRevoked(r.Context(), actorHW.HWKeyHash, exchangeNow); rErr != nil {
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		} else if revoked {
			http.Error(w, "Actor hardware key is revoked", http.StatusForbidden)
			return
		}
	}
	subjTokDigest := sha256.Sum256([]byte(req.SubjectToken))
	subjectHW, err := s.VerifyHardwareEvidence(r.Context(), req.SubjectHardwareEvidence, HardwareBindingNonceSubject(challengePayload, subjTokDigest[:]), exchangeNow)
	if err != nil {
		http.Error(w, "Subject hardware attestation failed: "+err.Error(), http.StatusForbidden)
		return
	}
	if req.SubjectHardwareEvidence != nil &&
		((len(actorHW.HWKeyHash) == sha256.Size && bytes.Equal(subjectHW.HWKeyHash, actorHW.HWKeyHash)) ||
			(len(nodeRecord.HWKeyHash) == sha256.Size && bytes.Equal(subjectHW.HWKeyHash, nodeRecord.HWKeyHash))) {
		http.Error(w, "Subject hardware attestation cannot reuse the carrying actor node's hardware key", http.StatusForbidden)
		return
	}
	if len(subjectHW.HWKeyHash) == sha256.Size {
		if revoked, rErr := s.store.IsHWKeyRevoked(r.Context(), subjectHW.HWKeyHash, exchangeNow); rErr != nil {
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		} else if revoked {
			http.Error(w, "Subject hardware key is revoked", http.StatusForbidden)
			return
		}
	}

	var commitHWChallenge func() error
	if req.ActorHardwareEvidence != nil || req.SubjectHardwareEvidence != nil {
		commitHWChallenge = func() error {
			return s.consumeHWChallengeOnce(challengePayload, exchangeNow)
		}
	}

	biscuitData, biscuitExpiry, subjectID, resolvedRoles, attestedClaims, status, err := s.mintDelegatedBiscuitFromJWTWithHardware(
		r.Context(),
		req.SubjectToken,
		actorPeerID,
		subjectHW,
		actorHW,
		req.TaskRule,
		req.Seal,
		0,
		true,
		commitHWChallenge,
	)
	if err != nil {
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"endpoint", "/token/exchange",
			"decision", "deny",
			"actor_node", nodeRecord.PeerID,
			"reason", err.Error(),
		)
		http.Error(w, err.Error(), status)
		return
	}

	logger.Infow("Border Crossing",
		"direction", "inbound",
		"endpoint", "/token/exchange",
		"decision", "allow",
		"actor_node", nodeRecord.PeerID,
		"subject", subjectID,
		"roles", resolvedRoles,
		"claims", api.FormatClaims(attestedClaims),
		"expire_time", biscuitExpiry.UTC().Format(time.RFC3339),
	)

	resp := &api.TokenExchangeResponse{
		BiscuitToken: biscuitData,
		ExpireTime:   timestamppb.New(biscuitExpiry),
		Roles:        resolvedRoles,
		Subject:      subjectID,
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

func (s *Server) mintDelegatedBiscuitFromJWT(
	ctx context.Context,
	subjectJWT string,
	actorPeerID peer.ID,
	taskRule *api.TaskAuthorizationRule,
	seal bool,
	requestedTTLSeconds int64,
	allowWorkload bool,
) ([]byte, time.Time, string, []string, map[string][]string, int, error) {
	now := time.Now().UTC()
	var actorHW *identity.HardwarePosture
	if actorPeerID != "" {
		if nodeRec, err := s.store.GetNode(ctx, actorPeerID.String()); err == nil && nodeRec != nil {
			actorHW = PostureFromEnrolledNode(nodeRec)
		}
	}
	if actorHW == nil {
		actorHW = SoftwareOnlyPosture(now)
	}
	return s.mintDelegatedBiscuitFromJWTWithHardware(ctx, subjectJWT, actorPeerID, SoftwareOnlyPosture(now), actorHW, taskRule, seal, requestedTTLSeconds, allowWorkload, nil)
}

func (s *Server) mintDelegatedBiscuitFromJWTWithHardware(
	ctx context.Context,
	subjectJWT string,
	actorPeerID peer.ID,
	subjectHW *identity.HardwarePosture,
	actorHW *identity.HardwarePosture,
	taskRule *api.TaskAuthorizationRule,
	seal bool,
	requestedTTLSeconds int64,
	allowWorkload bool,
	commitHWChallenge func() error,
) ([]byte, time.Time, string, []string, map[string][]string, int, error) {
	verifyCtx, cancel := context.WithTimeout(ctx, JWTVerificationTimeout)
	defer cancel()

	claims, token, err := identity.VerifyJWT(verifyCtx, subjectJWT, s.config.AllowedAudiences, s.getProviders())
	if err != nil {
		return nil, time.Time{}, "", nil, nil, http.StatusUnauthorized, errors.New(s.jwtRefusalMessage(err))
	}
	if !allowWorkload && s.isWorkloadClaims(claims) {
		return nil, time.Time{}, "", nil, nil, http.StatusForbidden, errWorkloadIdentity
	}
	if verifiedEmail(claims) == "" {
		delete(claims, "email")
	}

	subjectKey := oidcIdentityKey(claims)
	if subjectKey != "" {
		banned, err := s.store.IsIdentityBanned(ctx, subjectKey)
		if err != nil {
			logger.Errorw("Failed to check identity ban", "identity", subjectKey, "error", err)
			return nil, time.Time{}, "", nil, nil, http.StatusInternalServerError, errors.New("internal server error")
		}
		if banned {
			return nil, time.Time{}, "", nil, nil, http.StatusForbidden, errors.New("identity is banned")
		}
	}
	if commitHWChallenge != nil {
		if err := commitHWChallenge(); err != nil {
			return nil, time.Time{}, "", nil, nil, http.StatusUnauthorized, errors.New("invalid token exchange challenge: " + err.Error())
		}
	}

	subjectPrincipal := verifiedEmail(claims)
	if subjectPrincipal == "" {
		if sub, _ := claims["sub"].(string); sub != "" {
			subjectPrincipal = sub
		} else {
			subjectPrincipal = subjectKey
		}
	}

	policyRoles, bindings, err := s.store.GetMeshPolicy(ctx)
	if err != nil && err != storage.ErrNotFound {
		logger.Errorw("Failed to load mesh policy for token exchange", "error", err)
		return nil, time.Time{}, "", nil, nil, http.StatusInternalServerError, errors.New("internal server error")
	}

	attestedClaims, err := s.extractPolicyClaims(ctx, claims, bindings, subjectPrincipal)
	if err != nil {
		logger.Errorw("Failed to load attested claims for token exchange", "error", err)
		return nil, time.Time{}, "", nil, nil, http.StatusInternalServerError, errors.New("internal server error")
	}

	// Pass empty peerID so node:<peer> bindings on the origin node never leak to the delegated subject.
	rawRoles := resolveRolesWithHW("", claims, bindings, true, subjectHW, actorHW)
	var resolvedRoles []string
	for _, r := range rawRoles {
		if r == api.RoleRouter {
			continue
		}
		resolvedRoles = append(resolvedRoles, r)
	}
	sort.Strings(resolvedRoles)

	now := time.Now()
	ttl := s.config.DelegatedBiscuitTTL
	if ttl <= 0 || ttl > s.config.BiscuitTTL {
		ttl = s.config.BiscuitTTL
	}
	if requestedTTLSeconds > 0 {
		reqDur := time.Duration(requestedTTLSeconds) * time.Second
		if reqDur < ttl {
			ttl = reqDur
		}
	}
	biscuitExpiry := now.Add(ttl)
	if !token.Expiry.IsZero() && token.Expiry.Before(biscuitExpiry) {
		biscuitExpiry = token.Expiry
	}

	// Reject premature TokenExchangeRequest.seal=true on taint-governed roles,
	// taint TARs, or meshes with flow-role-classified egress destinations
	// (enclave must retain an unsealed working handle to append runtime taint
	// blocks and seal only outbound wire copies).
	if seal {
		taintGoverned := taskRuleHasRuntimeTaint(taskRule)
		if !taintGoverned {
			for _, pr := range policyRoles {
				if pr != nil && slices.Contains(resolvedRoles, pr.Name) && len(pr.GetAllowedDeclassifierKeyHashes()) > 0 {
					taintGoverned = true
					break
				}
			}
		}
		if !taintGoverned {
			egressDests, egErr := s.store.GetEgressDestinations(ctx)
			if egErr != nil && !errors.Is(egErr, storage.ErrNotFound) {
				logger.Errorf("Failed to load egress destinations for seal check: %v", egErr)
				return nil, time.Time{}, "", nil, nil, http.StatusInternalServerError, errors.New("internal server error")
			}
			for _, d := range egressDests {
				if d != nil && len(d.GetFlowRoles()) > 0 {
					taintGoverned = true
					break
				}
			}
		}
		if taintGoverned {
			return nil, time.Time{}, "", nil, nil, http.StatusBadRequest, errors.New("cannot seal delegated biscuit at mint time for taint-governed roles; enclave seals outbound wire copies")
		}
	}

	signer, rootKeyID, err := s.signerForMintRequest(ctx, resolvedRoles, subjectHW, actorHW, nil, claims, attestedClaims, policyRoles)
	if err != nil {
		logger.Errorf("Failed to retrieve signing key for delegated biscuit: %v", err)
		return nil, time.Time{}, "", nil, nil, http.StatusInternalServerError, errors.New("internal server error")
	}
	biscuitExpiry, err = s.clampExpiryForIssuer(ctx, rootKeyID, biscuitExpiry, now)
	if err != nil {
		logger.Errorf("Delegated biscuit issuer ceiling rejected expiry: %v", err)
		return nil, time.Time{}, "", nil, nil, http.StatusInternalServerError, errors.New("internal server error")
	}
	biscuitData, err := identity.MintDelegatedBiscuitTokenWithSigner(signer, rootKeyID, claims, actorPeerID, biscuitExpiry, resolvedRoles, policyRoles, attestedClaims, subjectHW, actorHW, taskRule, seal)
	if err != nil {
		logger.Errorw("Delegated Biscuit minting failed", "actor_node", actorPeerID.String(), "error", err)
		return nil, time.Time{}, "", nil, nil, http.StatusBadRequest, fmt.Errorf("failed to mint delegated biscuit: %w", err)
	}
	if taskRule != nil {
		biscuitExpiry = api.EffectiveTARExpiration(biscuitExpiry, []*api.TaskAuthorizationRule{taskRule})
	}
	return biscuitData, biscuitExpiry, subjectPrincipal, resolvedRoles, attestedClaims, http.StatusOK, nil
}

// HandleSTSToken serves stateless HTTP POST `/sts/token` (mesh protocol).
// It authenticates the calling egress agentmesh-node via Biscuit + PoP challenge,
// verifies the caller's Biscuit + appended tar_block chain against standing
// mesh policy and egress://<destination>, and mints a short-lived ES256 JWT.
func (s *Server) HandleSTSToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nodeRecord, err := s.admittedNode(r)
	if err != nil {
		writeStoreUnavailable(w, r, err)
		return
	}
	if nodeRecord == nil {
		writeChallengeError(w, "Unauthorized: node credential required")
		return
	}
	if nodeRecord.Role == api.RoleRouter {
		http.Error(w, "Forbidden: router credentials cannot mint STS tokens", http.StatusForbidden)
		return
	}
	if !s.allowNodeSTSRequest(nodeRecord.PeerID) {
		http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read body", http.StatusBadRequest)
		return
	}
	defer func() { _ = r.Body.Close() }()

	var req api.STSTokenRequest
	if err := proto.Unmarshal(body, &req); err != nil {
		http.Error(w, "Invalid request format", http.StatusBadRequest)
		return
	}
	if len(req.Biscuit) == 0 {
		http.Error(w, "biscuit is required", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.Destination) == "" {
		http.Error(w, "destination is required", http.StatusBadRequest)
		return
	}

	nodePubKey, err := crypto.UnmarshalPublicKey(nodeRecord.PublicKey)
	if err != nil {
		logger.Errorw("Corrupted public key stored for node", "peer_id", nodeRecord.PeerID, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if err := fipsp2p.ValidatePublicKey(nodePubKey, s.fipsActive()); err != nil {
		logger.Warnw("STS token rejected non-FIPS public key", "peer_id", nodeRecord.PeerID, "error", err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	challengePayload := api.STSTokenChallenge(nodeRecord.PeerID, req.ChallengeUnixMs)
	if err := verifyFreshChallenge(nodePubKey, challengePayload, req.ChallengeUnixMs, req.ChallengeSignature); err != nil {
		logger.Warnw("STS token challenge verification failed", "peer_id", nodeRecord.PeerID, "error", err)
		writeChallengeError(w, "Invalid STS token challenge: "+err.Error())
		return
	}

	// Check calling egress node's hardware key revocation and served_by
	// hardware posture constraints before minting a border JWT.
	egressNodeHW := PostureFromEnrolledNode(nodeRecord)
	if len(egressNodeHW.HWKeyHash) == sha256.Size {
		if revoked, rErr := s.store.IsHWKeyRevoked(r.Context(), egressNodeHW.HWKeyHash, time.Now()); rErr != nil {
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		} else if revoked {
			logSTSDenyBeforeBiscuit(nodeRecord.PeerID, &req, "calling egress node hardware key is revoked")
			http.Error(w, "Calling node hardware key is revoked", http.StatusForbidden)
			return
		}
	}

	// Strictly normalize and validate destination (stripping "egress://"
	// case-insensitively and validating hostname grammar) so unnormalized
	// strings like "EGRESS://host" or "host/" can never bypass served_by,
	// audience resolution, or FlowRole taint enforcement.
	destHost, destErr := normalizeAndValidateSTSDestination(req.Destination)
	if destErr != nil {
		logSTSDenyBeforeBiscuit(nodeRecord.PeerID, &req, destErr.Error())
		http.Error(w, destErr.Error(), http.StatusBadRequest)
		return
	}
	egressList, err := s.store.GetEgressDestinations(r.Context())
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		logger.Errorw("STS token refused: egress policy not read", "actor_node", nodeRecord.PeerID, "destination", destHost, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	var targetEgress *api.EgressDestination
	for _, d := range egressList {
		if d != nil && d.GetName() == destHost {
			targetEgress = d
			if len(d.GetServedBy()) > 0 {
				callingRoles := s.nodeRoles(r.Context(), nodeRecord)
				if !api.EgressServedByWithHardware(d, callingRoles, nodeRecord.Labels, egressNodeHW.Tier, egressNodeHW.CapMask) {
					reason := fmt.Sprintf("calling node %s is not in served_by for egress://%s", nodeRecord.PeerID, destHost)
					logSTSDenyBeforeBiscuit(nodeRecord.PeerID, &req, reason)
					http.Error(w, reason, http.StatusForbidden)
					return
				}
			}
			break
		}
	}

	audience, audErr := resolveEgressAudience(egressList, destHost, req.Audience)
	if audErr != nil {
		logSTSDenyBeforeBiscuit(nodeRecord.PeerID, &req, audErr.Error())
		http.Error(w, audErr.Error(), http.StatusForbidden)
		return
	}

	// Fail closed: every outbound /sts/token border JWT mint targets at least
	// FLOW_ROLE_EXTERNAL_EGRESS unless the configured EgressDestination
	// specifies explicit FlowRoles.
	egressFlowRoles := []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS}
	if targetEgress != nil && len(targetEgress.GetFlowRoles()) > 0 {
		egressFlowRoles = targetEgress.GetFlowRoles()
	}
	claims, status, err := s.authorizeBiscuitForEgressWithTaint(r.Context(), req.Biscuit, destHost, egressList, nodeRecord.PeerID, egressFlowRoles, req.GetPayloadSha256())
	if err == nil && claims.NodePeerID != "" && len(claims.TaskRules) == 0 {
		clientPID, decErr := peer.Decode(claims.ClientPeerID)
		nodePID, nodeDecErr := peer.Decode(nodeRecord.PeerID)
		if decErr != nil || nodeDecErr != nil || clientPID != nodePID {
			status = http.StatusForbidden
			err = errors.New("cross-node /sts/token requires a delegated or task-attenuated biscuit; unattenuated standing member biscuits from another peer are refused")
		}
	}
	if err != nil {
		clientPeerID := ""
		if claims != nil {
			clientPeerID = claims.ClientPeerID
		}
		logger.Infow("Border Crossing",
			"direction", "outbound",
			"endpoint", "/sts/token",
			"decision", "deny",
			"actor_node", nodeRecord.PeerID,
			"client_peer_id", clientPeerID,
			"audience", audience,
			"destination", destHost,
			"reason", err.Error(),
		)
		http.Error(w, err.Error(), status)
		return
	}

	now := time.Now()
	ttl := s.config.STSTokenTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if ttl > maxSTSTokenTTL {
		ttl = maxSTSTokenTTL
	}
	jwtExpiry := now.Add(ttl)
	if !claims.Expiration.IsZero() && claims.Expiration.Before(jwtExpiry) {
		jwtExpiry = claims.Expiration
	}
	if !now.Before(jwtExpiry) {
		http.Error(w, "Biscuit token is expired", http.StatusForbidden)
		return
	}

	jti, err := newUUIDv4()
	if err != nil {
		logger.Errorw("Failed to generate STS token JTI", "peer_id", nodeRecord.PeerID, "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	subject := claims.Principal()
	taskName := claims.InnermostTaskName()
	jwtClaims := jwt.MapClaims{
		"iss":        s.oidcIssuerURL(r),
		"sub":        subject,
		"aud":        audience,
		"act":        map[string]any{"sub": nodeRecord.PeerID},
		"mesh_roles": claims.Roles,
		"iat":        now.Unix(),
		"exp":        jwtExpiry.Unix(),
		"jti":        jti,
	}
	if taskName != "" {
		jwtClaims["mesh_task"] = taskName
	}
	if meshClaims := api.ClaimsForBorderJWT(claims.Claims); len(meshClaims) > 0 {
		jwtClaims["mesh_claims"] = meshClaims
	}
	if len(claims.Labels) > 0 {
		jwtClaims["mesh_labels"] = claims.Labels
	}
	// Project non-declarable hardware assurance posture into the outbound ES256
	// border JWT for GCP WIF CEL and AWS IAM Session Policy enforcement.
	jwtClaims["mesh_hw_tier"] = api.HardwareTierName(claims.HWTier)
	jwtClaims["mesh_effective_hw_tier"] = api.HardwareTierName(claims.EffectiveHWTier)
	jwtClaims["mesh_effective_hw_rank"] = claims.EffectiveHWRank
	if claims.ActorNodePeerID != "" {
		jwtClaims["mesh_actor_hw_tier"] = api.HardwareTierName(claims.ActorHWTier)
	}
	if claims.HWFamily != "" {
		jwtClaims["mesh_hw_family"] = claims.HWFamily
	}
	if len(claims.HWKeyHash) == sha256.Size {
		jwtClaims["mesh_hw_key_hash"] = hex.EncodeToString(claims.HWKeyHash)
	}
	if len(claims.TupleDigest) == sha256.Size {
		jwtClaims["mesh_tuple_digest"] = hex.EncodeToString(claims.TupleDigest)
	}

	signedJWT, err := s.oidcSigner.SignJWT(r.Context(), jwtClaims)
	if err != nil {
		logger.Errorw("Failed to sign outbound STS JWT", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	logger.Infow("Border Crossing",
		"direction", "outbound",
		"endpoint", "/sts/token",
		"decision", "allow",
		"actor_node", nodeRecord.PeerID,
		"client_peer_id", claims.ClientPeerID,
		"subject", subject,
		"audience", audience,
		"destination", destHost,
		"claims", api.FormatClaims(claims.Claims),
		"labels", api.FormatLabels(claims.Labels),
		"task", taskName,
		"jti", jti,
		"expire_time", jwtExpiry.UTC().Format(time.RFC3339),
	)

	resp := &api.STSTokenResponse{
		Jwt:        signedJWT,
		ExpireTime: timestamppb.New(jwtExpiry),
		Subject:    subject,
		Roles:      claims.Roles,
		TaskName:   taskName,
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

// logSTSDenyBeforeBiscuit writes the Border Crossing deny line for a /sts/token
// refusal that happens after the calling node's PoP challenge has verified but
// before the caller's Biscuit is checked (served_by and audience). actor_node is
// proven at that point; client_peer_id is left empty because nothing in the
// Biscuit has been verified yet, and audience is the one the caller requested.
func logSTSDenyBeforeBiscuit(actorNode string, req *api.STSTokenRequest, reason string) {
	logger.Infow("Border Crossing",
		"direction", "outbound",
		"endpoint", "/sts/token",
		"decision", "deny",
		"actor_node", actorNode,
		"client_peer_id", "",
		"audience", req.GetAudience(),
		"destination", req.GetDestination(),
		"reason", reason,
	)
}

// pinnedEgressAudience returns the audience that the broker of d pins, or ""
// when d has no broker that takes a border JWT.
func pinnedEgressAudience(d *api.EgressDestination) string {
	if aud := strings.TrimSpace(d.GetBroker().GetOidcFederation().GetAudience()); aud != "" {
		return aud
	}
	if strings.TrimSpace(d.GetBroker().GetAwsAssumeRole().GetRoleArn()) != "" {
		return "sts.amazonaws.com"
	}
	return ""
}

// resolveEgressAudience returns the aud claim of a border JWT for destHost.
// The audience comes from the egress policy alone: the audience that the
// broker of the destination pins, else the default https://<destHost>. The
// calling node cannot choose it: a requested audience must equal that value.
// The default is refused when the policy pins the same value for another
// destination, so a grant on one name cannot yield the audience of another.
func resolveEgressAudience(egress []*api.EgressDestination, destHost, reqAudience string) (string, error) {
	policyAud := ""
	for _, d := range egress {
		if d != nil && d.GetName() == destHost {
			policyAud = pinnedEgressAudience(d)
			break
		}
	}
	if policyAud == "" {
		policyAud = "https://" + destHost
		for _, d := range egress {
			if d != nil && pinnedEgressAudience(d) == policyAud {
				return "", fmt.Errorf("default audience %q for egress://%s is the audience that the policy pins for egress://%s", policyAud, destHost, d.GetName())
			}
		}
	}
	if reqAud := strings.TrimSpace(reqAudience); reqAud != "" && reqAud != policyAud {
		return "", fmt.Errorf("requested audience %q does not match policy audience for egress://%s", reqAud, destHost)
	}
	return policyAud, nil
}

var stsDestinationRules = []biscuit.Rule{
	mustParseSTSRule(fmt.Sprintf(`%s($t, $k) <- %s($t, $k)`, api.FactHTTPMethodOK, api.FactService)),
	mustParseSTSRule(fmt.Sprintf(`%s($t, $k) <- %s($t, $k)`, api.FactHTTPPathOK, api.FactService)),
	mustParseSTSRule(fmt.Sprintf(`%s($t, "*") <- %s($t, $n)`, api.FactHTTPMethodOK, api.FactService)),
	mustParseSTSRule(fmt.Sprintf(`%s($t, "*") <- %s($t, $n)`, api.FactHTTPPathOK, api.FactService)),
	mustParseSTSRule(fmt.Sprintf(`%s("*", "*") <- %s($t, $n)`, api.FactHTTPMethodOK, api.FactService)),
	mustParseSTSRule(fmt.Sprintf(`%s("*", "*") <- %s($t, $n)`, api.FactHTTPPathOK, api.FactService)),
	mustParseSTSRule(fmt.Sprintf(`role_http_method_ok($r, $t, $k) <- %s($r), %s($t, $k)`, api.FactRole, api.FactService)),
	mustParseSTSRule(fmt.Sprintf(`role_http_path_ok($r, $t, $k) <- %s($r), %s($t, $k)`, api.FactRole, api.FactService)),
	mustParseSTSRule(fmt.Sprintf(`role_http_method_ok($r, $t, "*") <- %s($r), %s($t, $n)`, api.FactRole, api.FactService)),
	mustParseSTSRule(fmt.Sprintf(`role_http_path_ok($r, $t, "*") <- %s($r), %s($t, $n)`, api.FactRole, api.FactService)),
	mustParseSTSRule(fmt.Sprintf(`role_http_method_ok($r, "*", "*") <- %s($r), %s($t, $n)`, api.FactRole, api.FactService)),
	mustParseSTSRule(fmt.Sprintf(`role_http_path_ok($r, "*", "*") <- %s($r), %s($t, $n)`, api.FactRole, api.FactService)),
}

func mustParseSTSRule(s string) biscuit.Rule {
	r, err := parser.FromStringRule(s)
	if err != nil {
		panic(fmt.Sprintf("invalid static STS Datalog rule %q: %v", s, err))
	}
	return r
}

func normalizeAndValidateSTSDestination(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) >= len(api.EgressServicePrefix) && strings.EqualFold(s[:len(api.EgressServicePrefix)], api.EgressServicePrefix) {
		s = s[len(api.EgressServicePrefix):]
	}
	host := api.NormalizeMeshHost(s)
	if err := api.ValidateEgressName(host); err != nil {
		return "", fmt.Errorf("invalid destination %q: %w", raw, err)
	}
	return host, nil
}

func taskRuleHasRuntimeTaint(rule *api.TaskAuthorizationRule) bool {
	if rule == nil {
		return false
	}
	return len(rule.GetTaintLabels()) > 0 ||
		len(rule.GetDeniedRoles()) > 0 ||
		len(rule.GetPinnedToolManifests()) > 0 ||
		rule.GetTaintDomainId() != 0
}

func (s *Server) getDeclassifyNonceCache() *identity.HWPoPNonceCache {
	s.declassifyNonceOnce.Do(func() {
		s.declassifyNonceCache = identity.NewHWPoPNonceCache(16384)
	})
	return s.declassifyNonceCache
}

// authorizeBiscuitForEgress verifies the caller's Biscuit and its tar_block chain
// against egress://<destination>, with egressDests as the egress policy. Once
// the Biscuit has verified, it returns the claims even when it refuses the
// request, so the caller's Border Crossing line can name the origin peer the
// Biscuit is bound to.
func (s *Server) authorizeBiscuitForEgress(ctx context.Context, rawBiscuit []byte, destination string, egressDests []*api.EgressDestination) (*identity.VerifiedBiscuitClaims, int, error) {
	return s.authorizeBiscuitForEgressWithTaint(ctx, rawBiscuit, destination, egressDests, "", nil, nil)
}

func (s *Server) authorizeBiscuitForEgressWithTaint(
	ctx context.Context,
	rawBiscuit []byte,
	destination string,
	egressDests []*api.EgressDestination,
	egressPeerID string,
	targetFlowRoles []api.FlowRole,
	payloadSHA256 []byte,
) (*identity.VerifiedBiscuitClaims, int, error) {
	claims, status, err := s.inspectVerifiedBiscuit(ctx, rawBiscuit)
	if err != nil {
		return nil, status, fmt.Errorf("invalid caller biscuit: %w", err)
	}
	if slices.Contains(claims.Roles, api.RoleRouter) {
		return claims, http.StatusForbidden, errors.New("router biscuits cannot be used to mint outbound border JWTs")
	}
	if status, revErr := s.checkBiscuitRevocationAndBans(ctx, claims); revErr != nil {
		return claims, status, revErr
	}
	if claims.ClientPeerID == "" {
		return claims, http.StatusForbidden, errors.New("caller biscuit lacks client_peer_id")
	}
	clientPeer, err := peer.Decode(claims.ClientPeerID)
	if err != nil {
		return claims, http.StatusForbidden, fmt.Errorf("invalid client_peer_id in biscuit: %w", err)
	}
	if err := identity.RequireAuthorityRequestBinding(claims.Biscuit, clientPeer); err != nil {
		return claims, http.StatusForbidden, err
	}

	authorizer, err := claims.NewAuthorizer(s.config.BiscuitTimeout)
	if err != nil {
		return claims, http.StatusForbidden, err
	}
	roles, bindings, err := s.store.GetMeshPolicy(ctx)
	if err != nil && err != storage.ErrNotFound {
		return claims, http.StatusInternalServerError, fmt.Errorf("failed to load mesh policy: %w", err)
	}
	policyRules, _ := api.BuildPolicyRules(roles, bindings)
	policyRules = append(policyRules, api.BuildEgressServingRules(egressDests)...)
	meshRules := make([]biscuit.Rule, 0, len(policyRules))
	for _, pr := range policyRules {
		meshRules = append(meshRules, pr.Rule)
	}

	// The same assembly every node PEP runs. The control plane has no
	// provider credential of its own to match target grants against, so the
	// request is unrestricted on targets; it is bound to the client peer the
	// Biscuit names, as a stream to that node would be. Destination-level
	// minting asks whether the role grants egress://<destination> at all
	// (plain or HTTP-narrowed, stsDestinationRules); per-request method and
	// path restrictions are enforced by the egress agentmesh-node on the
	// wire HTTP request.
	// Fail closed on transient store errors when loading AuditorTierFloor, and
	// apply per-peer downgrade floors to subject, actor, and effective tiers
	// so outbound ES256 border JWT claims never advertise stale pre-downgrade tiers.
	var auditorFloorRank int64
	var actorFloorRank int64
	var subjectFloorRank int64
	for _, pidStr := range claims.PeerIDs() {
		nodeRec, nErr := s.store.GetNode(ctx, pidStr)
		if nErr != nil && !errors.Is(nErr, storage.ErrNotFound) {
			return claims, http.StatusInternalServerError, fmt.Errorf("failed to load node downgrade posture for %s: %w", pidStr, nErr)
		}
		if nodeRec != nil && nodeRec.AuditorTierFloor != api.HardwareTier_HARDWARE_TIER_UNSPECIFIED {
			r := api.HardwareTierRank(nodeRec.AuditorTierFloor)
			if r > auditorFloorRank {
				auditorFloorRank = r
			}
			if claims.ActorNodePeerID != "" && pidStr == claims.ActorNodePeerID && r > actorFloorRank {
				actorFloorRank = r
			}
			if (claims.NodePeerID != "" && pidStr == claims.NodePeerID) ||
				(claims.ActorNodePeerID == "" && pidStr == claims.ClientPeerID) {
				if r > subjectFloorRank {
					subjectFloorRank = r
				}
			}
		}
	}
	if subjectFloorRank > api.HardwareTierRank(claims.HWTier) {
		if t, tErr := api.HardwareTierFromRank(subjectFloorRank); tErr == nil {
			claims.HWTier = t
			claims.HWRank = subjectFloorRank
		}
	}
	if claims.ActorNodePeerID != "" && actorFloorRank > api.HardwareTierRank(claims.ActorHWTier) {
		if t, tErr := api.HardwareTierFromRank(actorFloorRank); tErr == nil {
			claims.ActorHWTier = t
			claims.ActorHWRank = actorFloorRank
		}
	}
	if auditorFloorRank > claims.EffectiveHWRank {
		claims.EffectiveHWRank = auditorFloorRank
		if t, tErr := api.HardwareTierFromRank(auditorFloorRank); tErr == nil {
			claims.EffectiveHWTier = t
		}
	}
	if claims.ActorNodePeerID == "" && claims.EffectiveHWRank > api.HardwareTierRank(claims.HWTier) {
		claims.HWTier = claims.EffectiveHWTier
		claims.HWRank = claims.EffectiveHWRank
	}

	meshReq := identity.MeshRequest{
		ServiceType:          api.ServiceTypeStringEgress,
		ServiceName:          destination,
		Unrestricted:         true,
		ConnectionPeer:       clientPeer,
		AuditorTierFloorRank: auditorFloorRank,
		ParsedInbound:        claims.Parsed,
	}
	localRules := append([]biscuit.Rule(nil), stsDestinationRules...)
	for _, role := range roles {
		if role == nil {
			continue
		}
		for _, g := range role.GetHttp() {
			if g == nil || g.GetService() == "" {
				continue
			}
			factName, svcType, key := api.HTTPGrantKey(g.GetService())
			if factName != api.FactHTTPGrantedServiceSuffix && factName != api.FactHTTPGrantedServicePrefix {
				continue
			}
			qRole := strconv.Quote(role.GetName())
			qType := strconv.Quote(svcType)
			qKey := strconv.Quote(key)
			if r, pErr := parser.FromStringRule(fmt.Sprintf(`role_http_method_ok(%s, %s, %s) <- %s(%s), %s(%s, $n)`, qRole, qType, qKey, api.FactRole, qRole, api.FactService, qType)); pErr == nil {
				localRules = append(localRules, r)
			}
			if r, pErr := parser.FromStringRule(fmt.Sprintf(`role_http_path_ok(%s, %s, %s) <- %s(%s), %s(%s, $n)`, qRole, qType, qKey, api.FactRole, qRole, api.FactService, qType)); pErr == nil {
				localRules = append(localRules, r)
			}
		}
	}
	pol := identity.MeshPolicy{LocalRules: localRules, MeshRules: meshRules}
	if err := identity.AuthorizeMeshRequest(authorizer, meshReq, pol); err != nil {
		return claims, http.StatusForbidden, fmt.Errorf("standing policy denied egress://%s: %w", destination, err)
	}

	canonicalScope := api.EgressServicePrefix + destination
	allowedScopes := []string{canonicalScope}
	if egressPeerID != "" {
		allowedScopes = append(allowedScopes, canonicalScope+"@"+egressPeerID)
	}
	if len(targetFlowRoles) == 0 {
		targetFlowRoles = []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS}
	}
	if _, err := identity.EvaluateTaskAndTaintChain(claims.Parsed, identity.TaintEvaluationRequest{
		TaskRequest: api.TaskRequestContext{
			ServiceType: api.ServiceTypeStringEgress,
			ServiceName: destination,
		},
		DestinationOnly:      true,
		TargetFlowRoles:      targetFlowRoles,
		AllowedTargetScopes:  allowedScopes,
		PayloadSHA256:        payloadSHA256,
		DeclassifyNonceCache: s.getDeclassifyNonceCache(),
		Authorizer:           authorizer,
		Now:                  time.Now().UTC(),
	}); err != nil {
		return claims, http.StatusForbidden, err
	}

	// Collect any roles derived via Datalog policy bindings so mesh_roles is complete.
	if facts, qErr := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_roles", IDs: []biscuit.Term{biscuit.Variable("r")}},
		Body: []biscuit.Predicate{{Name: api.FactRole, IDs: []biscuit.Term{biscuit.Variable("r")}}},
	}); qErr == nil {
		roleSet := make(map[string]bool, len(claims.Roles))
		for _, r := range claims.Roles {
			roleSet[r] = true
		}
		for _, f := range facts {
			if len(f.IDs) == 1 {
				if str, ok := f.IDs[0].(biscuit.String); ok {
					roleSet[string(str)] = true
				}
			}
		}
		merged := make([]string, 0, len(roleSet))
		for r := range roleSet {
			merged = append(merged, r)
		}
		sort.Strings(merged)
		claims.Roles = merged
	}

	return claims, http.StatusOK, nil
}

// oauthAuthCode represents a single-use OAuth 2.1 PKCE authorization code.
type oauthAuthCode struct {
	Code          string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	SubjectJWT    string
	ActorPeerID   peer.ID
	TAR           *api.TaskAuthorizationRule
	ExpiresAt     time.Time
}

const (
	maxOAuthClientIDLen    = 256
	maxOAuthRedirectURILen = 2048
	maxOAuthStateLen       = 1024
	minPKCEChallengeLen    = 43
	maxPKCEChallengeLen    = 128
	oauthCSRFCookieName    = "agentmesh_oauth_csrf"
)

type oauthPendingConsent struct {
	ConsentToken  string
	CSRFToken     string
	SubjectKey    string
	SubjectJWT    string
	ClientID      string
	RedirectURI   string
	State         string
	CodeChallenge string
	ActorPeerID   peer.ID
	TAR           *api.TaskAuthorizationRule
	ExpiresAt     time.Time
}

var oauthConsentPageTmpl = template.Must(template.New("consent").Parse(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Authorize Agent Task</title></head>
<body>
  <h2>Authorize Agent Task</h2>
  <p>Client: <strong>{{.ClientID}}</strong></p>
  {{if .RedirectURI}}<p>Redirect URI: <code>{{.RedirectURI}}</code></p>{{end}}
  {{if .TaskName}}<p>Task: <strong>{{.TaskName}}</strong></p>{{end}}
  {{if .Services}}<p>Allowed Services: <code>{{.Services}}</code></p>{{end}}
  <form method="POST" action="/oauth/authorize">
    <input type="hidden" name="consent_token" value="{{.ConsentToken}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="approve" value="true">
    <button type="submit">Approve</button>
  </form>
</body>
</html>`))

func isValidPKCEChallenge(s string) bool {
	if len(s) < minPKCEChallengeLen || len(s) > maxPKCEChallengeLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func (s *Server) isValidOAuthRedirectURI(raw string) bool {
	if len(raw) > maxOAuthRedirectURILen {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Fragment != "" || u.Host == "" || u.User != nil {
		return false
	}
	isLoopbackHost := func(host string) bool {
		if strings.EqualFold(host, "localhost") {
			return true
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return true
		}
		return false
	}
	if strings.EqualFold(u.Scheme, "http") {
		return isLoopbackHost(u.Hostname())
	}
	if strings.EqualFold(u.Scheme, "https") {
		if isLoopbackHost(u.Hostname()) {
			return true
		}
		origin := normalizeHTTPSHostPort(u)
		for _, allowed := range s.config.OAuthAllowedRedirectOrigins {
			normAllowed, aErr := normalizeHTTPSOrigin(allowed)
			if aErr != nil {
				continue
			}
			if normAllowed == origin {
				return true
			}
		}
	}
	return false
}

func normalizeHTTPSHostPort(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" || port == "443" {
		if strings.Contains(host, ":") {
			return "https://[" + host + "]"
		}
		return "https://" + host
	}
	return "https://" + net.JoinHostPort(host, port)
}

func normalizeHTTPSOrigin(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("origin must not be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid origin %q: %w", raw, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", fmt.Errorf("origin %q must use https:// scheme", raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("origin %q must not contain userinfo", raw)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("origin %q must include a host", raw)
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("origin %q must not include a path (only scheme://host[:port])", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("origin %q must not include query or fragment", raw)
	}
	return normalizeHTTPSHostPort(u), nil
}

func (s *Server) ensureOAuthCSRFKeyLocked() ([]byte, error) {
	if len(s.oauthCSRFKey) == 0 {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		s.oauthCSRFKey = key
	}
	return s.oauthCSRFKey, nil
}

func computeOAuthCSRFMAC(key []byte, consentToken, nonce, subjectKey string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(consentToken))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(nonce))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(subjectKey))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) makeOAuthCSRFTokenLocked(consentToken, subjectKey string) (string, error) {
	key, err := s.ensureOAuthCSRFKeyLocked()
	if err != nil {
		return "", err
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return "", err
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	sig := computeOAuthCSRFMAC(key, consentToken, nonce, subjectKey)
	return nonce + "." + sig, nil
}

func (s *Server) verifyOAuthCSRFTokenLocked(consentToken, subjectKey, token string) bool {
	if len(s.oauthCSRFKey) == 0 {
		return false
	}
	nonce, sig, ok := strings.Cut(token, ".")
	if !ok || nonce == "" || sig == "" {
		return false
	}
	want := computeOAuthCSRFMAC(s.oauthCSRFKey, consentToken, nonce, subjectKey)
	return subtle.ConstantTimeCompare([]byte(sig), []byte(want)) == 1
}

func clientRateLimitKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" {
		return "oauth:" + r.RemoteAddr
	}
	return "oauth:" + host
}

// HandleOAuthAuthorize serves GET and POST `/oauth/authorize` (OAuth 2.1 Authorization Code + PKCE S256).
func (s *Server) HandleOAuthAuthorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.allowNodeSTSRequest(clientRateLimitKey(r)) {
		http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form parameters", http.StatusBadRequest)
		return
	}

	if r.Method == http.MethodPost {
		s.handleOAuthAuthorizePost(w, r)
		return
	}
	s.handleOAuthAuthorizeGet(w, r)
}

func (s *Server) handleOAuthAuthorizeGet(w http.ResponseWriter, r *http.Request) {
	responseType := r.Form.Get("response_type")
	if responseType != "" && responseType != "code" {
		http.Error(w, "Unsupported response_type (must be code)", http.StatusBadRequest)
		return
	}
	clientID := strings.TrimSpace(r.Form.Get("client_id"))
	if clientID == "" || len(clientID) > maxOAuthClientIDLen {
		http.Error(w, "client_id is required and must be at most 256 bytes", http.StatusBadRequest)
		return
	}
	redirectURI := strings.TrimSpace(r.Form.Get("redirect_uri"))
	if redirectURI != "" && !s.isValidOAuthRedirectURI(redirectURI) {
		http.Error(w, "Invalid redirect_uri: must be loopback or an allowlisted https origin without fragment", http.StatusBadRequest)
		return
	}
	state := r.Form.Get("state")
	if len(state) > maxOAuthStateLen {
		http.Error(w, "state exceeds maximum allowed length", http.StatusBadRequest)
		return
	}
	codeChallenge := strings.TrimSpace(r.Form.Get("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(r.Form.Get("code_challenge_method"))
	if !isValidPKCEChallenge(codeChallenge) || (codeChallengeMethod != "" && codeChallengeMethod != "S256") {
		http.Error(w, "PKCE code_challenge (43-128 base64url chars) with code_challenge_method=S256 is required", http.StatusBadRequest)
		return
	}

	subjectJWT := strings.TrimSpace(r.Form.Get("id_token"))
	if subjectJWT == "" {
		subjectJWT = strings.TrimSpace(r.Form.Get("id_token_hint"))
	}
	if subjectJWT == "" {
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			subjectJWT = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		}
	}
	if subjectJWT == "" {
		http.Error(w, "Bearer OIDC token or id_token parameter required", http.StatusUnauthorized)
		return
	}

	// Verify the user's OIDC JWT upfront before rendering consent.
	verifyCtx, cancel := context.WithTimeout(r.Context(), JWTVerificationTimeout)
	defer cancel()
	claims, _, err := identity.VerifyJWT(verifyCtx, subjectJWT, s.config.AllowedAudiences, s.getProviders())
	if err != nil {
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"endpoint", "/oauth/authorize",
			"decision", "deny",
			"client_id", clientID,
			"reason", "invalid OIDC token",
		)
		http.Error(w, "Invalid OIDC token: "+err.Error(), http.StatusUnauthorized)
		return
	}
	if s.isWorkloadClaims(claims) {
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"endpoint", "/oauth/authorize",
			"decision", "deny",
			"client_id", clientID,
			"subject", oidcIdentityKey(claims),
			"reason", errWorkloadIdentity.Error(),
		)
		http.Error(w, errWorkloadIdentity.Error(), http.StatusForbidden)
		return
	}
	subjectKey := oidcIdentityKey(claims)
	if subjectKey != "" {
		if banned, bErr := s.store.IsIdentityBanned(r.Context(), subjectKey); bErr != nil {
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		} else if banned {
			logger.Infow("Border Crossing",
				"direction", "inbound",
				"endpoint", "/oauth/authorize",
				"decision", "deny",
				"client_id", clientID,
				"subject", subjectKey,
				"reason", "identity is banned",
			)
			http.Error(w, "Identity is banned", http.StatusForbidden)
			return
		}
	}

	actorPeerStr := strings.TrimSpace(r.Form.Get("actor_peer_id"))
	var actorPeerID peer.ID
	if actorPeerStr != "" {
		pID, err := peer.Decode(actorPeerStr)
		if err != nil {
			http.Error(w, "Invalid actor_peer_id", http.StatusBadRequest)
			return
		}
		nodeRec, err := s.store.GetNode(r.Context(), pID.String())
		if err != nil || nodeRec == nil || nodeRec.CheckAdmission(time.Now()) != nil || nodeRec.Role == api.RoleRouter {
			logger.Infow("Border Crossing",
				"direction", "inbound",
				"endpoint", "/oauth/authorize",
				"decision", "deny",
				"client_id", clientID,
				"subject", subjectKey,
				"actor_node", pID.String(),
				"reason", "invalid or disallowed actor_peer_id",
			)
			http.Error(w, "Invalid or un-admitted actor_peer_id", http.StatusForbidden)
			return
		}
		if s.fipsActive() {
			pubKey, keyErr := crypto.UnmarshalPublicKey(nodeRec.PublicKey)
			if keyErr != nil || fipsp2p.ValidatePublicKey(pubKey, true) != nil {
				logger.Warnw("Border Crossing",
					"direction", "inbound",
					"endpoint", "/oauth/authorize",
					"decision", "deny",
					"client_id", clientID,
					"subject", subjectKey,
					"actor_node", pID.String(),
					"reason", "non-FIPS actor_peer_id public key",
				)
				http.Error(w, "Forbidden: actor_peer_id public key is not FIPS 140-3 compliant", http.StatusForbidden)
				return
			}
		}
		if len(nodeRec.HWKeyHash) == sha256.Size {
			revoked, rErr := s.store.IsHWKeyRevoked(r.Context(), nodeRec.HWKeyHash, time.Now())
			if rErr != nil {
				logger.Errorw("Failed to check actor hardware key revocation", "actor_node", pID.String(), "error", rErr)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			if revoked {
				logger.Warnw("Border Crossing",
					"direction", "inbound",
					"endpoint", "/oauth/authorize",
					"decision", "deny",
					"client_id", clientID,
					"subject", subjectKey,
					"actor_node", pID.String(),
					"reason", "actor hardware key is revoked",
				)
				http.Error(w, "Forbidden: actor hardware key is revoked", http.StatusForbidden)
				return
			}
		}
		actorPeerID = pID
	}

	resources := r.Form["resource"]
	scope := r.Form.Get("scope")
	optionsParam := r.Form.Get("options")
	if optionsParam == "" {
		optionsParam = r.Form.Get("tar")
	}
	tarRule, err := api.BuildTARFromOAuthParams("consent-"+clientID, optionsParam, resources, scope, nil)
	if err != nil {
		http.Error(w, "Invalid task scope/options: "+err.Error(), http.StatusBadRequest)
		return
	}

	rawConsent := make([]byte, 24)
	if _, err := rand.Read(rawConsent); err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	consentToken := base64.RawURLEncoding.EncodeToString(rawConsent)

	now := time.Now()
	s.oauthCodesMu.Lock()
	if s.oauthPendingConsents == nil {
		s.oauthPendingConsents = make(map[string]*oauthPendingConsent)
	}
	for k, v := range s.oauthPendingConsents {
		if now.After(v.ExpiresAt) {
			delete(s.oauthPendingConsents, k)
		}
	}
	if len(s.oauthPendingConsents) >= maxPendingOAuthCodes {
		s.oauthCodesMu.Unlock()
		http.Error(w, "Too many pending authorization requests", http.StatusTooManyRequests)
		return
	}
	csrfToken, err := s.makeOAuthCSRFTokenLocked(consentToken, subjectKey)
	if err != nil {
		s.oauthCodesMu.Unlock()
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	s.oauthPendingConsents[consentToken] = &oauthPendingConsent{
		ConsentToken:  consentToken,
		CSRFToken:     csrfToken,
		SubjectKey:    subjectKey,
		SubjectJWT:    subjectJWT,
		ClientID:      clientID,
		RedirectURI:   redirectURI,
		State:         state,
		CodeChallenge: codeChallenge,
		ActorPeerID:   actorPeerID,
		TAR:           tarRule,
		ExpiresAt:     now.Add(oauthAuthCodeTTL),
	}
	s.oauthCodesMu.Unlock()

	var svcList []string
	var taskName string
	if tarRule != nil {
		taskName = tarRule.GetName()
		for _, rule := range tarRule.GetRules() {
			svcList = append(svcList, rule.GetAllowedServices()...)
		}
	}

	http.SetCookie(w, &http.Cookie{
		Name:     oauthCSRFCookieName,
		Value:    csrfToken,
		Path:     "/oauth/authorize",
		MaxAge:   int(oauthAuthCodeTTL.Seconds()),
		HttpOnly: true,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusOK)
	_ = oauthConsentPageTmpl.Execute(w, map[string]any{
		"ClientID":     clientID,
		"RedirectURI":  redirectURI,
		"ConsentToken": consentToken,
		"CSRFToken":    csrfToken,
		"TaskName":     taskName,
		"Services":     strings.Join(svcList, ", "),
	})
}

func (s *Server) handleOAuthAuthorizePost(w http.ResponseWriter, r *http.Request) {
	// Reject malformed redirect_uri explicitly if supplied on a direct POST.
	if rawRedir := strings.TrimSpace(r.PostForm.Get("redirect_uri")); rawRedir != "" && !s.isValidOAuthRedirectURI(rawRedir) {
		http.Error(w, "Invalid redirect_uri: must be loopback or an allowlisted https origin without fragment", http.StatusBadRequest)
		return
	}
	if r.PostForm.Get("approve") != "true" {
		http.Error(w, "Consent approval required", http.StatusForbidden)
		return
	}
	consentToken := strings.TrimSpace(r.PostForm.Get("consent_token"))
	csrfToken := strings.TrimSpace(r.PostForm.Get("csrf_token"))
	if consentToken == "" || csrfToken == "" {
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"endpoint", "/oauth/authorize",
			"decision", "deny",
			"reason", "missing consent or CSRF token",
		)
		http.Error(w, "Interactive consent and CSRF token are required", http.StatusForbidden)
		return
	}

	now := time.Now()
	s.oauthCodesMu.Lock()
	for k, v := range s.oauthPendingConsents {
		if now.After(v.ExpiresAt) {
			delete(s.oauthPendingConsents, k)
		}
	}
	pending, ok := s.oauthPendingConsents[consentToken]
	if ok {
		delete(s.oauthPendingConsents, consentToken)
	}
	csrfValid := ok && !now.After(pending.ExpiresAt) &&
		subtle.ConstantTimeCompare([]byte(csrfToken), []byte(pending.CSRFToken)) == 1 &&
		s.verifyOAuthCSRFTokenLocked(consentToken, pending.SubjectKey, csrfToken)
	s.oauthCodesMu.Unlock()

	if !ok || now.After(pending.ExpiresAt) || !csrfValid {
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"endpoint", "/oauth/authorize",
			"decision", "deny",
			"reason", "invalid or expired consent CSRF token",
		)
		http.Error(w, "Invalid or expired consent session", http.StatusForbidden)
		return
	}

	// Bind consent POST to the caller: either via the HttpOnly SameSite=Lax
	// CSRF cookie set by GET /oauth/authorize, or via an explicit Bearer OIDC
	// Authorization header for the same subject (which cross-site HTML forms
	// cannot attach).
	callerBound := false
	if c, cErr := r.Cookie(oauthCSRFCookieName); cErr == nil && c.Value != "" {
		if subtle.ConstantTimeCompare([]byte(c.Value), []byte(csrfToken)) == 1 {
			callerBound = true
		}
	}
	if !callerBound {
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			bearer := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
			if bearer != "" {
				verifyCtx, cancel := context.WithTimeout(r.Context(), JWTVerificationTimeout)
				claims, _, vErr := identity.VerifyJWT(verifyCtx, bearer, s.config.AllowedAudiences, s.getProviders())
				cancel()
				if vErr == nil && !s.isWorkloadClaims(claims) && oidcIdentityKey(claims) == pending.SubjectKey {
					callerBound = true
				}
			}
		}
	}
	if !callerBound {
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"endpoint", "/oauth/authorize",
			"decision", "deny",
			"client_id", pending.ClientID,
			"subject", pending.SubjectKey,
			"reason", "CSRF caller binding mismatch",
		)
		http.Error(w, "CSRF verification failed", http.StatusForbidden)
		return
	}

	// Clear the single-use consent CSRF cookie.
	http.SetCookie(w, &http.Cookie{
		Name:     oauthCSRFCookieName,
		Value:    "",
		Path:     "/oauth/authorize",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		SameSite: http.SameSiteLaxMode,
	})

	if pending.SubjectKey != "" {
		if banned, bErr := s.store.IsIdentityBanned(r.Context(), pending.SubjectKey); bErr != nil {
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		} else if banned {
			logger.Infow("Border Crossing",
				"direction", "inbound",
				"endpoint", "/oauth/authorize",
				"decision", "deny",
				"client_id", pending.ClientID,
				"subject", pending.SubjectKey,
				"reason", "identity is banned",
			)
			http.Error(w, "Identity is banned", http.StatusForbidden)
			return
		}
	}

	rawCode := make([]byte, 24)
	if _, err := rand.Read(rawCode); err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	code := base64.RawURLEncoding.EncodeToString(rawCode)

	s.oauthCodesMu.Lock()
	for k, v := range s.oauthCodes {
		if now.After(v.ExpiresAt) {
			delete(s.oauthCodes, k)
		}
	}
	if len(s.oauthCodes) >= maxPendingOAuthCodes {
		s.oauthCodesMu.Unlock()
		http.Error(w, "Too many pending authorization requests", http.StatusTooManyRequests)
		return
	}
	s.oauthCodes[code] = &oauthAuthCode{
		Code:          code,
		ClientID:      pending.ClientID,
		RedirectURI:   pending.RedirectURI,
		CodeChallenge: pending.CodeChallenge,
		SubjectJWT:    pending.SubjectJWT,
		ActorPeerID:   pending.ActorPeerID,
		TAR:           pending.TAR,
		ExpiresAt:     now.Add(oauthAuthCodeTTL),
	}
	s.oauthCodesMu.Unlock()

	var taskName string
	if pending.TAR != nil {
		taskName = pending.TAR.GetName()
	}
	logger.Infow("Border Crossing",
		"direction", "inbound",
		"endpoint", "/oauth/authorize",
		"decision", "allow",
		"client_id", pending.ClientID,
		"subject", pending.SubjectKey,
		"actor_node", pending.ActorPeerID.String(),
		"task", taskName,
	)

	if pending.RedirectURI != "" {
		u, err := url.Parse(pending.RedirectURI)
		if err != nil {
			http.Error(w, "Invalid redirect_uri", http.StatusBadRequest)
			return
		}
		q := u.Query()
		q.Set("code", code)
		if pending.State != "" {
			q.Set("state", pending.State)
		}
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":  code,
		"state": pending.State,
	})
}

// HandleOAuthToken serves POST `/oauth/token` supporting OAuth 2.1
// `authorization_code` (with PKCE S256) and RFC 8693 `token-exchange`.
func (s *Server) HandleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.allowNodeSTSRequest(clientRateLimitKey(r)) {
		writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "rate limit exceeded")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Failed to parse form body")
		return
	}

	grantType := r.Form.Get("grant_type")
	switch grantType {
	case api.GrantTypeAuthorizationCode:
		s.handleOAuthAuthCodeGrant(w, r)
	case api.GrantTypeTokenExchange:
		s.handleOAuthTokenExchangeGrant(w, r)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "Unsupported grant_type")
	}
}

func decodeBase64Biscuit(encoded string) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	if b, err := base64.StdEncoding.DecodeString(encoded); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(encoded)
}

var errRouterActor = errors.New("router credentials cannot exchange tokens")

func (s *Server) resolveDefaultActorPeer(ctx context.Context, r *http.Request) (peer.ID, bool, error) {
	nodeRecord, err := s.admittedNode(r)
	if err != nil {
		return "", false, err
	}
	if nodeRecord != nil {
		if nodeRecord.Role == api.RoleRouter {
			return "", false, errRouterActor
		}
		pid, err := peer.Decode(nodeRecord.PeerID)
		return pid, true, err
	}
	pub, err := s.rootSigner.CurrentPublicKey(ctx)
	if err != nil {
		return "", false, err
	}
	pid, err := peerIDFromSigningPublicKey(pub)
	return pid, false, err
}

func (s *Server) handleOAuthAuthCodeGrant(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.Form.Get("code"))
	codeVerifier := strings.TrimSpace(r.Form.Get("code_verifier"))
	clientID := strings.TrimSpace(r.Form.Get("client_id"))
	redirectURI := strings.TrimSpace(r.Form.Get("redirect_uri"))
	if code == "" || codeVerifier == "" {
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"endpoint", "/oauth/token",
			"grant", api.GrantTypeAuthorizationCode,
			"decision", "deny",
			"client_id", clientID,
			"reason", "missing code or code_verifier",
		)
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code and code_verifier are required")
		return
	}

	s.oauthCodesMu.Lock()
	entry, ok := s.oauthCodes[code]
	if ok {
		delete(s.oauthCodes, code)
	}
	s.oauthCodesMu.Unlock()

	if !ok || time.Now().After(entry.ExpiresAt) {
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"endpoint", "/oauth/token",
			"grant", api.GrantTypeAuthorizationCode,
			"decision", "deny",
			"client_id", clientID,
			"reason", "invalid or expired authorization code",
		)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Authorization code is invalid or expired")
		return
	}
	if entry.ClientID != "" && clientID != entry.ClientID {
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"endpoint", "/oauth/token",
			"grant", api.GrantTypeAuthorizationCode,
			"decision", "deny",
			"client_id", clientID,
			"reason", "client_id mismatch",
		)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
		return
	}
	if entry.RedirectURI != "" && redirectURI != entry.RedirectURI {
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"endpoint", "/oauth/token",
			"grant", api.GrantTypeAuthorizationCode,
			"decision", "deny",
			"client_id", clientID,
			"reason", "redirect_uri mismatch",
		)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
		return
	}

	verifierHash := sha256.Sum256([]byte(codeVerifier))
	computedChallenge := base64.RawURLEncoding.EncodeToString(verifierHash[:])
	if subtle.ConstantTimeCompare([]byte(computedChallenge), []byte(entry.CodeChallenge)) != 1 {
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"endpoint", "/oauth/token",
			"grant", api.GrantTypeAuthorizationCode,
			"decision", "deny",
			"client_id", entry.ClientID,
			"reason", "PKCE verification failed",
		)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE code_verifier verification failed")
		return
	}

	actorPeerID := entry.ActorPeerID
	checkEnrolledActor := actorPeerID != ""
	if actorPeerID == "" {
		var isEnrolled bool
		var err error
		actorPeerID, isEnrolled, err = s.resolveDefaultActorPeer(r.Context(), r)
		if err != nil {
			if errors.Is(err, errRouterActor) {
				logger.Infow("Border Crossing",
					"direction", "inbound",
					"endpoint", "/oauth/token",
					"grant", api.GrantTypeAuthorizationCode,
					"decision", "deny",
					"client_id", entry.ClientID,
					"reason", err.Error(),
				)
				writeOAuthError(w, http.StatusForbidden, "access_denied", err.Error())
				return
			}
			logger.Infow("Border Crossing",
				"direction", "inbound",
				"endpoint", "/oauth/token",
				"grant", api.GrantTypeAuthorizationCode,
				"decision", "deny",
				"client_id", entry.ClientID,
				"reason", "could not resolve actor peer_id",
			)
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Could not resolve actor node peer_id: "+err.Error())
			return
		}
		checkEnrolledActor = isEnrolled
	}
	if checkEnrolledActor && actorPeerID != "" {
		now := time.Now()
		nodeRec, err := s.store.GetNode(r.Context(), actorPeerID.String())
		if err != nil || nodeRec == nil || nodeRec.CheckAdmission(now) != nil || nodeRec.Role == api.RoleRouter {
			logger.Infow("Border Crossing",
				"direction", "inbound",
				"endpoint", "/oauth/token",
				"grant", api.GrantTypeAuthorizationCode,
				"decision", "deny",
				"client_id", entry.ClientID,
				"actor_node", actorPeerID.String(),
				"reason", "actor node is no longer admitted",
			)
			writeOAuthError(w, http.StatusForbidden, "access_denied", "Actor node is no longer admitted")
			return
		}
		if s.fipsActive() {
			pubKey, keyErr := crypto.UnmarshalPublicKey(nodeRec.PublicKey)
			if keyErr != nil || fipsp2p.ValidatePublicKey(pubKey, true) != nil {
				writeOAuthError(w, http.StatusForbidden, "access_denied", "Actor node public key is not FIPS 140-3 compliant")
				return
			}
		}
		if len(nodeRec.HWKeyHash) == sha256.Size {
			revoked, rErr := s.store.IsHWKeyRevoked(r.Context(), nodeRec.HWKeyHash, now)
			if rErr != nil {
				writeOAuthError(w, http.StatusInternalServerError, "server_error", "Failed to check actor hardware key revocation")
				return
			}
			if revoked {
				logger.Warnw("Border Crossing",
					"direction", "inbound",
					"endpoint", "/oauth/token",
					"grant", api.GrantTypeAuthorizationCode,
					"decision", "deny",
					"client_id", entry.ClientID,
					"actor_node", actorPeerID.String(),
					"reason", "actor hardware key is revoked",
				)
				writeOAuthError(w, http.StatusForbidden, "access_denied", "Actor hardware key is revoked")
				return
			}
		}
	}

	seal := r.Form.Get("seal") == "true"
	biscuitData, biscuitExpiry, subjectID, resolvedRoles, _, status, err := s.mintDelegatedBiscuitFromJWT(r.Context(), entry.SubjectJWT, actorPeerID, entry.TAR, seal, 0, false)
	if err != nil {
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"endpoint", "/oauth/token",
			"grant", api.GrantTypeAuthorizationCode,
			"decision", "deny",
			"client_id", entry.ClientID,
			"actor_node", actorPeerID.String(),
			"reason", err.Error(),
		)
		writeOAuthError(w, status, "invalid_grant", err.Error())
		return
	}

	var taskName string
	if entry.TAR != nil {
		taskName = entry.TAR.GetName()
	}
	logger.Infow("Border Crossing",
		"direction", "inbound",
		"endpoint", "/oauth/token",
		"grant", api.GrantTypeAuthorizationCode,
		"decision", "allow",
		"client_id", entry.ClientID,
		"actor_node", actorPeerID.String(),
		"subject", subjectID,
		"roles", resolvedRoles,
		"task", taskName,
		"expire_time", biscuitExpiry.UTC().Format(time.RFC3339),
	)

	expiresIn := int64(time.Until(biscuitExpiry).Seconds())
	if expiresIn < 0 {
		expiresIn = 0
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":      base64.StdEncoding.EncodeToString(biscuitData),
		"issued_token_type": api.TokenTypeBiscuit,
		"token_type":        "Bearer",
		"expires_in":        expiresIn,
	})
}

// maxExpiresInSeconds is the largest expires_in that converts to a
// time.Duration without overflow. A larger value is reduced to this one. The
// result does not change: expires_in can only shorten the lifetime.
const maxExpiresInSeconds = int64(math.MaxInt64 / time.Second)

func (s *Server) handleOAuthTokenExchangeGrant(w http.ResponseWriter, r *http.Request) {
	subjectToken := strings.TrimSpace(r.Form.Get("subject_token"))
	subjectTokenType := strings.TrimSpace(r.Form.Get("subject_token_type"))
	if subjectToken == "" {
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"endpoint", "/oauth/token",
			"grant", api.GrantTypeTokenExchange,
			"decision", "deny",
			"reason", "subject_token is required",
		)
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "subject_token is required")
		return
	}

	var reqTTL int64
	if ttlStr := strings.TrimSpace(r.Form.Get("expires_in")); ttlStr != "" {
		if parsed, err := strconv.ParseInt(ttlStr, 10, 64); err == nil && parsed > 0 {
			reqTTL = min(parsed, maxExpiresInSeconds)
		}
	}

	var tarExpire *timestamppb.Timestamp
	if reqTTL > 0 {
		tarExpire = timestamppb.New(time.Now().Add(time.Duration(reqTTL) * time.Second))
	}
	tarRule, err := api.BuildTARFromOAuthParams(
		r.Form.Get("task_name"),
		r.Form.Get("options"),
		r.Form["resource"],
		r.Form.Get("scope"),
		tarExpire,
	)
	if err != nil {
		logger.Infow("Border Crossing",
			"direction", "inbound",
			"endpoint", "/oauth/token",
			"grant", api.GrantTypeTokenExchange,
			"decision", "deny",
			"reason", err.Error(),
		)
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	var taskName string
	if tarRule != nil {
		taskName = tarRule.GetName()
	}
	seal := r.Form.Get("seal") == "true"

	var biscuitData []byte
	var biscuitExpiry time.Time
	var auditActor, auditSubject string

	if subjectTokenType == api.TokenTypeBiscuit {
		rawBiscuit, err := decodeBase64Biscuit(subjectToken)
		if err != nil {
			logger.Infow("Border Crossing",
				"direction", "inbound",
				"endpoint", "/oauth/token",
				"grant", api.GrantTypeTokenExchange,
				"decision", "deny",
				"reason", "invalid biscuit encoding",
			)
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Invalid biscuit subject_token")
			return
		}
		claims, status, err := s.inspectVerifiedBiscuit(r.Context(), rawBiscuit)
		if err != nil {
			logger.Infow("Border Crossing",
				"direction", "inbound",
				"endpoint", "/oauth/token",
				"grant", api.GrantTypeTokenExchange,
				"decision", "deny",
				"reason", "invalid subject biscuit",
			)
			if status >= 500 {
				writeOAuthError(w, http.StatusInternalServerError, "server_error", "Failed to load signing keys")
				return
			}
			writeOAuthError(w, http.StatusUnauthorized, "invalid_grant", "Invalid subject biscuit: "+err.Error())
			return
		}
		auditActor = claims.ActorNodePeerID
		if auditActor == "" {
			auditActor = claims.NodePeerID
		}
		auditSubject = claims.User
		if slices.Contains(claims.Roles, api.RoleRouter) {
			logger.Infow("Border Crossing",
				"direction", "inbound",
				"endpoint", "/oauth/token",
				"grant", api.GrantTypeTokenExchange,
				"decision", "deny",
				"actor_node", auditActor,
				"reason", "router biscuit subject rejected",
			)
			writeOAuthError(w, http.StatusForbidden, "access_denied", "Router biscuits cannot be exchanged via /oauth/token")
			return
		}
		if claims.NodePeerID != "" && len(claims.TaskRules) == 0 {
			admitted, storeErr := s.admittedNode(r)
			if storeErr != nil {
				logger.Errorw("Store unavailable while authenticating member on /oauth/token", "path", r.URL.Path, "error", storeErr)
				writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "control plane store did not answer")
				return
			}
			nodePID, decErr := peer.Decode(claims.NodePeerID)
			var admittedPID peer.ID
			var admittedDecErr error
			if admitted != nil {
				if admitted.Role == api.RoleRouter {
					logger.Infow("Border Crossing",
						"direction", "inbound",
						"endpoint", "/oauth/token",
						"grant", api.GrantTypeTokenExchange,
						"decision", "deny",
						"actor_node", admitted.PeerID,
						"reason", errRouterActor.Error(),
					)
					writeOAuthError(w, http.StatusForbidden, "access_denied", errRouterActor.Error())
					return
				}
				admittedPID, admittedDecErr = peer.Decode(admitted.PeerID)
			}
			if admitted == nil || decErr != nil || admittedDecErr != nil || admittedPID != nodePID {
				logger.Infow("Border Crossing",
					"direction", "inbound",
					"endpoint", "/oauth/token",
					"grant", api.GrantTypeTokenExchange,
					"decision", "deny",
					"actor_node", auditActor,
					"reason", "standing member biscuit peer mismatch",
				)
				writeOAuthError(w, http.StatusForbidden, "access_denied", "Standing member biscuits require node authentication matching the biscuit peer_id")
				return
			}
		}
		if status, revErr := s.checkBiscuitRevocationAndBans(r.Context(), claims); revErr != nil {
			logger.Infow("Border Crossing",
				"direction", "inbound",
				"endpoint", "/oauth/token",
				"grant", api.GrantTypeTokenExchange,
				"decision", "deny",
				"actor_node", auditActor,
				"subject", auditSubject,
				"reason", revErr.Error(),
			)
			writeOAuthError(w, status, "invalid_grant", revErr.Error())
			return
		}
		biscuitData = rawBiscuit
		biscuitExpiry = claims.Expiration
		if tarRule != nil {
			biscuitData, err = identity.AttenuateBiscuit(biscuitData, tarRule)
			if err != nil {
				logger.Infow("Border Crossing",
					"direction", "inbound",
					"endpoint", "/oauth/token",
					"grant", api.GrantTypeTokenExchange,
					"decision", "deny",
					"actor_node", auditActor,
					"subject", auditSubject,
					"reason", "failed to attenuate biscuit",
				)
				writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Failed to attenuate biscuit: "+err.Error())
				return
			}
			biscuitExpiry = api.EffectiveTARExpiration(biscuitExpiry, []*api.TaskAuthorizationRule{tarRule})
		}
		if seal {
			biscuitData, err = identity.SealBiscuit(biscuitData)
			if err != nil {
				writeOAuthError(w, http.StatusInternalServerError, "server_error", "Failed to seal biscuit")
				return
			}
		}
	} else {
		admitted, storeErr := s.admittedNode(r)
		if storeErr != nil {
			logger.Errorw("Store unavailable while authenticating a member", "path", r.URL.Path, "error", storeErr)
			writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "control plane store did not answer")
			return
		}
		if admitted != nil && admitted.Role == api.RoleRouter {
			logger.Infow("Border Crossing",
				"direction", "inbound",
				"endpoint", "/oauth/token",
				"grant", api.GrantTypeTokenExchange,
				"decision", "deny",
				"actor_node", admitted.PeerID,
				"reason", errRouterActor.Error(),
			)
			writeOAuthError(w, http.StatusForbidden, "access_denied", errRouterActor.Error())
			return
		}
		actorPeerID, _, err := s.resolveDefaultActorPeer(r.Context(), r)
		if err != nil {
			if errors.Is(err, errRouterActor) {
				logger.Infow("Border Crossing",
					"direction", "inbound",
					"endpoint", "/oauth/token",
					"grant", api.GrantTypeTokenExchange,
					"decision", "deny",
					"reason", err.Error(),
				)
				writeOAuthError(w, http.StatusForbidden, "access_denied", err.Error())
				return
			}
			logger.Infow("Border Crossing",
				"direction", "inbound",
				"endpoint", "/oauth/token",
				"grant", api.GrantTypeTokenExchange,
				"decision", "deny",
				"reason", "could not resolve actor peer_id",
			)
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Could not resolve actor peer_id: "+err.Error())
			return
		}
		auditActor = actorPeerID.String()
		var status int
		var subjectID string
		biscuitData, biscuitExpiry, subjectID, _, _, status, err = s.mintDelegatedBiscuitFromJWT(r.Context(), subjectToken, actorPeerID, tarRule, seal, reqTTL, admitted != nil)
		if err != nil {
			logger.Infow("Border Crossing",
				"direction", "inbound",
				"endpoint", "/oauth/token",
				"grant", api.GrantTypeTokenExchange,
				"decision", "deny",
				"actor_node", auditActor,
				"reason", err.Error(),
			)
			writeOAuthError(w, status, "invalid_grant", err.Error())
			return
		}
		auditSubject = subjectID
	}

	logger.Infow("Border Crossing",
		"direction", "inbound",
		"endpoint", "/oauth/token",
		"grant", api.GrantTypeTokenExchange,
		"decision", "allow",
		"actor_node", auditActor,
		"subject", auditSubject,
		"task", taskName,
		"expire_time", biscuitExpiry.UTC().Format(time.RFC3339),
	)

	expiresIn := int64(time.Until(biscuitExpiry).Seconds())
	if expiresIn < 0 {
		expiresIn = 0
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":      base64.StdEncoding.EncodeToString(biscuitData),
		"issued_token_type": api.TokenTypeBiscuit,
		"token_type":        "Bearer",
		"expires_in":        expiresIn,
	})
}

func writeOAuthError(w http.ResponseWriter, status int, errCode, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": description,
	})
}
