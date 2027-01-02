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
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/frost"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/storage"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// SignerMode identifies the cryptographic custody model of the control plane's
// root signing keys.
type SignerMode int

const (
	// ModeLocalDev stores plaintext Ed25519/ES256 signing keys in SQLStore.
	// Strictly for local development and backward-compatible tests.
	ModeLocalDev SignerMode = 0
	// ModeCloudKMSHSM delegates signing to an opaque external crypto.Signer
	// (e.g. Cloud KMS or FIPS 140-3 HSM) without persisting private keys in SQL.
	ModeCloudKMSHSM SignerMode = 1
	// ModeBFTThreshold uses ROAST+FROST threshold signing for Tier-0 (and
	// optionally a scope-bounded Tier-1 fast cell) with zero private keys in SQL.
	ModeBFTThreshold SignerMode = 2
)

// SigningPurpose classifies every control-plane signing operation so Tier-1
// intermediate cells can NEVER sign control-plane artifacts or privileged tokens.
type SigningPurpose int

const (
	PurposeWorkloadBiscuit SigningPurpose = iota + 1
	PurposeRootBiscuitInfra
	PurposeKeysResponse
	PurposeRevocationsResponse
	PurposeControlPlaneInfo
	PurposePolicyResponse
	PurposeMeshEvent
	PurposeIntermediateCert
	PurposeRestoreReseed
)

// RootSigner abstracts control-plane root and intermediate signing across
// local SQL, external KMS/HSM, and BFT ROAST+FROST threshold signing.
type RootSigner interface {
	Mode() SignerMode
	// SignerFor returns the opaque crypto.Signer and its unified 32-bit
	// RootKeyID (0 for legacy untagged local-dev deployments).
	SignerFor(ctx context.Context, purpose SigningPurpose) (stdcrypto.Signer, uint32, error)
	// CurrentPublicKey returns the active Tier-0 verifying key in canonical
	// wire bytes (32B Ed25519 or 33B SEC1 compressed P-256).
	CurrentPublicKey(ctx context.Context) ([]byte, error)
	// ValidLegacyPublicKeys returns active+grace untagged Ed25519 keys (local-dev).
	ValidLegacyPublicKeys(ctx context.Context) ([]ed25519.PublicKey, error)
	// TrustedTier0Keys returns the active+grace Tier-0 verifying keys keyed by RootKeyID.
	TrustedTier0Keys(ctx context.Context) (map[uint32]stdcrypto.PublicKey, error)
	// IntermediateCerts returns cloned Tier-0-signed intermediate issuer certs keyed by key_id.
	IntermediateCerts(ctx context.Context) (map[uint32]*api.IntermediateIssuerCert, error)
	// RevokedIntermediateKeyIDs returns the sorted list of revoked Tier-1 key IDs.
	RevokedIntermediateKeyIDs(ctx context.Context) ([]uint32, error)
	// RevokeIntermediate marks a Tier-1 intermediate key_id as revoked in memory.
	// Callers (Server.RevokeIntermediateKey) MUST persist durably in storage.Store first.
	RevokeIntermediate(ctx context.Context, keyID uint32) error
	// ActiveBiscuitKeySet builds and signs a /keys response for the current mode,
	// merging any durably persisted extraRevoked intermediate key IDs.
	ActiveBiscuitKeySet(ctx context.Context, epoch uint64, ttpKeys []*api.ThirdPartyVerifierKey, extraRevoked []uint32) (*api.KeysResponse, error)
	// OIDCSigner returns the non-SQL OIDC signer for external KMS/HSM and BFT threshold modes, or nil in local-dev.
	OIDCSigner() OIDCSigner
}

func isPrivilegedInfraRole(role string) bool {
	return strings.EqualFold(role, api.RoleRouter) ||
		strings.EqualFold(role, api.RoleControlPlane) ||
		strings.EqualFold(role, api.RoleAuditor) ||
		strings.EqualFold(role, api.RoleAdmin)
}

func purposeForRoles(roles []string, subjectHW, actorHW *identity.HardwarePosture) SigningPurpose {
	if subjectHW != nil && api.HardwareTierRank(subjectHW.Tier) <= api.HardwareRankSplitEnclave {
		return PurposeRootBiscuitInfra
	}
	if actorHW != nil && api.HardwareTierRank(actorHW.Tier) <= api.HardwareRankSplitEnclave {
		return PurposeRootBiscuitInfra
	}
	for _, r := range roles {
		if isPrivilegedInfraRole(r) {
			return PurposeRootBiscuitInfra
		}
	}
	return PurposeWorkloadBiscuit
}

func mintRequestFitsTier1Scope(scope *api.IssuerScopeConstraints, roles []string, subjectHW, actorHW *identity.HardwarePosture, labels map[string]string, claims jwt.MapClaims, attestedClaims map[string][]string, policyRoles []*api.PolicyRole) bool {
	if scope == nil {
		return false
	}
	allowed := make(map[string]bool, len(scope.GetAllowedRoles()))
	for _, r := range scope.GetAllowedRoles() {
		allowed[r] = true
	}
	forbidden := make(map[string]bool, len(scope.GetForbiddenRoles()))
	for _, r := range scope.GetForbiddenRoles() {
		forbidden[strings.ToLower(r)] = true
	}
	prByName := make(map[string]*api.PolicyRole, len(policyRoles))
	for _, pr := range policyRoles {
		if pr != nil {
			prByName[pr.Name] = pr
		}
	}
	for _, r := range roles {
		if isPrivilegedInfraRole(r) || forbidden[strings.ToLower(r)] || !allowed[r] {
			return false
		}
		if pr := prByName[r]; pr != nil {
			if len(pr.GetAllowedDeclassifierKeyHashes()) > 0 && !scope.GetAllowDeclassifierKey() {
				return false
			}
			for _, entry := range pr.GetCustomDatalog() {
				if strings.TrimRight(strings.TrimSpace(entry), ";") != "" {
					// Tier-1 authority blocks omit custom_datalog; route to Tier-0
					// instead of silently dropping role-configured authority facts.
					return false
				}
			}
		}
	}
	// Tier-1 verifyTier1Ceiling requires exactly 1 hw_tier fact in Block 0.
	if subjectHW == nil {
		return false
	}
	minAllowedRank := api.HardwareTierRank(scope.GetMaxAssuredHwTier())
	checkHW := func(hw *identity.HardwarePosture) bool {
		if hw == nil {
			return true
		}
		if api.HardwareTierRank(hw.Tier) < minAllowedRank {
			return false
		}
		if hw.CapMask&^scope.GetAllowedHwCapsMask() != 0 {
			return false
		}
		return true
	}
	if !checkHW(subjectHW) || !checkHW(actorHW) {
		return false
	}
	if len(labels) > 0 {
		if len(scope.GetAllowedLabelPatterns()) == 0 {
			return false
		}
		for k, v := range labels {
			if api.ValidateLabelKeyNotReserved(k) != nil || api.ValidateLabelValue(v) != nil {
				return false
			}
		}
		if api.LabelPatternsAllow(scope.GetAllowedLabelPatterns(), labels) != nil {
			return false
		}
	}
	for k, vals := range attestedClaims {
		if api.ValidateClaimKey(k) != nil {
			return false
		}
		for _, v := range vals {
			if api.ValidateClaimValue(v) != nil {
				return false
			}
		}
	}
	if len(claims) > 0 || len(attestedClaims) > 0 {
		var issVals []string
		if rawIss, exists := claims["iss"]; exists && rawIss != nil {
			s, ok := rawIss.(string)
			if !ok {
				return false
			}
			s = strings.TrimSpace(s)
			if s == "" {
				return false
			}
			issVals = append(issVals, s)
		}
		for _, s := range attestedClaims["iss"] {
			s = strings.TrimSpace(s)
			if s == "" {
				return false
			}
			issVals = append(issVals, s)
		}
		if len(issVals) != 1 || !slices.Contains(scope.GetAllowedClaimIssuers(), issVals[0]) {
			return false
		}
	}
	return true
}

func encodeSigningPublicKey(pub stdcrypto.PublicKey) (string, []byte, error) {
	if api.IsNilInterfaceOrValue(pub) {
		return "", nil, errors.New("signing public key is nil")
	}
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return "", nil, fmt.Errorf("invalid ed25519 public key length %d", len(k))
		}
		return "ed25519", slices.Clone(k), nil
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() {
			return "", nil, errors.New("ecdsa public key must be P-256")
		}
		uncomp, err := func() (b []byte, retErr error) {
			defer func() {
				if r := recover(); r != nil {
					retErr = errors.New("ecdsa public key has nil coordinates")
				}
			}()
			ecdhKey, eErr := k.ECDH()
			if eErr != nil {
				return nil, eErr
			}
			return ecdhKey.Bytes(), nil
		}()
		if err != nil {
			return "", nil, fmt.Errorf("invalid P-256 public key: %w", err)
		}
		comp := make([]byte, 33)
		if uncomp[64]&1 == 0 {
			comp[0] = 0x02
		} else {
			comp[0] = 0x03
		}
		copy(comp[1:], uncomp[1:33])
		return "secp256r1", comp, nil
	default:
		return "", nil, fmt.Errorf("unsupported signing public key type %T", pub)
	}
}

func peerIDFromSigningPublicKey(raw []byte) (peer.ID, error) {
	switch len(raw) {
	case ed25519.PublicKeySize:
		ck, err := crypto.UnmarshalEd25519PublicKey(raw)
		if err != nil {
			return "", err
		}
		return peer.IDFromPublicKey(ck)
	case 33:
		pub, err := api.ParseSigningPublicKey("secp256r1", raw)
		if err != nil {
			return "", err
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return "", err
		}
		ck, err := crypto.UnmarshalECDSAPublicKey(der)
		if err != nil {
			return "", err
		}
		return peer.IDFromPublicKey(ck)
	default:
		return "", fmt.Errorf("unsupported signing public key length %d", len(raw))
	}
}

func mergeSortedUint32Sets(m map[uint32]bool, extra []uint32) map[uint32]bool {
	out := make(map[uint32]bool, len(m)+len(extra))
	for id := range m {
		out[id] = true
	}
	for _, id := range extra {
		out[id] = true
	}
	return out
}

func sortedUint32Keys(m map[uint32]bool) []uint32 {
	if len(m) == 0 {
		return nil
	}
	out := make([]uint32, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func cloneTTPKeys(keys []*api.ThirdPartyVerifierKey) []*api.ThirdPartyVerifierKey {
	if len(keys) == 0 {
		return nil
	}
	out := make([]*api.ThirdPartyVerifierKey, 0, len(keys))
	for _, k := range keys {
		if k != nil {
			out = append(out, proto.Clone(k).(*api.ThirdPartyVerifierKey))
		}
	}
	return out
}

// LocalRootSigner implements local-dev backed by storage.Store.
type LocalRootSigner struct {
	store storage.Store

	mu      sync.RWMutex
	revoked map[uint32]bool
}

// NewLocalRootSigner creates a local-dev RootSigner backed by store.
func NewLocalRootSigner(store storage.Store) *LocalRootSigner {
	return &LocalRootSigner{
		store:   store,
		revoked: make(map[uint32]bool),
	}
}

func (l *LocalRootSigner) Mode() SignerMode { return ModeLocalDev }

func (l *LocalRootSigner) SignerFor(ctx context.Context, _ SigningPurpose) (stdcrypto.Signer, uint32, error) {
	priv, _, err := l.store.GetCurrentKey(ctx)
	if err != nil {
		return nil, 0, err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, 0, errors.New("current store key is empty or invalid")
	}
	return priv, 0, nil
}

func (l *LocalRootSigner) CurrentPublicKey(ctx context.Context) ([]byte, error) {
	_, pub, err := l.store.GetCurrentKey(ctx)
	if err != nil {
		return nil, err
	}
	return slices.Clone(pub), nil
}

func (l *LocalRootSigner) ValidLegacyPublicKeys(ctx context.Context) ([]ed25519.PublicKey, error) {
	return l.store.GetAllValidPublicKeys(ctx)
}

func (l *LocalRootSigner) TrustedTier0Keys(context.Context) (map[uint32]stdcrypto.PublicKey, error) {
	return nil, nil
}

func (l *LocalRootSigner) IntermediateCerts(context.Context) (map[uint32]*api.IntermediateIssuerCert, error) {
	return nil, nil
}

func (l *LocalRootSigner) RevokedIntermediateKeyIDs(context.Context) ([]uint32, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return sortedUint32Keys(l.revoked), nil
}

func (l *LocalRootSigner) RevokeIntermediate(_ context.Context, keyID uint32) error {
	if _, err := api.DecodeRootKeyID(keyID); err != nil || api.IsTier0RootKeyID(keyID) {
		return fmt.Errorf("invalid Tier-1 intermediate key_id 0x%08x", keyID)
	}
	l.mu.Lock()
	l.revoked[keyID] = true
	l.mu.Unlock()
	return nil
}

func (l *LocalRootSigner) ActiveBiscuitKeySet(ctx context.Context, _ uint64, ttpKeys []*api.ThirdPartyVerifierKey, _ []uint32) (*api.KeysResponse, error) {
	validKeys, err := l.store.GetAllValidKeys(ctx)
	if err != nil {
		return nil, err
	}
	resp := &api.KeysResponse{
		TrustedThirdPartyKeys: cloneTTPKeys(ttpKeys),
	}
	privs := make([]ed25519.PrivateKey, 0, len(validKeys))
	for _, k := range validKeys {
		resp.PublicKeys = append(resp.PublicKeys, k.Public)
		privs = append(privs, k.Private)
	}
	if err := api.SignKeysResponse(resp, privs, time.Now()); err != nil {
		return nil, err
	}
	return resp, nil
}

func (l *LocalRootSigner) OIDCSigner() OIDCSigner { return nil }

// ExternalRootSigner implements external KMS/HSM using an opaque KMS/HSM crypto.Signer
// identified by a Tier-0 RootKeyID, without persisting private keys in SQL.
type ExternalRootSigner struct {
	signer     stdcrypto.Signer
	rootKeyID  uint32 // valid Tier-0 RootKeyID (non-zero)
	notBefore  time.Time
	expiresAt  time.Time
	oidcSigner OIDCSigner

	mu      sync.RWMutex
	revoked map[uint32]bool
}

// NewExternalRootSigner constructs an external KMS/HSM RootSigner. rootKeyID MUST be a
// valid non-zero Tier-0 RootKeyID so /keys v2 and router leases verify cleanly.
func NewExternalRootSigner(signer stdcrypto.Signer, rootKeyID uint32, notBefore, expiresAt time.Time, oidcSigner OIDCSigner) (*ExternalRootSigner, error) {
	if api.IsNilInterfaceOrValue(signer) {
		return nil, errors.New("external root signer cannot be nil")
	}
	if _, _, err := encodeSigningPublicKey(signer.Public()); err != nil {
		return nil, fmt.Errorf("external root signer public key: %w", err)
	}
	if !api.IsTier0RootKeyID(rootKeyID) {
		return nil, fmt.Errorf("external root_key_id 0x%08x must be a valid non-zero Tier-0 root key ID", rootKeyID)
	}
	if api.IsNilInterfaceOrValue(oidcSigner) {
		return nil, errors.New("external root signer requires a non-nil OIDCSigner")
	}
	if _, ok := oidcSigner.(*LocalES256Signer); ok {
		return nil, errors.New("external root signer forbids software LocalES256Signer")
	}
	return &ExternalRootSigner{
		signer:     signer,
		rootKeyID:  rootKeyID,
		notBefore:  notBefore,
		expiresAt:  expiresAt,
		oidcSigner: oidcSigner,
		revoked:    make(map[uint32]bool),
	}, nil
}

func (e *ExternalRootSigner) Mode() SignerMode { return ModeCloudKMSHSM }

func (e *ExternalRootSigner) SignerFor(context.Context, SigningPurpose) (stdcrypto.Signer, uint32, error) {
	now := time.Now()
	if !e.notBefore.IsZero() && now.Before(e.notBefore) {
		return nil, 0, fmt.Errorf("external root key 0x%08x is not yet valid", e.rootKeyID)
	}
	if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
		return nil, 0, fmt.Errorf("external root key 0x%08x is expired", e.rootKeyID)
	}
	return e.signer, e.rootKeyID, nil
}

func (e *ExternalRootSigner) CurrentPublicKey(context.Context) ([]byte, error) {
	_, raw, err := encodeSigningPublicKey(e.signer.Public())
	return raw, err
}

func (e *ExternalRootSigner) ValidLegacyPublicKeys(context.Context) ([]ed25519.PublicKey, error) {
	return nil, nil
}

func (e *ExternalRootSigner) TrustedTier0Keys(context.Context) (map[uint32]stdcrypto.PublicKey, error) {
	return map[uint32]stdcrypto.PublicKey{e.rootKeyID: e.signer.Public()}, nil
}

func (e *ExternalRootSigner) IntermediateCerts(context.Context) (map[uint32]*api.IntermediateIssuerCert, error) {
	return nil, nil
}

func (e *ExternalRootSigner) RevokedIntermediateKeyIDs(context.Context) ([]uint32, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return sortedUint32Keys(e.revoked), nil
}

func (e *ExternalRootSigner) RevokeIntermediate(_ context.Context, keyID uint32) error {
	if _, err := api.DecodeRootKeyID(keyID); err != nil || api.IsTier0RootKeyID(keyID) {
		return fmt.Errorf("invalid Tier-1 intermediate key_id 0x%08x", keyID)
	}
	e.mu.Lock()
	e.revoked[keyID] = true
	e.mu.Unlock()
	return nil
}

func (e *ExternalRootSigner) ActiveBiscuitKeySet(ctx context.Context, epoch uint64, ttpKeys []*api.ThirdPartyVerifierKey, extraRevoked []uint32) (*api.KeysResponse, error) {
	alg, rawPub, err := encodeSigningPublicKey(e.signer.Public())
	if err != nil {
		return nil, err
	}
	e.mu.RLock()
	revoked := sortedUint32Keys(mergeSortedUint32Sets(e.revoked, extraRevoked))
	e.mu.RUnlock()
	entry := &api.RootKeyEntry{
		RootKeyId: e.rootKeyID,
		Algorithm: alg,
		PublicKey: rawPub,
	}
	if !e.notBefore.IsZero() {
		entry.NotBeforeTime = timestamppb.New(e.notBefore)
	}
	if !e.expiresAt.IsZero() {
		entry.ExpireTime = timestamppb.New(e.expiresAt)
	}
	resp := &api.KeysResponse{
		QuorumEpoch:               epoch,
		RootKeys:                  []*api.RootKeyEntry{entry},
		RevokedIntermediateKeyIds: revoked,
		TrustedThirdPartyKeys:     cloneTTPKeys(ttpKeys),
	}
	if alg == "ed25519" {
		resp.PublicKeys = [][]byte{rawPub}
	}
	signer, kid, err := e.SignerFor(ctx, PurposeKeysResponse)
	if err != nil {
		return nil, err
	}
	if err := api.SignKeysResponseV2(resp, kid, signer, time.Now()); err != nil {
		return nil, err
	}
	return resp, nil
}

func (e *ExternalRootSigner) OIDCSigner() OIDCSigner { return e.oidcSigner }

// BFTRootSignerConfig configures a BFT threshold ROAST+FROST RootSigner.
type BFTRootSignerConfig struct {
	Tier0          *frost.Coordinator
	Tier0KeyID     uint32
	Tier0NotBefore time.Time
	Tier0ExpiresAt time.Time
	Tier1          *frost.Coordinator
	Tier1Cert      *api.IntermediateIssuerCert
	ExtraCerts     []*api.IntermediateIssuerCert
	DomainAttest   *api.MultiDomainAttestationProof
	OIDCSigner     OIDCSigner
}

// BFTRootSigner implements BFT threshold signing using a Tier-0 ROAST+FROST coordinator and
// an optional Tier-0-certified Tier-1 fast-cell ROAST+FROST coordinator. Zero
// private keys exist in memory in reconstructed form or in SQLStore.
type BFTRootSigner struct {
	tier0          *frost.Coordinator
	tier0KeyID     uint32
	tier0NotBefore time.Time
	tier0ExpiresAt time.Time
	tier1          *frost.Coordinator
	tier1Cert      *api.IntermediateIssuerCert
	domainAttest   *api.MultiDomainAttestationProof
	oidcSigner     OIDCSigner

	mu      sync.RWMutex
	certs   map[uint32]*api.IntermediateIssuerCert
	revoked map[uint32]bool
}

// NewBFTRootSigner validates and constructs a BFTRootSigner.
func NewBFTRootSigner(cfg BFTRootSignerConfig) (*BFTRootSigner, error) {
	if fipsmode.Active() {
		return nil, errors.New("bft root signer: FIPS 140-3 mode forbids software FROST(Ed25519) signing outside the validated FIPS module; use ExternalRootSigner with a FIPS 140-3 KMS/HSM")
	}
	if cfg.Tier0 == nil {
		return nil, errors.New("bft root signer: Tier-0 coordinator cannot be nil")
	}
	if !api.IsTier0RootKeyID(cfg.Tier0KeyID) {
		return nil, fmt.Errorf("bft root signer: tier0_key_id 0x%08x is not a valid Tier-0 root key ID", cfg.Tier0KeyID)
	}
	if api.IsNilInterfaceOrValue(cfg.OIDCSigner) {
		return nil, errors.New("bft root signer: OIDCSigner cannot be nil in BFT threshold mode")
	}
	if _, ok := cfg.OIDCSigner.(*LocalES256Signer); ok {
		return nil, errors.New("bft root signer: forbids software LocalES256Signer in BFT threshold mode")
	}
	tier0Pub := cfg.Tier0.PublicKeyPackage().GroupPublicKey()
	trustedTier0 := map[uint32]stdcrypto.PublicKey{cfg.Tier0KeyID: tier0Pub}
	now := time.Now()
	certs := make(map[uint32]*api.IntermediateIssuerCert)

	var tier1Cert *api.IntermediateIssuerCert
	if cfg.Tier1 != nil || cfg.Tier1Cert != nil {
		if cfg.Tier1 == nil || cfg.Tier1Cert == nil {
			return nil, errors.New("bft root signer: Tier1 and Tier1Cert must both be set or both be nil")
		}
		kid := cfg.Tier1Cert.GetKeyId()
		if !api.IsWorkloadCellRootKeyID(kid) {
			return nil, fmt.Errorf("bft root signer: active online Tier1Cert key_id 0x%08x must be a workload (0x1) cell", kid)
		}
		if cfg.Tier1Cert.GetParentRootKeyId() != cfg.Tier0KeyID {
			return nil, fmt.Errorf("bft root signer: Tier1Cert parent 0x%08x != Tier0KeyID 0x%08x", cfg.Tier1Cert.GetParentRootKeyId(), cfg.Tier0KeyID)
		}
		if err := api.VerifyIntermediateIssuerCert(cfg.Tier1Cert, trustedTier0, now); err != nil {
			return nil, fmt.Errorf("bft root signer: invalid Tier1Cert: %w", err)
		}
		certPub, err := api.ParseSigningPublicKey(cfg.Tier1Cert.GetAlgorithm(), cfg.Tier1Cert.GetPublicKey())
		if err != nil {
			return nil, fmt.Errorf("bft root signer: invalid Tier1Cert public key: %w", err)
		}
		t1Pub := cfg.Tier1.PublicKeyPackage().GroupPublicKey()
		certEd, ok := certPub.(ed25519.PublicKey)
		if !ok || !certEd.Equal(t1Pub) {
			return nil, errors.New("bft root signer: Tier1Cert public key does not match Tier1 coordinator")
		}
		tier1Cert = proto.Clone(cfg.Tier1Cert).(*api.IntermediateIssuerCert)
		certs[kid] = tier1Cert
	}
	for i, c := range cfg.ExtraCerts {
		if c == nil {
			continue
		}
		kid := c.GetKeyId()
		if !api.IsWorkloadCellRootKeyID(kid) && !api.IsPartitionCellRootKeyID(kid) {
			return nil, fmt.Errorf("bft root signer: ExtraCerts[%d] key_id 0x%08x must be class 0x1 or 0x2", i, kid)
		}
		if _, dup := certs[kid]; dup {
			return nil, fmt.Errorf("bft root signer: ExtraCerts[%d] duplicates key_id 0x%08x", i, kid)
		}
		if err := api.VerifyIntermediateIssuerCert(c, trustedTier0, now); err != nil {
			return nil, fmt.Errorf("bft root signer: invalid ExtraCerts[%d]: %w", i, err)
		}
		certs[kid] = proto.Clone(c).(*api.IntermediateIssuerCert)
	}

	var da *api.MultiDomainAttestationProof
	if cfg.DomainAttest != nil {
		da = proto.Clone(cfg.DomainAttest).(*api.MultiDomainAttestationProof)
	}
	return &BFTRootSigner{
		tier0:          cfg.Tier0,
		tier0KeyID:     cfg.Tier0KeyID,
		tier0NotBefore: cfg.Tier0NotBefore,
		tier0ExpiresAt: cfg.Tier0ExpiresAt,
		tier1:          cfg.Tier1,
		tier1Cert:      tier1Cert,
		domainAttest:   da,
		oidcSigner:     cfg.OIDCSigner,
		certs:          certs,
		revoked:        make(map[uint32]bool),
	}, nil
}

func (b *BFTRootSigner) Mode() SignerMode { return ModeBFTThreshold }

// Tier0Quorum returns the configured Tier-0 (MinSigners, MaxSigners).
func (b *BFTRootSigner) Tier0Quorum() (int, int) {
	pkg := b.tier0.PublicKeyPackage()
	return pkg.MinSigners, pkg.MaxSigners
}

// Tier1Cert returns a defensive copy of the active Tier-1 cell certificate, or nil.
func (b *BFTRootSigner) Tier1Cert() *api.IntermediateIssuerCert {
	if b.tier1Cert == nil {
		return nil
	}
	return proto.Clone(b.tier1Cert).(*api.IntermediateIssuerCert)
}

func (b *BFTRootSigner) checkTier0Window(now time.Time) error {
	if !b.tier0NotBefore.IsZero() && now.Before(b.tier0NotBefore) {
		return fmt.Errorf("bft root signer: Tier-0 key 0x%08x is not yet valid", b.tier0KeyID)
	}
	if !b.tier0ExpiresAt.IsZero() && !now.Before(b.tier0ExpiresAt) {
		return fmt.Errorf("bft root signer: Tier-0 key 0x%08x is expired", b.tier0KeyID)
	}
	return nil
}

func (b *BFTRootSigner) SignerFor(ctx context.Context, purpose SigningPurpose) (stdcrypto.Signer, uint32, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	now := time.Now()
	switch purpose {
	case PurposeWorkloadBiscuit:
		if b.tier1 != nil && b.tier1Cert != nil {
			kid := b.tier1Cert.GetKeyId()
			b.mu.RLock()
			isRevoked := b.revoked[kid]
			b.mu.RUnlock()
			if isRevoked {
				return nil, 0, fmt.Errorf("bft root signer: Tier-1 intermediate cell 0x%08x is revoked", kid)
			}
			if nbf := b.tier1Cert.GetNotBeforeTime(); nbf != nil && now.Before(nbf.AsTime()) {
				return nil, 0, fmt.Errorf("bft root signer: Tier-1 intermediate cell 0x%08x is not yet valid", kid)
			}
			if exp := b.tier1Cert.GetExpireTime(); exp != nil && !now.Before(exp.AsTime()) {
				return nil, 0, fmt.Errorf("bft root signer: Tier-1 intermediate cell 0x%08x is expired", kid)
			}
			return &ctxBoundSigner{ctx: ctx, coord: b.tier1}, kid, nil
		}
		if err := b.checkTier0Window(now); err != nil {
			return nil, 0, err
		}
		return &ctxBoundSigner{ctx: ctx, coord: b.tier0}, b.tier0KeyID, nil
	case PurposeRootBiscuitInfra,
		PurposeKeysResponse,
		PurposeRevocationsResponse,
		PurposeControlPlaneInfo,
		PurposePolicyResponse,
		PurposeMeshEvent,
		PurposeIntermediateCert,
		PurposeRestoreReseed:
		if err := b.checkTier0Window(now); err != nil {
			return nil, 0, err
		}
		return &ctxBoundSigner{ctx: ctx, coord: b.tier0}, b.tier0KeyID, nil
	default:
		return nil, 0, fmt.Errorf("bft root signer: unknown signing purpose %d", purpose)
	}
}

type ctxBoundSigner struct {
	ctx   context.Context
	coord *frost.Coordinator
}

func (c *ctxBoundSigner) Public() stdcrypto.PublicKey { return c.coord.Public() }

func (c *ctxBoundSigner) Sign(_ io.Reader, digest []byte, opts stdcrypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != stdcrypto.Hash(0) {
		return nil, errors.New("bft root signer: Ed25519 cannot sign pre-hashed digests")
	}
	return c.coord.SignContext(c.ctx, digest)
}

func (b *BFTRootSigner) CurrentPublicKey(context.Context) ([]byte, error) {
	return b.tier0.PublicKeyPackage().GroupPublicKey(), nil
}

func (b *BFTRootSigner) ValidLegacyPublicKeys(context.Context) ([]ed25519.PublicKey, error) {
	return nil, nil
}

func (b *BFTRootSigner) TrustedTier0Keys(context.Context) (map[uint32]stdcrypto.PublicKey, error) {
	return map[uint32]stdcrypto.PublicKey{
		b.tier0KeyID: b.tier0.PublicKeyPackage().GroupPublicKey(),
	}, nil
}

func (b *BFTRootSigner) IntermediateCerts(context.Context) (map[uint32]*api.IntermediateIssuerCert, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make(map[uint32]*api.IntermediateIssuerCert, len(b.certs))
	for id, c := range b.certs {
		out[id] = proto.Clone(c).(*api.IntermediateIssuerCert)
	}
	return out, nil
}

func (b *BFTRootSigner) RevokedIntermediateKeyIDs(context.Context) ([]uint32, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return sortedUint32Keys(b.revoked), nil
}

func (b *BFTRootSigner) RevokeIntermediate(_ context.Context, keyID uint32) error {
	if _, err := api.DecodeRootKeyID(keyID); err != nil || api.IsTier0RootKeyID(keyID) {
		return fmt.Errorf("invalid Tier-1 intermediate key_id 0x%08x", keyID)
	}
	b.mu.Lock()
	b.revoked[keyID] = true
	b.mu.Unlock()
	return nil
}

func (b *BFTRootSigner) ActiveBiscuitKeySet(ctx context.Context, epoch uint64, ttpKeys []*api.ThirdPartyVerifierKey, extraRevoked []uint32) (*api.KeysResponse, error) {
	now := time.Now()
	pub := b.tier0.PublicKeyPackage().GroupPublicKey()
	rootEntry := &api.RootKeyEntry{
		RootKeyId: b.tier0KeyID,
		Algorithm: "ed25519",
		PublicKey: pub,
	}
	if !b.tier0NotBefore.IsZero() {
		rootEntry.NotBeforeTime = timestamppb.New(b.tier0NotBefore)
	}
	if !b.tier0ExpiresAt.IsZero() {
		rootEntry.ExpireTime = timestamppb.New(b.tier0ExpiresAt)
	}

	b.mu.RLock()
	revokedSet := mergeSortedUint32Sets(b.revoked, extraRevoked)
	revoked := sortedUint32Keys(revokedSet)
	certIDs := make([]uint32, 0, len(b.certs))
	for id := range b.certs {
		if revokedSet[id] {
			continue
		}
		certIDs = append(certIDs, id)
	}
	slices.Sort(certIDs)
	activeCerts := make([]*api.IntermediateIssuerCert, 0, len(certIDs))
	for _, id := range certIDs {
		c := b.certs[id]
		if exp := c.GetExpireTime(); exp != nil && !now.Before(exp.AsTime()) {
			continue
		}
		if nbf := c.GetNotBeforeTime(); nbf != nil && now.Before(nbf.AsTime()) {
			continue
		}
		activeCerts = append(activeCerts, proto.Clone(c).(*api.IntermediateIssuerCert))
	}
	b.mu.RUnlock()

	var da *api.MultiDomainAttestationProof
	if b.domainAttest != nil && b.domainAttest.GetQuorumEpoch() == epoch {
		da = proto.Clone(b.domainAttest).(*api.MultiDomainAttestationProof)
	}
	resp := &api.KeysResponse{
		PublicKeys:                [][]byte{pub},
		QuorumEpoch:               epoch,
		RootKeys:                  []*api.RootKeyEntry{rootEntry},
		IntermediateCerts:         activeCerts,
		RevokedIntermediateKeyIds: revoked,
		DomainAttestation:         da,
		TrustedThirdPartyKeys:     cloneTTPKeys(ttpKeys),
	}
	signer, kid, err := b.SignerFor(ctx, PurposeKeysResponse)
	if err != nil {
		return nil, err
	}
	if err := api.SignKeysResponseV2(resp, kid, signer, now); err != nil {
		return nil, err
	}
	return resp, nil
}

func (b *BFTRootSigner) OIDCSigner() OIDCSigner { return b.oidcSigner }

// Tier0KeyID returns the configured Tier-0 unified 32-bit RootKeyID.
func (b *BFTRootSigner) Tier0KeyID() uint32 { return b.tier0KeyID }

type signingKeyLoadError struct{ err error }

func (e *signingKeyLoadError) Error() string { return e.err.Error() }
func (e *signingKeyLoadError) Unwrap() error { return e.err }

func mustEncodePub(pub stdcrypto.PublicKey) []byte {
	_, raw, err := encodeSigningPublicKey(pub)
	if err != nil {
		return nil
	}
	return raw
}

func (s *Server) isBFTThresholdRequired() bool {
	return s.config.RequireBFTThreshold ||
		(s.config.GenesisManifest != nil && s.config.GenesisManifest.RequireBFTThreshold) ||
		(s.rootSigner != nil && s.rootSigner.Mode() == ModeBFTThreshold)
}

func (s *Server) currentPolicyEpoch(ctx context.Context) (uint64, error) {
	if s.store == nil {
		return 1, nil
	}
	return s.store.GetPolicyEpoch(ctx)
}

func (s *Server) mergedRevokedIntermediateKeyIDs(ctx context.Context, now time.Time) ([]uint32, error) {
	memIDs, err := s.rootSigner.RevokedIntermediateKeyIDs(ctx)
	if err != nil {
		return nil, err
	}
	merged := make(map[uint32]bool, len(memIDs))
	for _, id := range memIDs {
		merged[id] = true
	}
	if s.store != nil {
		dbMap, err := s.store.ListRevokedIntermediateKeys(ctx, now)
		if err != nil {
			return nil, err
		}
		for id := range dbMap {
			merged[id] = true
		}
	}
	return sortedUint32Keys(merged), nil
}

func (s *Server) signerFor(ctx context.Context, purpose SigningPurpose) (stdcrypto.Signer, uint32, error) {
	if api.IsNilInterfaceOrValue(s.rootSigner) {
		return nil, 0, errors.New("root signer is not initialized")
	}
	return s.rootSigner.SignerFor(ctx, purpose)
}

// signerForMintRequest selects the appropriate Tier-0 or Tier-1 signer for a
// Biscuit minting request, accounting for both subjectHW and actorHW,
// case-insensitive privileged roles, durable Tier-1 revocation, and whether the
// request's attributes fit inside the active Tier-1 cell's IssuerScopeConstraints.
func (s *Server) signerForMintRequest(ctx context.Context, roles []string, subjectHW, actorHW *identity.HardwarePosture, labels map[string]string, claims jwt.MapClaims, attestedClaims map[string][]string, policyRoles []*api.PolicyRole) (stdcrypto.Signer, *uint32, error) {
	purpose := purposeForRoles(roles, subjectHW, actorHW)
	if purpose == PurposeWorkloadBiscuit {
		if bft, ok := s.rootSigner.(*BFTRootSigner); ok {
			if t1Cert := bft.Tier1Cert(); t1Cert != nil {
				if !mintRequestFitsTier1Scope(t1Cert.GetScope(), roles, subjectHW, actorHW, labels, claims, attestedClaims, policyRoles) {
					purpose = PurposeRootBiscuitInfra
				}
			}
		}
	}
	signer, kid, err := s.signerFor(ctx, purpose)
	if err != nil {
		return nil, nil, err
	}
	if kid != 0 && !api.IsTier0RootKeyID(kid) && s.store != nil {
		revoked, rErr := s.store.IsIntermediateKeyRevoked(ctx, kid, time.Now())
		if rErr != nil {
			return nil, nil, rErr
		}
		if revoked {
			_ = s.rootSigner.RevokeIntermediate(ctx, kid)
			return nil, nil, fmt.Errorf("Tier-1 intermediate cell 0x%08x is revoked", kid)
		}
	}
	if kid == 0 {
		return signer, nil, nil
	}
	return signer, &kid, nil
}

func (s *Server) clampExpiryForIssuer(ctx context.Context, rootKeyID *uint32, expiry, now time.Time) (time.Time, error) {
	if rootKeyID == nil || api.IsTier0RootKeyID(*rootKeyID) {
		return expiry, nil
	}
	certs, err := s.rootSigner.IntermediateCerts(ctx)
	if err != nil {
		return time.Time{}, err
	}
	cert := certs[*rootKeyID]
	if cert == nil {
		return time.Time{}, fmt.Errorf("missing intermediate cert for 0x%08x", *rootKeyID)
	}
	if exp := cert.GetExpireTime(); exp != nil {
		ce := exp.AsTime()
		if !now.Before(ce) {
			return time.Time{}, fmt.Errorf("intermediate cert 0x%08x is expired", *rootKeyID)
		}
		if ce.Before(expiry) {
			expiry = ce
		}
	}
	if ttl := cert.GetScope().GetMaxTokenTtl(); ttl != nil && ttl.IsValid() && ttl.AsDuration() > 0 {
		capExp := now.Add(ttl.AsDuration())
		if capExp.Before(expiry) {
			expiry = capExp
		}
	}
	return expiry, nil
}

func (s *Server) scopedVerifyOptions(ctx context.Context, now time.Time, allowExpired bool) (identity.ScopedVerifyOptions, error) {
	tier0, err := s.rootSigner.TrustedTier0Keys(ctx)
	if err != nil {
		return identity.ScopedVerifyOptions{}, &signingKeyLoadError{err: err}
	}
	legacy, err := s.rootSigner.ValidLegacyPublicKeys(ctx)
	if err != nil {
		return identity.ScopedVerifyOptions{}, &signingKeyLoadError{err: err}
	}
	certs, err := s.rootSigner.IntermediateCerts(ctx)
	if err != nil {
		return identity.ScopedVerifyOptions{}, &signingKeyLoadError{err: err}
	}
	revAt := now
	if allowExpired {
		// On /refresh (allowExpired=true), include expired revoked intermediate
		// rows so sibling replicas still holding an expired cert cannot accept
		// a Biscuit minted by a revoked Tier-1 cell.
		revAt = time.Time{}
	}
	revIDs, err := s.mergedRevokedIntermediateKeyIDs(ctx, revAt)
	if err != nil {
		return identity.ScopedVerifyOptions{}, &signingKeyLoadError{err: err}
	}
	revSet := make(map[uint32]bool, len(revIDs))
	for _, id := range revIDs {
		revSet[id] = true
	}
	return identity.ScopedVerifyOptions{
		TrustedTier0:           tier0,
		TrustedLegacy:          legacy,
		IntermediateCerts:      certs,
		IsIntermediateRevoked:  func(id uint32) bool { return revSet[id] },
		RequireStrictRootKeyID: s.rootSigner.Mode() != ModeLocalDev,
		Now:                    now,
		AllowExpired:           allowExpired,
		Inbound:                s.inboundVerifyOptions(ctx),
	}, nil
}

func (s *Server) extractPeerIDFromBiscuit(ctx context.Context, raw []byte, enforceExpiry bool) (peer.ID, error) {
	if s.rootSigner.Mode() == ModeLocalDev {
		trustedKeys, err := s.store.GetAllValidPublicKeys(ctx)
		if err != nil {
			return "", &signingKeyLoadError{err: err}
		}
		if enforceExpiry {
			return identity.VerifyAndExtractPeerID(trustedKeys, raw, s.config.BiscuitTimeout)
		}
		return identity.VerifyExpiredAndExtractPeerID(trustedKeys, raw, s.config.BiscuitTimeout)
	}
	opts, err := s.scopedVerifyOptions(ctx, time.Now(), !enforceExpiry)
	if err != nil {
		return "", err
	}
	_, authorizer, _, _, _, _, err := identity.VerifyBiscuitWithScopeAuthorizer(raw, "", s.config.BiscuitTimeout, opts)
	if err != nil {
		return "", err
	}
	return identity.ExtractPeerIDFromAuthorizer(authorizer)
}

func (s *Server) verifyRouterLeaseBiscuit(ctx context.Context, raw []byte, expectedPeer peer.ID) (*biscuit.Biscuit, stdcrypto.PublicKey, error) {
	if s.rootSigner.Mode() == ModeLocalDev {
		cpPubKeys, err := s.store.GetAllValidPublicKeys(ctx)
		if err != nil {
			return nil, nil, err
		}
		return identity.VerifyBiscuitAndGetKey(raw, expectedPeer, cpPubKeys, s.config.BiscuitTimeout)
	}
	opts, err := s.scopedVerifyOptions(ctx, time.Now(), false)
	if err != nil {
		return nil, nil, err
	}
	parsed, _, verifyingKey, kid, _, _, err := identity.VerifyBiscuitWithScopeAuthorizer(raw, expectedPeer, s.config.BiscuitTimeout, opts)
	if err != nil {
		return nil, nil, err
	}
	if kid == nil || !api.IsTier0RootKeyID(*kid) {
		return nil, nil, errors.New("router lease biscuit must be signed by a Tier-0 root key")
	}
	return parsed.Biscuit, verifyingKey, nil
}

func (s *Server) inspectVerifiedBiscuit(ctx context.Context, raw []byte) (*identity.VerifiedBiscuitClaims, int, error) {
	if s.rootSigner.Mode() == ModeLocalDev {
		trustedKeys, err := s.store.GetAllValidPublicKeys(ctx)
		if err != nil {
			return nil, 500, fmt.Errorf("failed to load signing keys: %w", err)
		}
		claims, err := identity.InspectVerifiedBiscuitWithOptions(raw, trustedKeys, s.config.BiscuitTimeout, s.inboundVerifyOptions(ctx))
		if err != nil {
			return nil, 403, err
		}
		return claims, 200, nil
	}
	opts, err := s.scopedVerifyOptions(ctx, time.Now(), false)
	if err != nil {
		return nil, 500, err
	}
	claims, err := identity.InspectVerifiedBiscuitWithScope(raw, s.config.BiscuitTimeout, opts)
	if err != nil {
		return nil, 403, err
	}
	return claims, 200, nil
}

// RevokeIntermediateKey durably persists a Tier-1 intermediate cell revocation
// in storage.Store until expiresAt, marks it revoked in the active RootSigner,
// and broadcasts a Tier-0-signed INTERMEDIATE_REVOKED MeshEvent.
func (s *Server) RevokeIntermediateKey(ctx context.Context, keyID uint32, expiresAt time.Time) error {
	if _, err := api.DecodeRootKeyID(keyID); err != nil || api.IsTier0RootKeyID(keyID) {
		return fmt.Errorf("invalid Tier-1 intermediate key_id 0x%08x", keyID)
	}
	now := time.Now()
	var certExp time.Time
	if certs, err := s.rootSigner.IntermediateCerts(ctx); err == nil {
		if c := certs[keyID]; c != nil && c.GetExpireTime() != nil {
			certExp = c.GetExpireTime().AsTime()
		}
	}
	if expiresAt.IsZero() {
		expiresAt = certExp
		if expiresAt.IsZero() || !expiresAt.After(now) {
			expiresAt = now.Add(24 * time.Hour)
		}
	} else {
		if !expiresAt.After(now) {
			return errors.New("intermediate key revocation expiresAt must be in the future")
		}
		if !certExp.IsZero() && expiresAt.Before(certExp) {
			expiresAt = certExp
		}
	}
	if s.store != nil {
		if err := s.store.SaveRevokedIntermediateKey(ctx, keyID, expiresAt); err != nil {
			return fmt.Errorf("persist revoked intermediate key 0x%08x: %w", keyID, err)
		}
	}
	if err := s.rootSigner.RevokeIntermediate(ctx, keyID); err != nil {
		return err
	}
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], keyID)
	if err := s.getMeshAdapter().PublishEvent(ctx, api.MeshEvent_INTERMEDIATE_REVOKED, "", payload[:]); err != nil {
		return fmt.Errorf("publish INTERMEDIATE_REVOKED for 0x%08x: %w", keyID, err)
	}
	return nil
}
