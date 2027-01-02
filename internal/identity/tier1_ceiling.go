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

package identity

import (
	stdcrypto "crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
)

var (
	// ErrTier1CeilingViolation indicates a Tier-1 intermediate issuer minted a
	// Biscuit exceeding its Tier-0-signed IssuerScopeConstraints or carrying an
	// unauthorized Block-0 predicate, rule, check, or scope.
	ErrTier1CeilingViolation = errors.New("biscuit violates Tier-1 intermediate issuer capability ceiling")
	// ErrCanaryTrapToken indicates a Biscuit carries a 0x3 overt canary-trap
	// RootKeyID and MUST be rejected immediately as a honey-credential alarm.
	ErrCanaryTrapToken = errors.New("biscuit carries Tier-1 canary trap root_key_id")
	// ErrPartitionCellNotActive indicates a Biscuit carries a 0x2 partition contingency
	// RootKeyID without a verified active PartitionSubEpochCert chain.
	ErrPartitionCellNotActive = errors.New("biscuit carries partition contingency root_key_id without active verified partition cert")
	// ErrIntermediateKeyRevoked indicates a Tier-1 intermediate issuer key_id
	// has been revoked (via INTERMEDIATE_REVOKED or RevocationsResponse).
	ErrIntermediateKeyRevoked = errors.New("tier-1 intermediate issuer key is revoked")
)

// ScopedVerifyOptions configures offline RootKeyID-indexed verification using
// biscuit-go Biscuit v3.3 AuthorizerFrom and exhaustive Block-0 Tier-1 ceiling checks.
type ScopedVerifyOptions struct {
	// TrustedTier0 maps valid Tier-0 RootKeyIDs (class 0x0) to Ed25519 or P-256 public keys.
	TrustedTier0 map[uint32]stdcrypto.PublicKey
	// TrustedLegacy holds legacy untagged (RootKeyID == nil) Ed25519 control-plane keys.
	TrustedLegacy []ed25519.PublicKey
	// IntermediateCerts holds Tier-0-signed Tier-1 IntermediateIssuerCerts indexed by key_id.
	// Every selected cert's signature and validity window is verified against TrustedTier0 at Now.
	IntermediateCerts map[uint32]*api.IntermediateIssuerCert
	// IsIntermediateRevoked reports whether a Tier-1 key_id is currently revoked.
	IsIntermediateRevoked func(keyID uint32) bool
	// RequireStrictRootKeyID rejects untagged (RootKeyID == nil) Biscuits (BFT threshold).
	RequireStrictRootKeyID bool
	// Partition chain parameters required to admit class 0x2 TIER1_PARTITION_CELL tokens.
	PartitionCertChain  []*api.PartitionSubEpochCert
	PartitionRoster     []*api.RouterInfo
	PartitionBaseEpoch  uint64
	PartitionBaseSalt   []byte
	PartitionSettings   api.DirectorySettings
	PartitionAnchorTime time.Time
	// Now overrides the effective security clock (e.g., monotonic T_effective =
	// max(T_hwm, T_anchor + delta_M) for partition clock-rollback defense).
	Now time.Time
	// AllowExpired skips token expiration enforcement (strictly for the
	// control-plane refresh flow, which binds the caller via session + challenge).
	AllowExpired bool
	// Inbound configures pre-ECDSA third-party block verification.
	Inbound InboundVerifyOptions
}

const (
	// Tier1MaxClockSkew bounds tolerated clock lag when verifying a Tier-1
	// token's expiration against scope.max_token_ttl at offline verifiers.
	Tier1MaxClockSkew = 30 * time.Second

	maxTier1BiscuitBytes        = 64 * 1024
	maxTier1AuthorityBlockBytes = 32 * 1024
	maxTier1BlockSymbols        = 1024
	maxTier1IdentityValueBytes  = 1024
)

func isAlwaysForbiddenTier1Role(role string) bool {
	return strings.EqualFold(role, api.RoleRouter) ||
		strings.EqualFold(role, api.RoleControlPlane) ||
		strings.EqualFold(role, api.RoleAuditor) ||
		strings.EqualFold(role, api.RoleAdmin)
}

// AttachTier1RoleCeilingCheck adds a Biscuit v3.3 `reject if` check to
// authorizer so that any role($r) derived from signed mesh policy rules (e.g.,
// via group/user/claim/node bindings) outside scope.AllowedRoles or inside
// forbidden/always-forbidden roles fails authorization.
func AttachTier1RoleCeilingCheck(authorizer biscuit.Authorizer, scope *api.IssuerScopeConstraints) {
	if authorizer == nil || scope == nil {
		return
	}
	forbidden := make(map[string]bool, len(scope.GetForbiddenRoles()))
	for _, r := range scope.GetForbiddenRoles() {
		forbidden[strings.ToLower(r)] = true
	}
	allowed := make(biscuit.Set, 0, len(scope.GetAllowedRoles()))
	for _, r := range scope.GetAllowedRoles() {
		if isAlwaysForbiddenTier1Role(r) || forbidden[strings.ToLower(r)] {
			continue
		}
		allowed = append(allowed, biscuit.String(r))
	}
	rule := biscuit.Rule{
		Body: []biscuit.Predicate{{
			Name: api.FactRole,
			IDs:  []biscuit.Term{biscuit.Variable("r")},
		}},
	}
	if len(allowed) > 0 {
		rule.Expressions = []biscuit.Expression{{
			biscuit.Value{Term: allowed},
			biscuit.Value{Term: biscuit.Variable("r")},
			biscuit.BinaryContains,
			biscuit.UnaryNegate,
		}}
	}
	authorizer.AddCheck(biscuit.Check{
		Kind:    biscuit.CheckKindReject,
		Queries: []biscuit.Rule{rule},
	})
}

// VerifyBiscuitWithScope verifies raw offline via Biscuit v3.3 AuthorizerFrom (on a
// fresh unmarshal so concurrent symbol-table mutation is impossible), enforces
// RootKeyID class dispatch (0x0 Tier-0, 0x1 workload, 0x2 partition-gated, 0x3
// canary trap reject, 0x4..0xF reject), checks expiration against opts.Now,
// checks optional authority peer binding, and runs exhaustive Block-0 ceiling
// enforcement for every Tier-1 intermediate issuer.
//
// Note: when expectedPeer != "", this enforces RequireAuthorityBinding (node()
// only). Callers verifying delegated session Biscuits (actor_node +
// client_peer_id without node) MUST pass expectedPeer == "" and invoke
// RequireAuthorityRequestBinding on the returned *biscuit.Biscuit.
func VerifyBiscuitWithScope(raw []byte, expectedPeer peer.ID, timeout time.Duration, opts ScopedVerifyOptions) (*biscuit.Biscuit, stdcrypto.PublicKey, *uint32, time.Time, error) {
	parsed, _, verifyingKey, kid, expiry, _, err := VerifyBiscuitWithScopeAuthorizer(raw, expectedPeer, timeout, opts)
	if err != nil {
		return nil, nil, nil, time.Time{}, err
	}
	return parsed.Biscuit, verifyingKey, kid, expiry, nil
}

// VerifyBiscuitWithScopeAuthorizer is VerifyBiscuitWithScope returning the
// parsed inbound container, verified Authorizer (already equipped with
// AttachTier1RoleCeilingCheck for Tier-1 tokens), and verified Tier-1 cert so
// callers can extract peer IDs or claims without re-unmarshaling or casting to
// Ed25519.
func VerifyBiscuitWithScopeAuthorizer(raw []byte, expectedPeer peer.ID, timeout time.Duration, opts ScopedVerifyOptions) (*ParsedInboundBiscuit, biscuit.Authorizer, stdcrypto.PublicKey, *uint32, time.Time, *api.IntermediateIssuerCert, error) {
	if len(raw) > maxTier1BiscuitBytes {
		return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("%w: biscuit size %d exceeds maximum %d bytes", ErrTier1CeilingViolation, len(raw), maxTier1BiscuitBytes)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	inboundOpts := opts.Inbound
	if inboundOpts.Now.IsZero() {
		inboundOpts.Now = now
	}
	parsed, err := UnmarshalInboundWithOptions(raw, inboundOpts)
	if err != nil {
		return nil, nil, nil, nil, time.Time{}, nil, err
	}
	b := parsed.Biscuit
	rules := parsed.TaskRules
	authOpts := AuthorizerOptions(timeout)

	kid := b.RootKeyID()
	var (
		authorizer      biscuit.Authorizer
		verifyingKey    stdcrypto.PublicKey
		tier1Cert       *api.IntermediateIssuerCert
		partitionCapExp time.Time
		outKID          *uint32
	)

	authorizeAt := func(auth biscuit.Authorizer, scope *api.IssuerScopeConstraints) error {
		if !opts.AllowExpired {
			auth.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
				Name: api.FactTime,
				IDs:  []biscuit.Term{biscuit.Date(now)},
			}})
			auth.AddCheck(api.ControlPlaneStaticTimeCheck)
		}
		if scope != nil {
			AttachTier1RoleCeilingCheck(auth, scope)
		}
		// Do not append an allow-if-true policy: callers may attach deny/allow
		// policies onto the returned authorizer without being shadowed. A token
		// passing all checks and reject-checks returns ErrNoMatchingPolicy.
		if err := auth.Authorize(); err != nil && !errors.Is(err, biscuit.ErrNoMatchingPolicy) {
			return err
		}
		return nil
	}

	if kid == nil {
		if opts.RequireStrictRootKeyID {
			return nil, nil, nil, nil, time.Time{}, nil, errors.New("untagged biscuit (missing root_key_id) rejected when strict root key IDs are required")
		}
		var lastErr error
		for i, pub := range opts.TrustedLegacy {
			candidateBiscuit := b
			candidateParsed := parsed
			if i > 0 {
				// Re-unmarshal per key attempt so Authorizer never shares a
				// mutated symbol slice with an earlier failed attempt.
				p2, uErr := UnmarshalInboundWithOptions(raw, inboundOpts)
				if uErr != nil {
					return nil, nil, nil, nil, time.Time{}, nil, uErr
				}
				candidateParsed = p2
				candidateBiscuit = p2.Biscuit
			}
			cand, aErr := candidateBiscuit.Authorizer(pub, authOpts...)
			if aErr != nil {
				lastErr = aErr
				continue
			}
			if aErr := authorizeAt(cand, nil); aErr != nil {
				lastErr = aErr
				continue
			}
			parsed = candidateParsed
			b = candidateBiscuit
			authorizer = cand
			verifyingKey = pub
			break
		}
		if authorizer == nil {
			if lastErr == nil {
				lastErr = errors.New("no trusted legacy keys")
			}
			return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("biscuit verification failed: %w", lastErr)
		}
	} else {
		idVal := *kid
		outKID = &idVal
		parts, err := api.DecodeRootKeyID(idVal)
		if err != nil {
			return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("invalid biscuit root_key_id: %w", err)
		}
		switch parts.Class {
		case api.RootKeyClassTier0BFTRoot:
			pub, ok := opts.TrustedTier0[idVal]
			if !ok {
				return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("tier-0 root_key_id 0x%08x is not trusted", idVal)
			}
			verifyingKey = pub
		case api.RootKeyClassTier1CanaryTrap:
			return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("%w: 0x%08x", ErrCanaryTrapToken, idVal)
		case api.RootKeyClassTier1PartitionCell:
			if len(opts.PartitionCertChain) == 0 {
				return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("%w: 0x%08x", ErrPartitionCellNotActive, idVal)
			}
			if err := api.VerifyPartitionSubEpochCertChain(opts.PartitionCertChain, opts.PartitionRoster, opts.PartitionBaseEpoch, opts.PartitionBaseSalt, opts.PartitionSettings, opts.PartitionAnchorTime, now); err != nil {
				return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("%w: %w", ErrPartitionCellNotActive, err)
			}
			lastCert := opts.PartitionCertChain[len(opts.PartitionCertChain)-1]
			if lastCert == nil || lastCert.GetExpireTime() == nil || !lastCert.GetExpireTime().IsValid() {
				return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("%w: missing partition cert expire_time", ErrPartitionCellNotActive)
			}
			partitionCapExp = lastCert.GetExpireTime().AsTime()
			fallthrough
		case api.RootKeyClassTier1WorkloadCell:
			if opts.IsIntermediateRevoked != nil && opts.IsIntermediateRevoked(idVal) {
				return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("%w: 0x%08x", ErrIntermediateKeyRevoked, idVal)
			}
			cert := opts.IntermediateCerts[idVal]
			if cert == nil || cert.GetKeyId() != idVal {
				return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("tier-1 intermediate cert 0x%08x is not trusted", idVal)
			}
			if err := api.VerifyIntermediateIssuerCertWithOptions(cert, opts.TrustedTier0, now, opts.AllowExpired); err != nil {
				return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("tier-1 intermediate cert 0x%08x invalid: %w", idVal, err)
			}
			pub, err := api.ParseSigningPublicKey(cert.GetAlgorithm(), cert.GetPublicKey())
			if err != nil {
				return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("tier-1 intermediate cert 0x%08x public key: %w", idVal, err)
			}
			tier1Cert = cert
			verifyingKey = pub
		default:
			return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("unsupported root_key_id class 0x%x", uint8(parts.Class))
		}

		cand, err := b.AuthorizerFrom(verifyingKey, authOpts...)
		if err != nil {
			return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("biscuit signature verification failed: %w", err)
		}
		// Run exhaustive Block-0 ceiling inspection before AttachTier1RoleCeilingCheck
		// so ceiling violations consistently return ErrTier1CeilingViolation.
		if tier1Cert != nil {
			if err := verifyTier1Ceiling(raw, *outKID, tier1Cert, now, opts.AllowExpired, partitionCapExp); err != nil {
				return nil, nil, nil, nil, time.Time{}, nil, err
			}
		}
		var scope *api.IssuerScopeConstraints
		if tier1Cert != nil {
			scope = tier1Cert.GetScope()
		}
		if err := authorizeAt(cand, scope); err != nil {
			return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("biscuit authorization failed: %w", err)
		}
		authorizer = cand
	}

	if expectedPeer != "" {
		if err := RequireAuthorityBinding(b, expectedPeer); err != nil {
			return nil, nil, nil, nil, time.Time{}, nil, err
		}
	}

	expiry, err := expirationOf(authorizer)
	if err != nil {
		return nil, nil, nil, nil, time.Time{}, nil, err
	}
	expiry = api.EffectiveTARExpiration(expiry, rules)
	if !opts.AllowExpired && !now.Before(expiry) {
		return nil, nil, nil, nil, time.Time{}, nil, fmt.Errorf("token expired at %s", expiry.UTC().Format(time.RFC3339))
	}

	return parsed, authorizer, verifyingKey, outKID, expiry, tier1Cert, nil
}

// verifyTier1Ceiling inspects raw's protobuf Block 0 (authority block) directly
// and rejects any fact, rule, check, scope, structural anomaly, or unknown
// field outside cert.Scope's exact ceiling.
func verifyTier1Ceiling(raw []byte, kid uint32, cert *api.IntermediateIssuerCert, now time.Time, allowExpired bool, partitionCapExp time.Time) error {
	scope := cert.GetScope()
	if scope == nil {
		return fmt.Errorf("%w: intermediate cert 0x%08x missing scope", ErrTier1CeilingViolation, kid)
	}
	if len(raw) > maxTier1BiscuitBytes {
		return fmt.Errorf("%w: biscuit size %d exceeds maximum %d bytes", ErrTier1CeilingViolation, len(raw), maxTier1BiscuitBytes)
	}
	var protoBiscuit pb.Biscuit
	if err := proto.Unmarshal(raw, &protoBiscuit); err != nil {
		return fmt.Errorf("%w: malformed biscuit protobuf: %v", ErrTier1CeilingViolation, err)
	}
	if len(protoBiscuit.ProtoReflect().GetUnknown()) > 0 {
		return fmt.Errorf("%w: biscuit envelope contains unknown protobuf fields", ErrTier1CeilingViolation)
	}
	authSB := protoBiscuit.GetAuthority()
	if authSB == nil || len(authSB.GetBlock()) == 0 {
		return fmt.Errorf("%w: missing authority block", ErrTier1CeilingViolation)
	}
	if len(authSB.ProtoReflect().GetUnknown()) > 0 {
		return fmt.Errorf("%w: authority signed block contains unknown protobuf fields", ErrTier1CeilingViolation)
	}
	if len(authSB.GetBlock()) > maxTier1AuthorityBlockBytes {
		return fmt.Errorf("%w: authority block size %d exceeds maximum %d bytes", ErrTier1CeilingViolation, len(authSB.GetBlock()), maxTier1AuthorityBlockBytes)
	}
	if authSB.GetExternalSignature() != nil {
		return fmt.Errorf("%w: authority block must not carry external signature", ErrTier1CeilingViolation)
	}
	var blk pb.Block
	if err := proto.Unmarshal(authSB.GetBlock(), &blk); err != nil {
		return fmt.Errorf("%w: malformed authority block: %v", ErrTier1CeilingViolation, err)
	}
	if len(blk.ProtoReflect().GetUnknown()) > 0 {
		return fmt.Errorf("%w: authority block contains unknown protobuf fields", ErrTier1CeilingViolation)
	}
	if ver := blk.GetVersion(); ver < biscuit.MinSchemaVersion || ver > biscuit.MaxSchemaVersion {
		return fmt.Errorf("%w: unsupported authority block version %d (want %d..%d)", ErrTier1CeilingViolation, ver, biscuit.MinSchemaVersion, biscuit.MaxSchemaVersion)
	}
	if len(blk.GetPublicKeys()) > 0 || blk.GetContext() != "" {
		return fmt.Errorf("%w: Tier-1 authority block must contain 0 public_keys and empty context", ErrTier1CeilingViolation)
	}
	if len(blk.GetRules()) > 0 || len(blk.GetChecks()) > 0 || len(blk.GetScope()) > 0 {
		return fmt.Errorf("%w: Tier-1 authority block must contain 0 rules, 0 checks, and 0 scopes", ErrTier1CeilingViolation)
	}

	allowedRoles := make(map[string]bool, len(scope.GetAllowedRoles()))
	for _, r := range scope.GetAllowedRoles() {
		allowedRoles[r] = true
	}
	forbiddenRoles := make(map[string]bool, len(scope.GetForbiddenRoles()))
	for _, r := range scope.GetForbiddenRoles() {
		forbiddenRoles[strings.ToLower(r)] = true
	}
	minAllowedRank := api.HardwareTierRank(scope.GetMaxAssuredHwTier()) // UNSPECIFIED -> 40 (fail closed)
	certExp := cert.GetExpireTime().AsTime()
	var maxTTL time.Duration
	if ttl := scope.GetMaxTokenTtl(); ttl != nil && ttl.IsValid() && ttl.AsDuration() > 0 {
		maxTTL = ttl.AsDuration()
	}

	syms := blk.GetSymbols()
	if len(syms) > maxTier1BlockSymbols {
		return fmt.Errorf("%w: authority block has %d symbols (max %d)", ErrTier1CeilingViolation, len(syms), maxTier1BlockSymbols)
	}
	seenSyms := make(map[string]bool, len(syms))
	for _, s := range syms {
		if seenSyms[s] {
			return fmt.Errorf("%w: authority block contains duplicate symbol %q", ErrTier1CeilingViolation, s)
		}
		seenSyms[s] = true
	}
	labels := make(map[string]string)
	var (
		issuedByCount       int
		expCount            int
		hwTierCount         int
		actorHWTierCount    int
		hwFamilyCount       int
		actorHWFamilyCount  int
		hwKeyHashCount      int
		actorHWKeyHashCount int
		tupleDigestCount    int
		actorTupleCount     int
		hwAttestedAtCount   int
		stratumCount        int
		sawActorHW          bool
		nodeCount           int
		actorNodeCount      int
		clientPeerIDCount   int
		boundPeerID         string
		clientPeerID        string
		issCount            int
		sawIdentityOrClaim  bool
	)

	checkTierFact := func(predName string, terms []*pb.Term) error {
		if len(terms) != 2 {
			return fmt.Errorf("%w: %s must have 2 terms (got %d)", ErrTier1CeilingViolation, predName, len(terms))
		}
		rank, okR := resolveProtoIntTerm(terms[0])
		tierName, okN := resolveProtoStringTerm(syms, terms[1])
		if !okR || !okN {
			return fmt.Errorf("%w: %s must carry (int, string)", ErrTier1CeilingViolation, predName)
		}
		tier, err := api.HardwareTierFromRank(rank)
		if err != nil || api.HardwareTierName(tier) != tierName {
			return fmt.Errorf("%w: %s(%d, %q) is not a canonical hardware tier", ErrTier1CeilingViolation, predName, rank, tierName)
		}
		if rank < minAllowedRank {
			return fmt.Errorf("%w: %s rank %d exceeds issuer ceiling %d (%s)", ErrTier1CeilingViolation, predName, rank, minAllowedRank, api.HardwareTierName(scope.GetMaxAssuredHwTier()))
		}
		return nil
	}

	checkCapFact := func(predName string, terms []*pb.Term) error {
		if len(terms) != 1 {
			return fmt.Errorf("%w: %s must have 1 term", ErrTier1CeilingViolation, predName)
		}
		capName, ok := resolveProtoStringTerm(syms, terms[0])
		if !ok {
			return fmt.Errorf("%w: %s must carry a string term", ErrTier1CeilingViolation, predName)
		}
		bit, err := api.HardwareCapBitFromName(capName)
		if err != nil {
			return fmt.Errorf("%w: %s unknown capability %q", ErrTier1CeilingViolation, predName, capName)
		}
		if bit&^scope.GetAllowedHwCapsMask() != 0 {
			return fmt.Errorf("%w: %s(%q) not permitted by allowed_hw_caps_mask 0x%x", ErrTier1CeilingViolation, predName, capName, scope.GetAllowedHwCapsMask())
		}
		return nil
	}

	checkCanonicalPeerFact := func(predName string, terms []*pb.Term) (string, error) {
		if len(terms) != 1 {
			return "", fmt.Errorf("%w: %s must have 1 term", ErrTier1CeilingViolation, predName)
		}
		rawPeer, ok := resolveProtoStringTerm(syms, terms[0])
		if !ok {
			return "", fmt.Errorf("%w: %s must carry a string term", ErrTier1CeilingViolation, predName)
		}
		pid, err := peer.Decode(rawPeer)
		if err != nil || pid.String() != rawPeer {
			return "", fmt.Errorf("%w: %s carries invalid or non-canonical peer ID %q", ErrTier1CeilingViolation, predName, rawPeer)
		}
		return rawPeer, nil
	}

	checkString1 := func(predName string, terms []*pb.Term) (string, error) {
		if len(terms) != 1 {
			return "", fmt.Errorf("%w: %s must have 1 term", ErrTier1CeilingViolation, predName)
		}
		v, ok := resolveProtoStringTerm(syms, terms[0])
		if !ok {
			return "", fmt.Errorf("%w: %s must carry a string term", ErrTier1CeilingViolation, predName)
		}
		return v, nil
	}

	checkBytes32 := func(predName string, terms []*pb.Term) error {
		if len(terms) != 1 {
			return fmt.Errorf("%w: %s must have 1 32-byte term", ErrTier1CeilingViolation, predName)
		}
		if _, ok := resolveProtoBytesTerm(terms[0], sha256.Size); !ok {
			return fmt.Errorf("%w: %s must carry 32 bytes", ErrTier1CeilingViolation, predName)
		}
		return nil
	}

	for _, f := range blk.GetFacts() {
		pred := f.GetPredicate()
		if pred == nil || pred.Name == nil {
			return fmt.Errorf("%w: Block-0 fact missing predicate", ErrTier1CeilingViolation)
		}
		name, ok := resolveBlockSymbol(syms, pred.GetName())
		if !ok {
			return fmt.Errorf("%w: Block-0 fact references unknown symbol %d", ErrTier1CeilingViolation, pred.GetName())
		}
		terms := pred.GetTerms()
		switch name {
		case api.FactIssuedBy:
			if len(terms) != 1 {
				return fmt.Errorf("%w: issued_by must have 1 term", ErrTier1CeilingViolation)
			}
			v, ok := resolveProtoIntTerm(terms[0])
			if !ok || v != int64(kid) {
				return fmt.Errorf("%w: issued_by(%d) does not match root_key_id 0x%08x", ErrTier1CeilingViolation, v, kid)
			}
			issuedByCount++

		case api.FactExpiration:
			if len(terms) != 1 {
				return fmt.Errorf("%w: expiration must have 1 date term", ErrTier1CeilingViolation)
			}
			exp, ok := resolveProtoDateTerm(terms[0])
			if !ok {
				return fmt.Errorf("%w: expiration must carry a date term", ErrTier1CeilingViolation)
			}
			if !allowExpired && !now.Before(exp) {
				return fmt.Errorf("%w: expiration %s is not in the future", ErrTier1CeilingViolation, exp.UTC().Format(time.RFC3339))
			}
			if exp.After(certExp) {
				return fmt.Errorf("%w: expiration %s exceeds intermediate cert expire_time %s", ErrTier1CeilingViolation, exp.UTC().Format(time.RFC3339), certExp.UTC().Format(time.RFC3339))
			}
			if !partitionCapExp.IsZero() && exp.After(partitionCapExp) {
				return fmt.Errorf("%w: expiration %s exceeds active partition sub-epoch cert expire_time %s", ErrTier1CeilingViolation, exp.UTC().Format(time.RFC3339), partitionCapExp.UTC().Format(time.RFC3339))
			}
			if !allowExpired && maxTTL > 0 && exp.After(now.Add(maxTTL+Tier1MaxClockSkew)) {
				return fmt.Errorf("%w: expiration %s exceeds max_token_ttl %s", ErrTier1CeilingViolation, exp.UTC().Format(time.RFC3339), maxTTL)
			}
			expCount++

		case api.FactHWTier:
			if err := checkTierFact(name, terms); err != nil {
				return err
			}
			hwTierCount++

		case api.FactActorHWTier:
			if err := checkTierFact(name, terms); err != nil {
				return err
			}
			actorHWTierCount++
			sawActorHW = true

		case api.FactHWCap:
			if err := checkCapFact(name, terms); err != nil {
				return err
			}

		case api.FactActorHWCap:
			if err := checkCapFact(name, terms); err != nil {
				return err
			}
			sawActorHW = true

		case api.FactHWFamily:
			fam, err := checkString1(name, terms)
			if err != nil {
				return err
			}
			if err := api.ValidateHWFamily(fam); err != nil {
				return fmt.Errorf("%w: invalid hw_family: %v", ErrTier1CeilingViolation, err)
			}
			hwFamilyCount++

		case api.FactActorHWFamily:
			fam, err := checkString1(name, terms)
			if err != nil {
				return err
			}
			if err := api.ValidateHWFamily(fam); err != nil {
				return fmt.Errorf("%w: invalid actor_hw_family: %v", ErrTier1CeilingViolation, err)
			}
			actorHWFamilyCount++
			sawActorHW = true

		case api.FactHWKeyHash:
			if err := checkBytes32(name, terms); err != nil {
				return err
			}
			hwKeyHashCount++

		case api.FactTupleDigest:
			if err := checkBytes32(name, terms); err != nil {
				return err
			}
			tupleDigestCount++

		case api.FactActorHWKeyHash:
			if err := checkBytes32(name, terms); err != nil {
				return err
			}
			actorHWKeyHashCount++
			sawActorHW = true

		case api.FactActorTupleDigest:
			if err := checkBytes32(name, terms); err != nil {
				return err
			}
			actorTupleCount++
			sawActorHW = true

		case api.FactHWAttestedAt:
			if len(terms) != 1 {
				return fmt.Errorf("%w: hw_attested_at must have 1 date term", ErrTier1CeilingViolation)
			}
			if _, ok := resolveProtoDateTerm(terms[0]); !ok {
				return fmt.Errorf("%w: hw_attested_at must carry a date term", ErrTier1CeilingViolation)
			}
			hwAttestedAtCount++

		case api.FactRole:
			if len(terms) != 1 {
				return fmt.Errorf("%w: role must have 1 term", ErrTier1CeilingViolation)
			}
			r, ok := resolveProtoStringTerm(syms, terms[0])
			if !ok {
				return fmt.Errorf("%w: role must carry a string term", ErrTier1CeilingViolation)
			}
			if isAlwaysForbiddenTier1Role(r) || forbiddenRoles[strings.ToLower(r)] {
				return fmt.Errorf("%w: role %q is forbidden for Tier-1 issuer", ErrTier1CeilingViolation, r)
			}
			if !allowedRoles[r] {
				return fmt.Errorf("%w: role %q is not in allowed_roles", ErrTier1CeilingViolation, r)
			}

		case api.FactLabel:
			if len(terms) != 2 {
				return fmt.Errorf("%w: label must have 2 terms", ErrTier1CeilingViolation)
			}
			k, okK := resolveProtoStringTerm(syms, terms[0])
			v, okV := resolveProtoStringTerm(syms, terms[1])
			if !okK || !okV {
				return fmt.Errorf("%w: label must carry (string, string)", ErrTier1CeilingViolation)
			}
			if err := api.ValidateLabelKeyNotReserved(k); err != nil {
				return fmt.Errorf("%w: invalid label key %q: %v", ErrTier1CeilingViolation, k, err)
			}
			if err := api.ValidateLabelValue(v); err != nil {
				return fmt.Errorf("%w: invalid label value for %q: %v", ErrTier1CeilingViolation, k, err)
			}
			if _, dup := labels[k]; dup {
				return fmt.Errorf("%w: duplicate label key %q", ErrTier1CeilingViolation, k)
			}
			labels[k] = v

		case api.FactClaim:
			if len(terms) != 2 {
				return fmt.Errorf("%w: claim must have 2 terms", ErrTier1CeilingViolation)
			}
			k, okK := resolveProtoStringTerm(syms, terms[0])
			v, okV := resolveProtoStringTerm(syms, terms[1])
			if !okK || !okV || k == "" {
				return fmt.Errorf("%w: claim must carry non-empty (string, string)", ErrTier1CeilingViolation)
			}
			if err := api.ValidateClaimKey(k); err != nil {
				return fmt.Errorf("%w: invalid claim key %q: %v", ErrTier1CeilingViolation, k, err)
			}
			if err := api.ValidateClaimValue(v); err != nil {
				return fmt.Errorf("%w: invalid claim value for %q: %v", ErrTier1CeilingViolation, k, err)
			}
			sawIdentityOrClaim = true
			if k == "iss" {
				if !slices.Contains(scope.GetAllowedClaimIssuers(), v) {
					return fmt.Errorf("%w: claim issuer %q not in allowed_claim_issuers", ErrTier1CeilingViolation, v)
				}
				issCount++
			}

		case api.FactDeclassifierKey:
			if !scope.GetAllowDeclassifierKey() {
				return fmt.Errorf("%w: declassifier_key is forbidden by issuer scope", ErrTier1CeilingViolation)
			}
			if err := checkBytes32(name, terms); err != nil {
				return err
			}

		case api.FactStratum:
			if !scope.GetAllowStratumClaim() {
				return fmt.Errorf("%w: stratum is forbidden by issuer scope", ErrTier1CeilingViolation)
			}
			if len(terms) != 1 {
				return fmt.Errorf("%w: stratum must have 1 int term", ErrTier1CeilingViolation)
			}
			st, ok := resolveProtoIntTerm(terms[0])
			if !ok || st <= 0 {
				return fmt.Errorf("%w: Tier-1 issuer cannot assert stratum %d (Stratum-0 is Tier-0 only)", ErrTier1CeilingViolation, st)
			}
			stratumCount++

		case api.FactNode:
			p, err := checkCanonicalPeerFact(name, terms)
			if err != nil {
				return err
			}
			boundPeerID = p
			nodeCount++

		case api.FactActorNode:
			p, err := checkCanonicalPeerFact(name, terms)
			if err != nil {
				return err
			}
			boundPeerID = p
			actorNodeCount++

		case api.FactClientPeerID:
			p, err := checkCanonicalPeerFact(name, terms)
			if err != nil {
				return err
			}
			clientPeerID = p
			clientPeerIDCount++

		case api.FactUser, api.FactEmail, api.FactGroup, api.FactIdpRole:
			v, err := checkString1(name, terms)
			if err != nil {
				return err
			}
			if v == "" || len(v) > maxTier1IdentityValueBytes {
				return fmt.Errorf("%w: %s value must be 1..%d bytes", ErrTier1CeilingViolation, name, maxTier1IdentityValueBytes)
			}
			sawIdentityOrClaim = true

		default:
			// All pre-materialized granted_* / http_granted_* / target_* / right /
			// mcp_tool_manifest and any unknown predicates are rejected in Tier-1
			// Block 0 so verifiers derive grants solely from signed /policies rules
			// constrained by scope.AllowedRoles.
			return fmt.Errorf("%w: disallowed Block-0 predicate %q for Tier-1 issuer", ErrTier1CeilingViolation, name)
		}
	}

	if issuedByCount != 1 {
		return fmt.Errorf("%w: expected exactly 1 issued_by fact (got %d)", ErrTier1CeilingViolation, issuedByCount)
	}
	if expCount != 1 {
		return fmt.Errorf("%w: expected exactly 1 expiration fact (got %d)", ErrTier1CeilingViolation, expCount)
	}
	if hwTierCount != 1 {
		return fmt.Errorf("%w: expected exactly 1 hw_tier fact (got %d)", ErrTier1CeilingViolation, hwTierCount)
	}
	if sawActorHW && actorHWTierCount != 1 {
		return fmt.Errorf("%w: expected exactly 1 actor_hw_tier fact when actor_hw_* facts are present (got %d)", ErrTier1CeilingViolation, actorHWTierCount)
	}
	if hwFamilyCount > 1 || actorHWFamilyCount > 1 || hwKeyHashCount > 1 || actorHWKeyHashCount > 1 ||
		tupleDigestCount > 1 || actorTupleCount > 1 || hwAttestedAtCount > 1 || stratumCount > 1 {
		return fmt.Errorf("%w: duplicate single-valued hardware or stratum fact in Block 0", ErrTier1CeilingViolation)
	}
	if nodeCount+actorNodeCount != 1 {
		return fmt.Errorf("%w: expected exactly 1 node or actor_node fact (got node=%d actor_node=%d)", ErrTier1CeilingViolation, nodeCount, actorNodeCount)
	}
	if clientPeerIDCount != 1 || clientPeerID != boundPeerID {
		return fmt.Errorf("%w: expected exactly 1 client_peer_id matching bound peer %q", ErrTier1CeilingViolation, boundPeerID)
	}
	if sawIdentityOrClaim && (len(scope.GetAllowedClaimIssuers()) == 0 || issCount != 1) {
		return fmt.Errorf("%w: identity/claim facts require exactly 1 claim(\"iss\", ...) in allowed_claim_issuers (got %d)", ErrTier1CeilingViolation, issCount)
	}
	if len(labels) > 0 {
		if len(scope.GetAllowedLabelPatterns()) == 0 {
			return fmt.Errorf("%w: labels are forbidden when allowed_label_patterns is empty", ErrTier1CeilingViolation)
		}
		if err := api.LabelPatternsAllow(scope.GetAllowedLabelPatterns(), labels); err != nil {
			return fmt.Errorf("%w: %v", ErrTier1CeilingViolation, err)
		}
	}
	return nil
}
