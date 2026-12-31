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
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
)

// DefaultAuthorizerTimeout bounds Datalog evaluation when no timeout is configured.
// biscuit-go defaults to 2ms of wall-clock time, of which a single authorization of
// a realistic token already spends ~0.14ms (~1.1ms under -race), so ordinary
// scheduling noise turns into a spurious denial.
const DefaultAuthorizerTimeout = 1 * time.Second

// Datalog world limits, biscuit-go's defaults made explicit. They bound the
// number of derived facts and fixpoint iterations, but neither preempts a
// single rule: one self-join over a few hundred facts runs to completion
// whatever these say, and on timeout biscuit-go's worker goroutine keeps
// computing. The only bound on attacker-authored rules is therefore that Agent Mesh
// never evaluates any: see UnmarshalInbound.
const (
	maxDatalogFacts      = 1000
	maxDatalogIterations = 100
)

// AuthorizerOptions returns the authorizer options enforcing a Datalog evaluation
// budget. A non-positive timeout falls back to DefaultAuthorizerTimeout.
func AuthorizerOptions(timeout time.Duration) []biscuit.AuthorizerOption {
	if timeout <= 0 {
		timeout = DefaultAuthorizerTimeout
	}
	return []biscuit.AuthorizerOption{biscuit.WithWorldOptions(
		datalog.WithMaxDuration(timeout),
		datalog.WithMaxFacts(maxDatalogFacts),
		datalog.WithMaxIterations(maxDatalogIterations),
	)}
}

// ErrAppendedBlocks is returned for a token that carries an invalid appended
// attenuation or third-party block (more than MaxTotalAppendedBlocks /
// MaxTARBlocks / MaxThirdPartyBlocks, oversized block, any rules/checks/scopes,
// unallowlisted predicate, revoked hardware key, or unpinned third-party key).
var ErrAppendedBlocks = errors.New("biscuit carries invalid appended blocks; only tar_block and pinned fact-only third-party blocks are permitted")

// UnmarshalInbound parses a token received from a peer or a client and
// validates any appended attenuation or third-party blocks BEFORE building a
// Datalog authorizer.
func UnmarshalInbound(biscuitData []byte) (*biscuit.Biscuit, []*api.TaskAuthorizationRule, error) {
	parsed, err := UnmarshalInboundWithOptions(biscuitData, InboundVerifyOptions{})
	if err != nil {
		return nil, nil, err
	}
	return parsed.Biscuit, parsed.TaskRules, nil
}

// UnmarshalInboundWithOptions executes pre-ECDSA structural validation and
// mandatory key pinning across all appended blocks (<= 8 first-party tar_block
// + <= 4 Biscuit v3.3 fact-only third-party blocks, <= 12 total, <= 4096 B/block,
// strictly 0 rules, 0 checks, 0 scopes) BEFORE biscuit.Unmarshal, ECDSA
// verification, or Authorizer creation.
func UnmarshalInboundWithOptions(biscuitData []byte, opts InboundVerifyOptions) (*ParsedInboundBiscuit, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var container pb.Biscuit
	if err := proto.Unmarshal(biscuitData, &container); err != nil {
		return nil, fmt.Errorf("malformed biscuit envelope: %w", err)
	}
	if container.GetAuthority() == nil {
		return nil, fmt.Errorf("malformed biscuit envelope: missing authority block")
	}
	if container.GetAuthority().GetExternalSignature() != nil {
		return nil, fmt.Errorf("%w: authority block cannot carry an external signature", ErrAppendedBlocks)
	}
	n := len(container.GetBlocks())
	if n > MaxTotalAppendedBlocks {
		return nil, fmt.Errorf("%w: block count %d exceeds maximum %d", ErrAppendedBlocks, n, MaxTotalAppendedBlocks)
	}

	var authHWKeys, authDeclassifierKeys [][sha256.Size]byte
	if n > 0 {
		var err error
		authHWKeys, authDeclassifierKeys, err = extractAuthorityKeyPins(container.GetAuthority().GetBlock())
		if err != nil {
			return nil, fmt.Errorf("malformed biscuit authority block: %w", err)
		}
	}

	tarSlots := make([]int, 0, n)
	var tpBlocks []*ParsedThirdPartyBlock
	tarCount := 0
	tpCount := 0
	hwPoPCount := 0

	for i, sb := range container.GetBlocks() {
		blockIdx := i + 1
		if len(sb.GetBlock()) > MaxAppendedBlockBytes {
			return nil, fmt.Errorf("%w: block %d size %d exceeds maximum %d bytes", ErrAppendedBlocks, blockIdx, len(sb.GetBlock()), MaxAppendedBlockBytes)
		}
		var blk pb.Block
		if err := proto.Unmarshal(sb.GetBlock(), &blk); err != nil {
			return nil, fmt.Errorf("%w: block %d malformed: %w", ErrAppendedBlocks, blockIdx, err)
		}
		if len(blk.GetRules()) != 0 {
			return nil, fmt.Errorf("%w: block %d contains %d rules (0 allowed)", ErrAppendedBlocks, blockIdx, len(blk.GetRules()))
		}
		if len(blk.GetChecks()) != 0 {
			return nil, fmt.Errorf("%w: block %d contains %d checks (0 allowed)", ErrAppendedBlocks, blockIdx, len(blk.GetChecks()))
		}
		if len(blk.GetScope()) != 0 {
			return nil, fmt.Errorf("%w: block %d contains %d scopes (0 allowed)", ErrAppendedBlocks, blockIdx, len(blk.GetScope()))
		}
		if len(blk.GetPublicKeys()) != 0 {
			return nil, fmt.Errorf("%w: block %d contains %d public keys (0 allowed)", ErrAppendedBlocks, blockIdx, len(blk.GetPublicKeys()))
		}
		if blk.GetContext() != "" {
			return nil, fmt.Errorf("%w: block %d contains non-empty context (empty required)", ErrAppendedBlocks, blockIdx)
		}

		if sb.GetExternalSignature() != nil {
			tpCount++
			if tpCount > MaxThirdPartyBlocks {
				return nil, fmt.Errorf("%w: third-party block count %d exceeds maximum %d", ErrAppendedBlocks, tpCount, MaxThirdPartyBlocks)
			}
			parsedTP, err := parseAndPinThirdPartyBlock(blockIdx, sb, &blk, authHWKeys, authDeclassifierKeys, opts, now)
			if err != nil {
				return nil, err
			}
			if parsedTP.Kind == api.FactTPHWPoP {
				hwPoPCount++
				if hwPoPCount > 1 {
					return nil, fmt.Errorf("%w: block %d duplicates %s (at most 1 allowed)", ErrAppendedBlocks, blockIdx, api.FactTPHWPoP)
				}
			}
			tpBlocks = append(tpBlocks, parsedTP)
			continue
		}

		tarCount++
		if tarCount > MaxTARBlocks {
			return nil, fmt.Errorf("%w: tar_block count %d exceeds maximum %d", ErrAppendedBlocks, tarCount, MaxTARBlocks)
		}
		if len(blk.GetSymbols()) > 2 {
			return nil, fmt.Errorf("%w: block %d contains %d symbols (at most 2 allowed)", ErrAppendedBlocks, blockIdx, len(blk.GetSymbols()))
		}
		if len(blk.GetFacts()) != 1 {
			return nil, fmt.Errorf("%w: block %d contains %d facts (1 tar_block fact required)", ErrAppendedBlocks, blockIdx, len(blk.GetFacts()))
		}
		pred := blk.GetFacts()[0].GetPredicate()
		if pred == nil || len(pred.GetTerms()) != 1 {
			return nil, fmt.Errorf("%w: block %d fact must have exactly 1 term", ErrAppendedBlocks, blockIdx)
		}
		if _, ok := pred.GetTerms()[0].GetContent().(*pb.Term_String_); !ok {
			return nil, fmt.Errorf("%w: block %d fact term must be a string", ErrAppendedBlocks, blockIdx)
		}
		tarSlots = append(tarSlots, i)
	}

	b, err := biscuit.Unmarshal(biscuitData)
	if err != nil {
		return nil, fmt.Errorf("malformed biscuit: %w", err)
	}
	if b.BlockCount() != n {
		return nil, fmt.Errorf("%w: block count mismatch (%d != %d)", ErrAppendedBlocks, b.BlockCount(), n)
	}

	var rules []*api.TaskAuthorizationRule
	var tarIndices []int
	if len(tarSlots) > 0 {
		codes := b.Code()
		if len(codes) != n {
			return nil, fmt.Errorf("%w: block code count mismatch (%d != %d)", ErrAppendedBlocks, len(codes), n)
		}
		rules = make([]*api.TaskAuthorizationRule, 0, len(tarSlots))
		tarIndices = make([]int, 0, len(tarSlots))
		for _, slot := range tarSlots {
			inner := strings.TrimSpace(codes[slot])
			inner = strings.TrimPrefix(inner, "Block {")
			inner = strings.TrimSuffix(inner, "}")
			inner = strings.TrimSpace(inner)
			rule, err := api.ParseTARBlockSource(inner)
			if err != nil {
				return nil, fmt.Errorf("%w: block %d: %w", ErrAppendedBlocks, slot+1, err)
			}
			rules = append(rules, rule)
			tarIndices = append(tarIndices, slot+1)
		}
	}

	return &ParsedInboundBiscuit{
		Biscuit:                   b,
		TaskRules:                 rules,
		TARBlockIndices:           tarIndices,
		ThirdPartyBlocks:          tpBlocks,
		AuthorityHWKeyHashes:      authHWKeys,
		AuthorityDeclassifierKeys: authDeclassifierKeys,
	}, nil
}

// AttenuateBiscuit appends a validated TaskAuthorizationRule as a single
// tar_block("<base64url>") fact block (with 0 rules and 0 checks) to an
// existing Biscuit token.
func AttenuateBiscuit(biscuitData []byte, rule *api.TaskAuthorizationRule) ([]byte, error) {
	return AttenuateBiscuitWithRand(rand.Reader, biscuitData, rule)
}

// AttenuateBiscuitWithRand is AttenuateBiscuit with an explicit random source
// (used by deterministic conformance vector generators).
func AttenuateBiscuitWithRand(rng io.Reader, biscuitData []byte, rule *api.TaskAuthorizationRule) ([]byte, error) {
	return AttenuateBiscuitWithOptions(rng, biscuitData, rule, InboundVerifyOptions{})
}

// AttenuateBiscuitWithOptions appends a validated TaskAuthorizationRule block
// to an unsealed Biscuit while supporting pre-existing Biscuit v3.3 third-party
// blocks (such as re-tainting chronologically after a tp_declassify block).
func AttenuateBiscuitWithOptions(rng io.Reader, biscuitData []byte, rule *api.TaskAuthorizationRule, opts InboundVerifyOptions) ([]byte, error) {
	if rng == nil {
		rng = rand.Reader
	}
	if rng != rand.Reader && fipsmode.Enforced() {
		return nil, errors.New("FIPS 140-3 mode forbids custom non-FIPS RNG for Biscuit attenuation")
	}
	if sealed, err := IsBiscuitSealed(biscuitData); err != nil {
		return nil, err
	} else if sealed {
		return nil, errors.New("cannot append tar_block to a sealed biscuit")
	}
	parsed, err := UnmarshalInboundWithOptions(biscuitData, opts)
	if err != nil {
		return nil, err
	}
	if len(parsed.TaskRules) >= api.MaxAttenuationBlocks {
		return nil, fmt.Errorf("%w: cannot append block %d (max %d)", ErrAppendedBlocks, len(parsed.TaskRules)+1, api.MaxAttenuationBlocks)
	}
	if len(parsed.TaskRules)+len(parsed.ThirdPartyBlocks) >= MaxTotalAppendedBlocks {
		return nil, fmt.Errorf("%w: total appended blocks %d reached max %d", ErrAppendedBlocks, len(parsed.TaskRules)+len(parsed.ThirdPartyBlocks), MaxTotalAppendedBlocks)
	}
	fact, err := api.EncodeTARBlockFact(rule)
	if err != nil {
		return nil, err
	}
	blockBuilder := parsed.Biscuit.CreateBlock()
	if err := blockBuilder.AddFact(fact); err != nil {
		return nil, fmt.Errorf("failed to add tar_block fact: %w", err)
	}
	attenuated, err := parsed.Biscuit.Append(rng, blockBuilder.Build())
	if err != nil {
		return nil, fmt.Errorf("failed to append tar_block to biscuit: %w", err)
	}
	return attenuated.Serialize()
}

// IsBiscuitSealed reports whether biscuitData carries a FinalSignature proof
// (sealed, no further blocks may be appended) rather than NextSecret.
// Fails closed on missing or unrecognized proof variants.
func IsBiscuitSealed(biscuitData []byte) (bool, error) {
	var container pb.Biscuit
	if err := proto.Unmarshal(biscuitData, &container); err != nil {
		return false, fmt.Errorf("unmarshal biscuit container: %w", err)
	}
	if container.GetProof() == nil {
		return false, errors.New("biscuit missing proof")
	}
	switch container.GetProof().GetContent().(type) {
	case *pb.Proof_FinalSignature:
		return true, nil
	case *pb.Proof_NextSecret:
		return false, nil
	default:
		return false, errors.New("biscuit has malformed or empty proof content")
	}
}

// SealBiscuitCopy returns a sealed outbound wire copy of biscuitData without
// mutating the caller's unsealed working handle. If biscuitData is already
// sealed, a fresh copy is returned unchanged. Preserves valid Biscuit v3.3
// third-party blocks already attached to the token.
func SealBiscuitCopy(biscuitData []byte) ([]byte, error) {
	return SealBiscuitCopyWithRand(rand.Reader, biscuitData)
}

// SealBiscuitCopyWithRand is SealBiscuitCopy with an explicit rng.
func SealBiscuitCopyWithRand(rng io.Reader, biscuitData []byte) ([]byte, error) {
	if rng == nil {
		rng = rand.Reader
	}
	if rng != rand.Reader && fipsmode.Enforced() {
		return nil, errors.New("FIPS 140-3 mode forbids custom non-FIPS RNG for Biscuit sealing")
	}
	sealed, err := IsBiscuitSealed(biscuitData)
	if err != nil {
		return nil, err
	}
	if sealed {
		return slices.Clone(biscuitData), nil
	}
	b, err := biscuit.Unmarshal(biscuitData)
	if err != nil {
		return nil, fmt.Errorf("unmarshal biscuit for wire sealing: %w", err)
	}
	out, err := b.Seal(rng)
	if err != nil {
		return nil, fmt.Errorf("failed to seal biscuit wire copy: %w", err)
	}
	return out.Serialize()
}

// SealBiscuit cryptographically seals a Biscuit token so no further blocks can
// be appended by a downstream holder.
// ErrNotABiscuit reports that the supplied bytes are not a serialized Biscuit
// token. Callers that seal real credentials before placing them on a P2P wire
// distinguish this from a real sealing failure so synthetic non-Biscuit stubs
// in unit tests remain distinguishable while real Biscuits fail closed.
var ErrNotABiscuit = errors.New("not a serialized biscuit")

// SealBiscuit seals raw Biscuit bytes so no further blocks can be appended.
// SealBiscuitWithRand is SealBiscuit with an explicit random source (used by
// deterministic conformance vector generators).
func SealBiscuit(biscuitData []byte) ([]byte, error) {
	return SealBiscuitWithRand(rand.Reader, biscuitData)
}

// SealBiscuitWithRand is SealBiscuit with an explicit random source (used by
// deterministic conformance vector generators).
func SealBiscuitWithRand(rng io.Reader, biscuitData []byte) ([]byte, error) {
	if rng == nil {
		rng = rand.Reader
	}
	if rng != rand.Reader && fipsmode.Enforced() {
		return nil, errors.New("FIPS 140-3 mode forbids custom non-FIPS RNG for Biscuit sealing")
	}
	b, _, err := UnmarshalInbound(biscuitData)
	if err != nil {
		return nil, err
	}
	sealed, err := b.Seal(rng)
	if err != nil {
		return nil, fmt.Errorf("failed to seal biscuit: %w", err)
	}
	return sealed.Serialize()
}

// SealBiscuitForWire seals a real Biscuit idempotently before sending it over a
// P2P wire surface so a remote peer cannot append tar_block attenuations
// offline. Already-sealed Biscuits are returned as-is. If raw is not a
// serialized Biscuit, ErrNotABiscuit is returned; any failure while sealing a
// valid Biscuit returns a non-ErrNotABiscuit error so callers fail closed.
func SealBiscuitForWire(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, ErrNotABiscuit
	}
	b, err := biscuit.Unmarshal(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotABiscuit, err)
	}
	sealed, err := b.Seal(rand.Reader)
	if err != nil {
		if strings.Contains(err.Error(), "already sealed") {
			return append([]byte(nil), raw...), nil
		}
		return nil, fmt.Errorf("failed to seal biscuit for wire: %w", err)
	}
	out, err := sealed.Serialize()
	if err != nil {
		return nil, fmt.Errorf("failed to serialize sealed biscuit: %w", err)
	}
	return out, nil
}

// ExtractTaskRules validates an inbound Biscuit's appended blocks and returns
// its decoded TaskAuthorizationRule chain (nil if authority-only).
func ExtractTaskRules(biscuitData []byte) ([]*api.TaskAuthorizationRule, error) {
	_, rules, err := UnmarshalInbound(biscuitData)
	return rules, err
}

// EnforceExpiration injects the current time and the expiration check into an
// authorizer. Every path that admits a biscuit must call this: expiry is a
// Datalog check over a time fact, so an authorizer built without the fact
// silently accepts expired tokens (see #296). A token carrying no expiration()
// fact fails the check, so this is fail-closed. The check does not refuse an
// expiration before 1970, so the path must also check the expiration in Go
// after the authorizer passes: see requireUnexpired.
func EnforceExpiration(authorizer biscuit.Authorizer) {
	EnforceExpirationAt(authorizer, time.Now())
}

// EnforceExpirationAt injects now (or time.Now() if zero) and the expiration
// check into an authorizer so callers using an injected monotonic clock
// (e.g., T_effective under partition clock-rollback protection) evaluate
// expiration consistently.
func EnforceExpirationAt(authorizer biscuit.Authorizer, now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	authorizer.AddFact(biscuit.Fact{
		Predicate: biscuit.Predicate{
			Name: api.FactTime,
			IDs:  []biscuit.Term{biscuit.Date(now)},
		},
	})
	authorizer.AddCheck(api.ControlPlaneStaticTimeCheck)
}

// authorityBlockID is the block index biscuit-go reports for a fact carried by
// the root-signed authority block. Every other index is an appended attenuation
// block, which any token holder can create without the root key.
const authorityBlockID = 0

// RequireAuthorityBinding checks that the token is bound to expectedPeer by an
// api.FactNode fact in the authority block.
//
// The block matters. biscuit-go's GetBlockID searches appended attenuation
// blocks too, and appending needs no root key, so a holder of anyone's token can
// append node(<their own peer id>) offline and satisfy a binding that only tests
// the error. Those facts are invisible to the Datalog authorizer (see
// TestAttenuationBlockFactsAreInvisibleToTheAuthorizer), so this lookup is the
// only place the distinction has to be made by hand.
func RequireAuthorityBinding(b *biscuit.Biscuit, expectedPeer peer.ID) error {
	return requireAuthorityFact(b, api.FactNode, expectedPeer.String())
}

// RequireAuthorityRequestBinding checks that a request token is bound to
// expectedPeer in the authority block: either as a direct member token
// carrying node(expectedPeer), or as a delegated session token (minted at
// POST /token/exchange) carrying both actor_node(expectedPeer) and
// client_peer_id(expectedPeer) in the authority block without node().
func RequireAuthorityRequestBinding(b *biscuit.Biscuit, expectedPeer peer.ID) error {
	if err := RequireAuthorityBinding(b, expectedPeer); err == nil {
		return nil
	}
	peerStr := expectedPeer.String()
	if err := requireAuthorityFact(b, api.FactActorNode, peerStr); err != nil {
		return fmt.Errorf("token is not bound to peer %s (neither %s nor %s in authority block): %w", expectedPeer, api.FactNode, api.FactActorNode, err)
	}
	if err := requireAuthorityFact(b, api.FactClientPeerID, peerStr); err != nil {
		return fmt.Errorf("delegated token is not bound to client peer %s: %w", expectedPeer, err)
	}
	return nil
}

func requireAuthorityFact(b *biscuit.Biscuit, factName, value string) error {
	boundFact := biscuit.Fact{Predicate: biscuit.Predicate{
		Name: factName,
		IDs:  []biscuit.Term{biscuit.String(value)},
	}}
	blockID, err := b.GetBlockID(boundFact)
	if err != nil {
		return fmt.Errorf("token is not bound to peer %s via %s: %w", value, factName, err)
	}
	if blockID != authorityBlockID {
		return fmt.Errorf("token is not bound to peer %s: %s fact comes from appended block %d, not the authority block", value, factName, blockID)
	}
	return nil
}

// validateExpiration refuses an expiration at or before the Unix epoch.
// Datalog stores a date as unsigned seconds since the epoch. It reads an
// earlier instant as a far future date, so the expiration check of
// EnforceExpiration passes for it and the token does not lapse. The epoch
// itself is the value of an unset Unix time, so it is refused too.
func validateExpiration(expiration time.Time) error {
	if expiration.Unix() <= 0 {
		return fmt.Errorf("%s %s is not after the Unix epoch: Datalog dates are unsigned", api.FactExpiration, expiration.UTC().Format(time.RFC3339))
	}
	return nil
}

// expirationOf reports the expiration() fact of an already-authorized token.
// It refuses an expiration that validateExpiration refuses.
func expirationOf(authorizer biscuit.Authorizer) (time.Time, error) {
	facts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_exp", IDs: []biscuit.Term{biscuit.Variable("e")}},
		Body: []biscuit.Predicate{{Name: api.FactExpiration, IDs: []biscuit.Term{biscuit.Variable("e")}}},
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("expiration query failed: %w", err)
	}

	// A token may carry several; the earliest is the one that binds.
	var earliest time.Time
	found := false
	for _, fact := range facts {
		if len(fact.IDs) != 1 {
			continue
		}
		date, ok := fact.IDs[0].(biscuit.Date)
		if !ok {
			continue
		}
		if t := time.Time(date); !found || t.Before(earliest) {
			earliest, found = t, true
		}
	}
	if !found {
		return time.Time{}, fmt.Errorf("no %s fact in token", api.FactExpiration)
	}
	if err := validateExpiration(earliest); err != nil {
		return time.Time{}, err
	}
	return earliest, nil
}

// requireUnexpired checks in Go that an already-authorized token carries an
// expiration() fact and that the expiration is after now. The Datalog check
// of EnforceExpiration is not sufficient alone: it admits an expiration
// before 1970 (see validateExpiration).
func requireUnexpired(authorizer biscuit.Authorizer, now time.Time) error {
	expiry, err := expirationOf(authorizer)
	if err != nil {
		return err
	}
	if !expiry.After(now) {
		return fmt.Errorf("token expired at %s", expiry.UTC().Format(time.RFC3339))
	}
	return nil
}

// HardwarePosture holds the control-plane-verified cryptographic hardware
// assurance attributes minted into Block 0's non-declarable hw_* / actor_hw_*
// namespace.
type HardwarePosture struct {
	Tier        api.HardwareTier
	Family      string
	CapMask     uint64
	HWKeyHash   []byte
	TupleDigest []byte
	AttestedAt  time.Time
}

// MintBiscuitToken generates a signed Biscuit token for a peer with policy rules based on JWT claims.
// labels are control-plane-attested key=value claims (canonical, pre-validated); empty means no claims.
func MintBiscuitToken(signingKey ed25519.PrivateKey, claims jwt.MapClaims, token *oidc.IDToken, remotePeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, labels map[string]string) ([]byte, []string, error) {
	return MintBiscuitTokenWithClaims(signingKey, claims, token, remotePeer, biscuitExpiry, roles, policyRoles, labels, nil)
}

// MintBiscuitTokenWithClaims is MintBiscuitToken with additional verified OIDC
// claims minted as authority claim(k, v) facts.
func MintBiscuitTokenWithClaims(signingKey ed25519.PrivateKey, claims jwt.MapClaims, token *oidc.IDToken, remotePeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, labels map[string]string, attestedClaims map[string][]string) ([]byte, []string, error) {
	return MintBiscuitTokenWithHardware(signingKey, claims, token, remotePeer, biscuitExpiry, roles, policyRoles, labels, attestedClaims, nil)
}

// MintBiscuitTokenWithHardware is MintBiscuitTokenWithClaims that also mints
// non-declarable Block-0 hardware posture facts and enforces role hardware floors.
func MintBiscuitTokenWithHardware(signingKey ed25519.PrivateKey, claims jwt.MapClaims, token *oidc.IDToken, remotePeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, labels map[string]string, attestedClaims map[string][]string, hw *HardwarePosture) ([]byte, []string, error) {
	return MintBiscuitTokenWithSigner(signingKey, nil, claims, token, remotePeer, biscuitExpiry, roles, policyRoles, labels, attestedClaims, hw)
}

// MintBiscuitTokenWithSigner mints a Biscuit signed by an opaque crypto.Signer
// (Ed25519 or P-256) with an optional unified 32-bit RootKeyID.
func MintBiscuitTokenWithSigner(signer stdcrypto.Signer, rootKeyID *uint32, claims jwt.MapClaims, token *oidc.IDToken, remotePeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, labels map[string]string, attestedClaims map[string][]string, hw *HardwarePosture) ([]byte, []string, error) {
	if claims == nil {
		return nil, nil, fmt.Errorf("claims cannot be nil")
	}

	biscuitBytes, mintedRoles, err := mintBiscuitWithBindingAndHardware(rand.Reader, signer, rootKeyID, remotePeer, false, roles, biscuitExpiry, claims, policyRoles, labels, attestedClaims, hw, nil)
	if err != nil {
		return nil, nil, err
	}
	return biscuitBytes, mintedRoles, nil
}

// MintDelegatedBiscuitToken generates a stateless Delegated Session Biscuit for
// a subject whose credential was exchanged by actorPeer at POST /token/exchange.
// The authority block carries client_peer_id(actorPeer) and
// actor_node(actorPeer), and deliberately omits node(actorPeer) so policy
// bindings targeting node:<actorPeer> never attach the node's roles to the
// delegated subject.
func MintDelegatedBiscuitToken(signingKey ed25519.PrivateKey, claims jwt.MapClaims, actorPeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, taskRule *api.TaskAuthorizationRule, seal bool) ([]byte, error) {
	return MintDelegatedBiscuitTokenWithRand(rand.Reader, signingKey, claims, actorPeer, biscuitExpiry, roles, policyRoles, taskRule, seal)
}

// MintDelegatedBiscuitTokenWithClaims is MintDelegatedBiscuitToken that also
// mints verified OIDC claims as authority claim(k, v) facts in Block 0.
func MintDelegatedBiscuitTokenWithClaims(signingKey ed25519.PrivateKey, claims jwt.MapClaims, actorPeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, attestedClaims map[string][]string, taskRule *api.TaskAuthorizationRule, seal bool) ([]byte, error) {
	return mintDelegatedBiscuitWithRand(rand.Reader, signingKey, claims, actorPeer, biscuitExpiry, roles, policyRoles, attestedClaims, nil, nil, taskRule, seal)
}

// MintDelegatedBiscuitTokenWithHardware is MintDelegatedBiscuitTokenWithClaims
// that also embeds both subject hw_* and carrying-actor actor_hw_* posture
// facts in Block 0 so verifiers compute the weakest-link meet offline.
func MintDelegatedBiscuitTokenWithHardware(signingKey ed25519.PrivateKey, claims jwt.MapClaims, actorPeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, attestedClaims map[string][]string, subjectHW, actorHW *HardwarePosture, taskRule *api.TaskAuthorizationRule, seal bool) ([]byte, error) {
	return mintDelegatedBiscuitWithRand(rand.Reader, signingKey, claims, actorPeer, biscuitExpiry, roles, policyRoles, attestedClaims, subjectHW, actorHW, taskRule, seal)
}

// MintDelegatedBiscuitTokenWithSigner is MintDelegatedBiscuitTokenWithHardware
// signed by an opaque crypto.Signer with an optional unified 32-bit RootKeyID.
func MintDelegatedBiscuitTokenWithSigner(signer stdcrypto.Signer, rootKeyID *uint32, claims jwt.MapClaims, actorPeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, attestedClaims map[string][]string, subjectHW, actorHW *HardwarePosture, taskRule *api.TaskAuthorizationRule, seal bool) ([]byte, error) {
	return mintDelegatedBiscuitWithSigner(rand.Reader, signer, rootKeyID, claims, actorPeer, biscuitExpiry, roles, policyRoles, attestedClaims, subjectHW, actorHW, taskRule, seal)
}

// MintDelegatedBiscuitTokenWithRand is MintDelegatedBiscuitToken with an
// explicit random source (used by deterministic conformance vector generators).
func MintDelegatedBiscuitTokenWithRand(rng io.Reader, signingKey ed25519.PrivateKey, claims jwt.MapClaims, actorPeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, taskRule *api.TaskAuthorizationRule, seal bool) ([]byte, error) {
	return mintDelegatedBiscuitWithRand(rng, signingKey, claims, actorPeer, biscuitExpiry, roles, policyRoles, nil, nil, nil, taskRule, seal)
}

func mintDelegatedBiscuitWithRand(rng io.Reader, signingKey ed25519.PrivateKey, claims jwt.MapClaims, actorPeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, attestedClaims map[string][]string, subjectHW, actorHW *HardwarePosture, taskRule *api.TaskAuthorizationRule, seal bool) ([]byte, error) {
	return mintDelegatedBiscuitWithSigner(rng, signingKey, nil, claims, actorPeer, biscuitExpiry, roles, policyRoles, attestedClaims, subjectHW, actorHW, taskRule, seal)
}

func mintDelegatedBiscuitWithSigner(rng io.Reader, signer stdcrypto.Signer, rootKeyID *uint32, claims jwt.MapClaims, actorPeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, attestedClaims map[string][]string, subjectHW, actorHW *HardwarePosture, taskRule *api.TaskAuthorizationRule, seal bool) ([]byte, error) {
	if claims == nil {
		return nil, fmt.Errorf("claims cannot be nil")
	}
	biscuitBytes, _, err := mintBiscuitWithBindingAndHardware(rng, signer, rootKeyID, actorPeer, true, roles, biscuitExpiry, claims, policyRoles, nil, attestedClaims, subjectHW, actorHW)
	if err != nil {
		return nil, err
	}
	if taskRule != nil {
		biscuitBytes, err = AttenuateBiscuitWithRand(rng, biscuitBytes, taskRule)
		if err != nil {
			return nil, err
		}
	}
	if seal {
		biscuitBytes, err = SealBiscuitWithRand(rng, biscuitBytes)
		if err != nil {
			return nil, err
		}
	}
	return biscuitBytes, nil
}

func mintBiscuit(signingKey ed25519.PrivateKey, remotePeer peer.ID, roles []string, expiration time.Time, claims jwt.MapClaims, policyRoles []*api.PolicyRole, labels map[string]string) ([]byte, error) {
	return mintBiscuitWithBinding(signingKey, remotePeer, false, roles, expiration, claims, policyRoles, labels, nil)
}

func mintBiscuitWithBinding(signingKey ed25519.PrivateKey, remotePeer peer.ID, delegated bool, roles []string, expiration time.Time, claims jwt.MapClaims, policyRoles []*api.PolicyRole, labels map[string]string, attestedClaims map[string][]string) ([]byte, error) {
	b, _, err := mintBiscuitWithBindingAndHardware(rand.Reader, signingKey, nil, remotePeer, delegated, roles, expiration, claims, policyRoles, labels, attestedClaims, nil, nil)
	return b, err
}

func roleSatisfiesHardware(pr *api.PolicyRole, delegated bool, subjectHW, actorHW *HardwarePosture) bool {
	if pr == nil {
		return true
	}
	subTier := api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY
	var subCaps uint64
	if subjectHW != nil {
		subTier = subjectHW.Tier
		subCaps = subjectHW.CapMask
	}
	actTier := subTier
	actCaps := subCaps
	if delegated {
		actTier = api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY
		actCaps = 0
		if actorHW != nil {
			actTier = actorHW.Tier
			actCaps = actorHW.CapMask
		}
	}
	effRank := api.EffectiveHardwareRank(subTier, actTier, api.HardwareTier_HARDWARE_TIER_UNSPECIFIED, delegated)
	actorRank := api.HardwareTierRank(actTier)
	effCaps := subCaps
	if delegated {
		effCaps = subCaps & actCaps
	}
	if pr.MinHwTier != api.HardwareTier_HARDWARE_TIER_UNSPECIFIED && !api.HardwareTierMeetsMin(effRank, pr.MinHwTier) {
		return false
	}
	if pr.MinActorHwTier != api.HardwareTier_HARDWARE_TIER_UNSPECIFIED && !api.HardwareTierMeetsMin(actorRank, pr.MinActorHwTier) {
		return false
	}
	if pr.RequiredHwCaps != 0 && !api.HardwareCapMaskSatisfies(effCaps, pr.RequiredHwCaps) {
		return false
	}
	if pr.RequiredActorHwCaps != 0 && !api.HardwareCapMaskSatisfies(actCaps, pr.RequiredActorHwCaps) {
		return false
	}
	return true
}

func mintBiscuitWithBindingAndRand(rng io.Reader, signingKey ed25519.PrivateKey, remotePeer peer.ID, delegated bool, roles []string, expiration time.Time, claims jwt.MapClaims, policyRoles []*api.PolicyRole, labels map[string]string, attestedClaims map[string][]string) ([]byte, error) {
	b, _, err := mintBiscuitWithBindingAndHardware(rng, signingKey, nil, remotePeer, delegated, roles, expiration, claims, policyRoles, labels, attestedClaims, nil, nil)
	return b, err
}

func mintBiscuitWithBindingAndHardware(rng io.Reader, signingKey stdcrypto.Signer, rootKeyID *uint32, remotePeer peer.ID, delegated bool, roles []string, expiration time.Time, claims jwt.MapClaims, policyRoles []*api.PolicyRole, labels map[string]string, attestedClaims map[string][]string, subjectHW, actorHW *HardwarePosture) ([]byte, []string, error) {
	if api.IsNilInterfaceOrValue(signingKey) {
		return nil, nil, errors.New("signing key cannot be nil")
	}
	if err := validateExpiration(expiration); err != nil {
		return nil, nil, fmt.Errorf("cannot mint biscuit: %w", err)
	}
	isTier1 := false
	if rootKeyID != nil {
		if _, err := api.DecodeRootKeyID(*rootKeyID); err != nil {
			return nil, nil, fmt.Errorf("invalid root_key_id: %w", err)
		}
		isTier1 = !api.IsTier0RootKeyID(*rootKeyID)
	}
	// biscuit-go's WithRNG wraps the reader in a private rngOption struct, which
	// fails Go's fips140only.ApprovedRandomReader type check under GODEBUG=fips140=only.
	// Omit WithRNG when using crypto/rand.Reader so biscuit-go uses rand.Reader directly.
	var builder biscuit.Builder
	if rng == nil || rng == rand.Reader {
		if rootKeyID != nil {
			builder = biscuit.NewBuilderWithSigner(signingKey, biscuit.WithRootKeyID(*rootKeyID))
		} else {
			builder = biscuit.NewBuilderWithSigner(signingKey)
		}
	} else {
		if fipsmode.Enforced() {
			return nil, nil, errors.New("FIPS 140-3 mode forbids custom non-FIPS RNG for Biscuit minting")
		}
		if rootKeyID != nil {
			builder = biscuit.NewBuilderWithSigner(signingKey, biscuit.WithRNG(rng), biscuit.WithRootKeyID(*rootKeyID))
		} else {
			builder = biscuit.NewBuilderWithSigner(signingKey, biscuit.WithRNG(rng))
		}
	}
	addedFacts := make(map[string]bool)
	addFact := func(fact biscuit.Fact) error {
		factStr := fact.String()
		if addedFacts[factStr] {
			return nil
		}
		if err := builder.AddAuthorityFact(fact); err != nil {
			return err
		}
		addedFacts[factStr] = true
		return nil
	}
	addedRules := make(map[string]bool)
	addRule := func(pr api.PolicyRule) error {
		if addedRules[pr.Text] {
			return nil
		}
		if err := builder.AddAuthorityRule(pr.Rule); err != nil {
			return err
		}
		addedRules[pr.Text] = true
		return nil
	}

	if rootKeyID != nil {
		if err := addFact(biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactIssuedBy,
			IDs:  []biscuit.Term{biscuit.Integer(int64(*rootKeyID))},
		}}); err != nil {
			return nil, nil, fmt.Errorf("failed to add issued_by fact: %w", err)
		}
	}

	if err := addFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactExpiration,
		IDs:  []biscuit.Term{biscuit.Date(expiration)},
	}}); err != nil {
		return nil, nil, fmt.Errorf("failed to add expiration fact: %w", err)
	}

	if delegated {
		if err := addFact(biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactActorNode,
			IDs:  []biscuit.Term{biscuit.String(remotePeer.String())},
		}}); err != nil {
			return nil, nil, fmt.Errorf("failed to add actor_node fact: %w", err)
		}
	} else {
		if err := addFact(biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactNode,
			IDs:  []biscuit.Term{biscuit.String(remotePeer.String())},
		}}); err != nil {
			return nil, nil, fmt.Errorf("failed to add node fact: %w", err)
		}
	}

	if err := addFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactClientPeerID,
		IDs:  []biscuit.Term{biscuit.String(remotePeer.String())},
	}}); err != nil {
		return nil, nil, fmt.Errorf("failed to add client_peer_id fact: %w", err)
	}

	// Non-declarable Block-0 hardware posture facts.
	if subjectHW != nil {
		hwFacts, err := api.BuildHardwareFacts(subjectHW.Tier, subjectHW.Family, subjectHW.CapMask, subjectHW.HWKeyHash, subjectHW.TupleDigest, subjectHW.AttestedAt, false)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid subject hardware posture: %w", err)
		}
		for _, fact := range hwFacts {
			if err := addFact(fact); err != nil {
				return nil, nil, fmt.Errorf("failed to add hardware posture fact: %w", err)
			}
		}
	}
	if delegated && actorHW != nil {
		actorFacts, err := api.BuildHardwareFacts(actorHW.Tier, actorHW.Family, actorHW.CapMask, actorHW.HWKeyHash, actorHW.TupleDigest, actorHW.AttestedAt, true)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid actor hardware posture: %w", err)
		}
		for _, fact := range actorFacts {
			if err := addFact(fact); err != nil {
				return nil, nil, fmt.Errorf("failed to add actor hardware posture fact: %w", err)
			}
		}
	}

	// One signed fact per declared label so a requirement is a single exact
	// match (see api.FactLabel).
	for _, fact := range api.LabelFacts(labels) {
		if err := addFact(fact); err != nil {
			return nil, nil, fmt.Errorf("failed to add label fact: %w", err)
		}
	}

	// Verified OIDC JWT claims configured via PolicyConfig (see api.FactClaim).
	// Always include the verified token issuer claim("iss", ...) when present in
	// OIDC/SPIFFE/K8s claims so offline verifiers and targeted SUBJECT_REVOKED
	// enforcement can deterministically compute SHA-256(iss || 0x00 || sub).
	effectiveClaims := attestedClaims
	if claims != nil {
		if iss, ok := claims["iss"].(string); ok {
			iss = strings.TrimSpace(iss)
			if iss != "" {
				if err := api.ValidateClaimValue(iss); err != nil {
					return nil, nil, fmt.Errorf("invalid issuer claim: %w", err)
				}
				if !slices.Contains(attestedClaims["iss"], iss) {
					clonedClaims := make(map[string][]string, len(attestedClaims)+1)
					for k, v := range attestedClaims {
						clonedClaims[k] = append([]string(nil), v...)
					}
					clonedClaims["iss"] = append(clonedClaims["iss"], iss)
					effectiveClaims = clonedClaims
				}
			}
		}
	}
	for _, fact := range api.ClaimFacts(effectiveClaims) {
		if err := addFact(fact); err != nil {
			return nil, nil, fmt.Errorf("failed to add claim fact: %w", err)
		}
	}

	if claims != nil {
		if err := translateClaimsToFacts(addFact, claims); err != nil {
			return nil, nil, err
		}
	}

	rolesMap := make(map[string]*api.PolicyRole)
	for _, pr := range policyRoles {
		if pr != nil {
			rolesMap[pr.Name] = pr
		}
	}

	sortedRoles := append([]string(nil), roles...)
	sort.Strings(sortedRoles)
	var mintedRoles []string
	var errs []error
	// Collected across every matched role and merged into Set facts once below: a token's
	// authorization is the union of its resolved roles' grants, so exact entries don't need to
	// stay siloed per role, and merging keeps fact counts flat regardless of how many roles match.
	var allServices []string
	var allTargets []string
	// What the holder may serve. A delegated subject serves nothing: it is a
	// caller the actor node speaks for, not a member that publishes.
	var allPublish []string
	var allIngress []*api.IngressGrant
	var allowIngressDocs bool
	for _, role := range sortedRoles {
		pr, hasPR := rolesMap[role]
		if hasPR && !roleSatisfiesHardware(pr, delegated, subjectHW, actorHW) {
			continue
		}
		mintedRoles = append(mintedRoles, role)
		if err := addFact(biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactRole,
			IDs:  []biscuit.Term{biscuit.String(role)},
		}}); err != nil {
			errs = append(errs, fmt.Errorf("failed to add role fact for %s: %w", role, err))
			continue
		}

		if role == api.RoleRouter {
			if err := addFact(biscuit.Fact{Predicate: biscuit.Predicate{
				Name: api.FactRight,
				IDs:  []biscuit.Term{biscuit.String(api.RightRelay)},
			}}); err != nil {
				errs = append(errs, fmt.Errorf("failed to add relay right: %w", err))
			}
			if err := addFact(api.MarkerFact(api.FactTargetUnrestricted)); err != nil {
				errs = append(errs, fmt.Errorf("failed to add target unrestricted: %w", err))
			}
			continue
		}

		if hasPR {
			if !isTier1 {
				plainServices, narrowed := api.SplitHTTPGrants(pr)
				allServices = append(allServices, plainServices...)
				for _, g := range narrowed {
					grantRules, rErr := api.BuildRoleHTTPGrantRules(role, g)
					if rErr != nil {
						errs = append(errs, fmt.Errorf("failed to build http grant rules for role %s: %w", role, rErr))
						continue
					}
					for _, gr := range grantRules {
						if err := addRule(gr); err != nil {
							errs = append(errs, fmt.Errorf("failed to add http grant rule for role %s: %w", role, err))
						}
					}
				}
				allTargets = append(allTargets, pr.AllowedTargets...)
				if !delegated {
					allPublish = append(allPublish, pr.AllowedPublish...)
					allIngress = append(allIngress, pr.AllowedIngress...)
					if pr.GetAllowIngressDocuments() {
						allowIngressDocs = true
					}
				}
			}
			for _, dk := range pr.AllowedDeclassifierKeyHashes {
				if len(dk) != sha256.Size {
					errs = append(errs, fmt.Errorf("invalid allowed_declassifier_key_hash length %d in role %s", len(dk), role))
					continue
				}
				if err := addFact(biscuit.Fact{Predicate: biscuit.Predicate{
					Name: api.FactDeclassifierKey,
					IDs:  []biscuit.Term{biscuit.Bytes(slices.Clone(dk))},
				}}); err != nil {
					errs = append(errs, fmt.Errorf("failed to add declassifier_key fact for role %s: %w", role, err))
				}
			}

			for _, customEntry := range pr.CustomDatalog {
				if isTier1 {
					continue
				}
				trimmed := strings.TrimRight(strings.TrimSpace(customEntry), ";")
				if trimmed == "" {
					continue
				}
				if err := api.ValidateCustomDatalogEntry(trimmed); err != nil {
					errs = append(errs, fmt.Errorf("rejected custom Datalog entry %q for role %s: %w", customEntry, role, err))
					continue
				}
				fact, err := parser.FromStringFact(trimmed)
				if err != nil {
					// custom_datalog holds facts and rules alike. A rule is
					// node-side material, distributed to nodes and applied by
					// their authorizer, and cannot be an authority fact — so
					// skip it here rather than fail the token and lock every
					// node resolving to this role out of enroll and refresh.
					if _, ruleErr := parser.FromStringRule(trimmed); ruleErr == nil {
						continue
					}
					errs = append(errs, fmt.Errorf("failed to parse custom Datalog entry %q for role %s as a fact or a rule: %w", customEntry, role, err))
				} else if err := addFact(fact); err != nil {
					errs = append(errs, fmt.Errorf("failed to add custom Datalog fact %q for role %s: %w", customEntry, role, err))
				}
			}
		}
	}

	// Tier-1 intermediate issuers never emit pre-materialized granted_* or
	// target_* facts in Block 0; verifiers derive grants solely from signed
	// /policies Datalog rules keyed on role(...), preventing ceiling bypass.
	if !isTier1 {
		for _, fact := range api.BuildServiceDatalogFacts(allServices) {
			if err := addFact(fact); err != nil {
				errs = append(errs, fmt.Errorf("failed to add service fact: %w", err))
			}
		}
		for _, fact := range api.BuildTargetDatalogFacts(allTargets) {
			if err := addFact(fact); err != nil {
				errs = append(errs, fmt.Errorf("failed to add target fact: %w", err))
			}
		}
		for _, fact := range api.BuildPublishDatalogFacts(allPublish) {
			if err := addFact(fact); err != nil {
				errs = append(errs, fmt.Errorf("failed to add publish fact: %w", err))
			}
		}
		for _, fact := range api.BuildIngressDatalogFacts(allIngress) {
			if err := addFact(fact); err != nil {
				errs = append(errs, fmt.Errorf("failed to add ingress fact: %w", err))
			}
		}
		if allowIngressDocs {
			if err := addFact(api.MarkerFact(api.FactGrantedIngressDocuments)); err != nil {
				errs = append(errs, fmt.Errorf("failed to add ingress documents grant fact: %w", err))
			}
		}
	}

	// No policy means no grants. A mesh with no roles defined used to mint
	// every non-router an unrestricted token; a fresh control plane, or one
	// whose policy was wiped, was the most permissive configuration there
	// is. Deny by default: the operator posts a policy, then nodes can talk.

	if len(errs) > 0 {
		return nil, nil, fmt.Errorf("biscuit policy validation failed: %w", errors.Join(errs...))
	}

	t, err := builder.Build()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to build biscuit: %w", err)
	}

	bBytes, err := t.Serialize()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to serialize biscuit: %w", err)
	}

	return bBytes, mintedRoles, nil
}

// VerifyBiscuit verifies the validity of a Biscuit token.
// It ensures that:
// 1. The token is cryptographically signed by one of the trustedPublicKeys.
// 2. The token is not expired.
// 3. The token is securely bound to the expected remotePeer.
func VerifyBiscuit(biscuitData []byte, expectedPeer peer.ID, trustedPublicKeys []ed25519.PublicKey, timeout time.Duration) (*biscuit.Biscuit, error) {
	b, _, _, err := verifyBiscuit(biscuitData, expectedPeer, trustedPublicKeys, timeout)
	return b, err
}

// VerifyBiscuitAndGetKey is VerifyBiscuit that also reports which trusted key
// verified the token, for callers that go on to evaluate it under that key.
func VerifyBiscuitAndGetKey(biscuitData []byte, expectedPeer peer.ID, trustedPublicKeys []ed25519.PublicKey, timeout time.Duration) (*biscuit.Biscuit, ed25519.PublicKey, error) {
	b, key, _, err := verifyBiscuit(biscuitData, expectedPeer, trustedPublicKeys, timeout)
	return b, key, err
}

// VerifyBiscuitAndGetExpiry is VerifyBiscuit that also reports when the token
// lapses, for callers that cache the admission and must drop it on time.
func VerifyBiscuitAndGetExpiry(biscuitData []byte, expectedPeer peer.ID, trustedPublicKeys []ed25519.PublicKey, timeout time.Duration) (time.Time, error) {
	_, _, expiry, err := verifyBiscuit(biscuitData, expectedPeer, trustedPublicKeys, timeout)
	return expiry, err
}

// VerifyBiscuitAdmission is VerifyBiscuit that reports both the key that
// verified the token and when it lapses, for a caller that caches the
// admission and goes on to evaluate the token under that key.
func VerifyBiscuitAdmission(biscuitData []byte, expectedPeer peer.ID, trustedPublicKeys []ed25519.PublicKey, timeout time.Duration) (*biscuit.Biscuit, ed25519.PublicKey, time.Time, error) {
	return verifyBiscuit(biscuitData, expectedPeer, trustedPublicKeys, timeout)
}

func verifyBiscuit(biscuitData []byte, expectedPeer peer.ID, trustedPublicKeys []ed25519.PublicKey, timeout time.Duration) (*biscuit.Biscuit, ed25519.PublicKey, time.Time, error) {
	b, rules, err := UnmarshalInbound(biscuitData)
	if err != nil {
		return nil, nil, time.Time{}, err
	}

	authOpts := AuthorizerOptions(timeout)

	var lastErr error
	var authorizer biscuit.Authorizer
	var verifyingKey ed25519.PublicKey
	for _, pubKey := range trustedPublicKeys {
		candidate, err := b.Authorizer(pubKey, authOpts...)
		if err != nil {
			lastErr = err
			continue
		}

		EnforceExpiration(candidate)
		candidate.AddPolicy(api.AllowIfTruePolicy)

		if err := candidate.Authorize(); err == nil {
			authorizer = candidate
			verifyingKey = pubKey
			break
		} else {
			lastErr = err
		}
	}

	if authorizer == nil {
		if lastErr == nil {
			lastErr = errors.New("no trusted keys")
		}
		return nil, nil, time.Time{}, fmt.Errorf("no valid key found for verification: %w", lastErr)
	}

	if err := RequireAuthorityBinding(b, expectedPeer); err != nil {
		return nil, nil, time.Time{}, err
	}

	// EnforceExpiration already passed, so the fact is there; a failure here is
	// a query error or an expiration at or before the Unix epoch, and fails
	// closed rather than caching an admission forever.
	expiry, err := expirationOf(authorizer)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	expiry = api.EffectiveTARExpiration(expiry, rules)
	if !time.Now().Before(expiry) {
		return nil, nil, time.Time{}, fmt.Errorf("token tar_block expired at %s", expiry.UTC().Format(time.RFC3339))
	}

	return b, verifyingKey, expiry, nil
}

func translateClaimsToFacts(addFact func(biscuit.Fact) error, claims map[string]any) error {
	claimMap := api.OIDCClaimToFact()
	keys := make([]string, 0, len(claimMap))
	for k := range claimMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, claimKey := range keys {
		factName := claimMap[claimKey]
		val, ok := claims[claimKey]
		if !ok || val == nil {
			continue
		}
		// Every claim is treated as a list; a scalar is a list of one. Special
		// casing which facts are multi-valued would mean a claim added to the
		// map but not to that list is silently dropped at mint time.
		seen := make(map[string]bool)
		for _, item := range toStringSlice(val) {
			if seen[item] {
				continue
			}
			seen[item] = true
			if err := addFact(biscuit.Fact{Predicate: biscuit.Predicate{
				Name: factName,
				IDs:  []biscuit.Term{biscuit.String(item)},
			}}); err != nil {
				return fmt.Errorf("failed to add %s fact: %w", factName, err)
			}
		}
	}
	return nil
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

// MintBootstrapBiscuitToken generates a signed Biscuit token for a peer using a bootstrap role.
// labels are control-plane-attested key=value claims (canonical, pre-validated); empty means no claims.
func MintBootstrapBiscuitToken(signingKey ed25519.PrivateKey, remotePeer peer.ID, role string, expiration time.Time, policyRoles []*api.PolicyRole, labels map[string]string) ([]byte, error) {
	return mintBiscuit(signingKey, remotePeer, []string{role}, expiration, nil, policyRoles, labels)
}

// ErrHardwarePostureInsufficient is returned when a principal's verified
// hardware posture does not satisfy the hardware floor of its required role.
var ErrHardwarePostureInsufficient = errors.New("hardware posture does not satisfy role hardware floor")

// MintBootstrapBiscuitTokenWithHardware is MintBootstrapBiscuitToken with
// verified Block-0 hardware posture facts. It fails closed with
// ErrHardwarePostureInsufficient if the primary role's hardware floor is not
// satisfied rather than returning a role-less Biscuit.
func MintBootstrapBiscuitTokenWithHardware(signingKey ed25519.PrivateKey, remotePeer peer.ID, role string, expiration time.Time, policyRoles []*api.PolicyRole, labels map[string]string, hw *HardwarePosture) ([]byte, error) {
	return MintBootstrapBiscuitTokenWithSigner(signingKey, nil, remotePeer, role, expiration, policyRoles, labels, hw)
}

// MintBootstrapBiscuitTokenWithSigner is MintBootstrapBiscuitTokenWithHardware
// signed by an opaque crypto.Signer with an optional unified 32-bit RootKeyID.
func MintBootstrapBiscuitTokenWithSigner(signer stdcrypto.Signer, rootKeyID *uint32, remotePeer peer.ID, role string, expiration time.Time, policyRoles []*api.PolicyRole, labels map[string]string, hw *HardwarePosture) ([]byte, error) {
	b, mintedRoles, err := mintBiscuitWithBindingAndHardware(rand.Reader, signer, rootKeyID, remotePeer, false, []string{role}, expiration, nil, policyRoles, labels, nil, hw, nil)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(mintedRoles, role) {
		return nil, fmt.Errorf("%w: role %q requires stronger hardware posture", ErrHardwarePostureInsufficient, role)
	}
	return b, nil
}

// VerifyExpiredAndExtractPeerID checks that the biscuit is signed by one of the
// trusted keys and returns the peer ID, deliberately WITHOUT enforcing expiry.
// Only the refresh flow may use it: a node refreshes precisely because its token
// lapsed, so it has nothing unexpired to present. Callers must bound the request
// some other way (the refresh handler gates on the session record and a signed
// challenge). Everywhere else, use VerifyAndExtractPeerID.
func VerifyExpiredAndExtractPeerID(trustedPublicKeys []ed25519.PublicKey, biscuitData []byte, timeout time.Duration) (peer.ID, error) {
	return extractPeerID(trustedPublicKeys, biscuitData, timeout, false)
}

// VerifyAndExtractPeerID checks that the biscuit is signed by one of the trusted
// keys and is unexpired, and returns the peer ID.
func VerifyAndExtractPeerID(trustedPublicKeys []ed25519.PublicKey, biscuitData []byte, timeout time.Duration) (peer.ID, error) {
	return extractPeerID(trustedPublicKeys, biscuitData, timeout, true)
}

func extractPeerID(trustedPublicKeys []ed25519.PublicKey, biscuitData []byte, timeout time.Duration, enforceExpiry bool) (peer.ID, error) {
	b, rules, err := UnmarshalInbound(biscuitData)
	if err != nil {
		return "", err
	}
	if enforceExpiry {
		now := time.Now()
		for i, rule := range rules {
			if exp := rule.GetExpireTime(); exp != nil && now.After(exp.AsTime()) {
				return "", fmt.Errorf("tar_block[%d] expired at %s", i+1, exp.AsTime().UTC().Format(time.RFC3339))
			}
		}
	}

	authOpts := AuthorizerOptions(timeout)

	var authorizer biscuit.Authorizer
	var verified bool
	var lastErr error

	for _, pubKey := range trustedPublicKeys {
		auth, err := b.Authorizer(pubKey, authOpts...)
		if err != nil {
			lastErr = err
			continue
		}
		if enforceExpiry {
			EnforceExpiration(auth)
		}
		// No policy is added, so a token that passes every check still reports
		// ErrNoMatchingPolicy; that is success here. A failed check reports the
		// check error instead, so expiry still rejects.
		if err := auth.Authorize(); err == nil || errors.Is(err, biscuit.ErrNoMatchingPolicy) {
			authorizer = auth
			verified = true
			break
		} else {
			lastErr = err
		}
	}

	if !verified {
		return "", fmt.Errorf("signature verification failed: %v", lastErr)
	}
	if enforceExpiry {
		if err := requireUnexpired(authorizer, time.Now()); err != nil {
			return "", err
		}
	}

	return ExtractPeerIDFromAuthorizer(authorizer)
}

// ExtractPeerIDFromAuthorizer queries the unique authority node() fact from an
// already-verified Authorizer, rejecting missing or ambiguous duplicate facts.
func ExtractPeerIDFromAuthorizer(authorizer biscuit.Authorizer) (peer.ID, error) {
	if authorizer == nil {
		return "", errors.New("nil authorizer")
	}
	facts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_peer", IDs: []biscuit.Term{biscuit.Variable("p")}},
		Body: []biscuit.Predicate{{Name: api.FactNode, IDs: []biscuit.Term{biscuit.Variable("p")}}},
	})
	if err != nil {
		return "", fmt.Errorf("query failed: %w", err)
	}
	if len(facts) == 0 {
		return "", fmt.Errorf("no %s fact found in biscuit", api.FactNode)
	}
	if len(facts) != 1 {
		return "", fmt.Errorf("ambiguous %s facts in biscuit (%d found, expected 1)", api.FactNode, len(facts))
	}
	pred := facts[0].Predicate
	if len(pred.IDs) != 1 {
		return "", fmt.Errorf("unexpected fact structure")
	}
	strVal, ok := pred.IDs[0].(biscuit.String)
	if !ok {
		return "", fmt.Errorf("node fact value is not a string")
	}
	pID, err := peer.Decode(string(strVal))
	if err != nil {
		return "", fmt.Errorf("invalid peer ID in biscuit: %w", err)
	}
	return pID, nil
}

// VerifyBiscuitRole checks that the biscuit is signed by the control plane's public key
// and contains the specified role fact. It deliberately does NOT enforce expiry: its
// callers either hold a token the control plane minted moments ago, or are deciding
// whether an identity loaded from disk is worth starting with, where a lapsed token
// should trigger a refresh rather than refuse to boot. Do not use it to admit a token
// received from a peer.
func VerifyBiscuitRole(biscuitData []byte, controlPlanePubKey ed25519.PublicKey, expectedRole string, timeout time.Duration) error {
	b, _, err := UnmarshalInbound(biscuitData)
	if err != nil {
		return err
	}
	return RequireRole(b, controlPlanePubKey, expectedRole, timeout)
}

// newAuthorizer creates an Authorizer from a fresh copy of b. biscuit-go v2's
// (*Biscuit).Authorizer appends onto b's internal symbol slice in place when
// spare capacity exists, so concurrent Authorizer calls on a shared *Biscuit
// (for example, router.memberCredential) race without re-unmarshaling.
func newAuthorizer(b *biscuit.Biscuit, key ed25519.PublicKey, timeout time.Duration) (biscuit.Authorizer, error) {
	if b == nil {
		return nil, errors.New("nil biscuit")
	}
	raw, err := b.Serialize()
	if err != nil {
		return nil, err
	}
	fresh, err := biscuit.Unmarshal(raw)
	if err != nil {
		return nil, err
	}
	return fresh.Authorizer(key, AuthorizerOptions(timeout)...)
}

func newAuthorizerWithKey(b *biscuit.Biscuit, key stdcrypto.PublicKey, timeout time.Duration) (biscuit.Authorizer, error) {
	if b == nil {
		return nil, errors.New("nil biscuit")
	}
	raw, err := b.Serialize()
	if err != nil {
		return nil, err
	}
	fresh, err := biscuit.Unmarshal(raw)
	if err != nil {
		return nil, err
	}
	return fresh.AuthorizerFrom(key, AuthorizerOptions(timeout)...)
}

// RequireRole checks that the token carries role(expectedRole) under the given
// key. It checks nothing else: a token received from a peer must already have
// passed VerifyBiscuitAndGetKey, which is where expiry and the peer binding are
// enforced, and key must be the key that verified it.
func RequireRole(b *biscuit.Biscuit, key ed25519.PublicKey, expectedRole string, timeout time.Duration) error {
	return RequireRoleWithKey(b, key, expectedRole, timeout)
}

// RequireRoleWithKey is RequireRole supporting any Biscuit v3.3 crypto.PublicKey
// (Ed25519 or P-256).
func RequireRoleWithKey(b *biscuit.Biscuit, key stdcrypto.PublicKey, expectedRole string, timeout time.Duration) error {
	authorizer, err := newAuthorizerWithKey(b, key, timeout)
	if err != nil {
		return fmt.Errorf("failed to create authorizer: %w", err)
	}

	authorizer.AddCheck(biscuit.Check{Queries: []biscuit.Rule{
		{
			Body: []biscuit.Predicate{
				{Name: api.FactRole, IDs: []biscuit.Term{biscuit.String(expectedRole)}},
			},
		},
	}})
	authorizer.AddPolicy(api.AllowIfTruePolicy)

	if err := authorizer.Authorize(); err != nil {
		return fmt.Errorf("biscuit lacks expected role %q: %w", expectedRole, err)
	}
	return nil
}

// RequirePublish reports whether the credential grants serving the service
// svcType://svcName: api.PublishPolicies over the token's granted_publish_*
// facts, those the mesh policy rules derive from its role() and label()
// facts, and a publish() fact. The rules are what a policy change reaches a
// verifier through before the holder's credential is minted again. b must
// have passed verification and key must be the key that verified it; what
// is decided here is the grant alone.
func RequirePublish(b *biscuit.Biscuit, key ed25519.PublicKey, svcType, svcName string, policyRules []biscuit.Rule, timeout time.Duration) error {
	return RequirePublishWithFloor(b, key, svcType, svcName, policyRules, 0, timeout)
}

// NewScopedAuthorizer constructs a fresh Authorizer for b under key (Ed25519
// or P-256) and attaches AttachTier1RoleCeilingCheck whenever tier1Scope is
// non-nil so caller-loaded mesh rules cannot derive roles outside a Tier-1
// cell's IssuerScopeConstraints.
func NewScopedAuthorizer(b *biscuit.Biscuit, key stdcrypto.PublicKey, tier1Scope *api.IssuerScopeConstraints, timeout time.Duration) (biscuit.Authorizer, error) {
	auth, err := newAuthorizerWithKey(b, key, timeout)
	if err != nil {
		return nil, err
	}
	if tier1Scope != nil {
		AttachTier1RoleCeilingCheck(auth, tier1Scope)
	}
	return auth, nil
}

// RequirePublishWithFloor evaluates RequirePublish while enforcing a dynamic
// auditor_tier_floor downgrade rank against server/role hardware constraints.
func RequirePublishWithFloor(b *biscuit.Biscuit, key ed25519.PublicKey, svcType, svcName string, policyRules []biscuit.Rule, auditorTierFloorRank int64, timeout time.Duration) error {
	return RequirePublishWithKey(b, key, svcType, svcName, policyRules, auditorTierFloorRank, timeout, nil)
}

// RequirePublishWithKey is RequirePublishWithFloor supporting any Ed25519 or
// P-256 verifying public key and optional Tier-1 IssuerScopeConstraints.
func RequirePublishWithKey(b *biscuit.Biscuit, key stdcrypto.PublicKey, svcType, svcName string, policyRules []biscuit.Rule, auditorTierFloorRank int64, timeout time.Duration, tier1Scope *api.IssuerScopeConstraints) error {
	authorizer, err := NewScopedAuthorizer(b, key, tier1Scope, timeout)
	if err != nil {
		return fmt.Errorf("failed to create authorizer: %w", err)
	}
	if err := injectHardwareAuthorizerContext(authorizer, auditorTierFloorRank); err != nil {
		return fmt.Errorf("failed to prepare hardware context: %w", err)
	}
	authorizer.AddFact(api.PublishFact(svcType, svcName))
	for _, r := range api.BaselineHWRules {
		authorizer.AddRule(r)
	}
	authorizer.AddCheck(api.BaselineHWPolicyCheck)
	for _, r := range policyRules {
		authorizer.AddRule(r)
	}
	for _, p := range api.PublishPolicies {
		authorizer.AddPolicy(p)
	}
	if err := authorizer.Authorize(); err != nil {
		return fmt.Errorf("credential does not grant serving %s://%s: %w", svcType, svcName, err)
	}
	return nil
}

// RequireIngress reports whether the credential grants exposing the inbound
// service svcType://svcName on external router HTTP ingress under mode ("edge"
// or "passthrough"): api.IngressPolicies over the token's granted_ingress_*
// facts, those the mesh policy rules derive from its role() and label() facts,
// and an ingress() fact. b must have passed verification and key must be the
// key that verified it.
func RequireIngress(b *biscuit.Biscuit, key ed25519.PublicKey, svcType, svcName, mode string, policyRules []biscuit.Rule, timeout time.Duration) error {
	return RequireIngressWithFloor(b, key, svcType, svcName, mode, policyRules, 0, timeout)
}

// RequireIngressWithFloor evaluates RequireIngress while enforcing a dynamic
// auditor_tier_floor downgrade rank against role hardware constraints.
func RequireIngressWithFloor(b *biscuit.Biscuit, key ed25519.PublicKey, svcType, svcName, mode string, policyRules []biscuit.Rule, auditorTierFloorRank int64, timeout time.Duration) error {
	return RequireIngressWithKey(b, key, svcType, svcName, mode, policyRules, auditorTierFloorRank, timeout, nil)
}

// RequireIngressWithKey is RequireIngressWithFloor supporting any Ed25519 or
// P-256 verifying public key and optional Tier-1 IssuerScopeConstraints.
func RequireIngressWithKey(b *biscuit.Biscuit, key stdcrypto.PublicKey, svcType, svcName, mode string, policyRules []biscuit.Rule, auditorTierFloorRank int64, timeout time.Duration, tier1Scope *api.IssuerScopeConstraints) error {
	authorizer, err := NewScopedAuthorizer(b, key, tier1Scope, timeout)
	if err != nil {
		return fmt.Errorf("failed to create authorizer: %w", err)
	}
	if err := injectHardwareAuthorizerContext(authorizer, auditorTierFloorRank); err != nil {
		return fmt.Errorf("failed to prepare hardware context: %w", err)
	}
	authorizer.AddFact(api.IngressFact(svcType, svcName, mode))
	for _, r := range api.BaselineHWRules {
		authorizer.AddRule(r)
	}
	authorizer.AddCheck(api.BaselineHWPolicyCheck)
	for _, r := range policyRules {
		authorizer.AddRule(r)
	}
	for _, p := range api.IngressPolicies {
		authorizer.AddPolicy(p)
	}
	if err := authorizer.Authorize(); err != nil {
		return fmt.Errorf("credential does not grant %s ingress for %s://%s: %w", mode, svcType, svcName, err)
	}
	return nil
}

// RequireIngressDocuments reports whether the credential grants publishing
// signed read-only ingress documents in the mesh directory: api.IngressDocumentPolicies
// over the token's granted_ingress_documents(true) fact or mesh policy rules
// derived from PolicyRole.allow_ingress_documents or EgressDestination.
func RequireIngressDocuments(b *biscuit.Biscuit, key ed25519.PublicKey, policyRules []biscuit.Rule, timeout time.Duration) error {
	return RequireIngressDocumentsWithKey(b, key, policyRules, 0, timeout, nil)
}

// RequireIngressDocumentsWithKey is RequireIngressDocuments supporting any
// Ed25519 or P-256 verifying public key, dynamic auditor_tier_floor downgrade rank,
// and optional Tier-1 IssuerScopeConstraints.
func RequireIngressDocumentsWithKey(b *biscuit.Biscuit, key stdcrypto.PublicKey, policyRules []biscuit.Rule, auditorTierFloorRank int64, timeout time.Duration, tier1Scope *api.IssuerScopeConstraints) error {
	authorizer, err := NewScopedAuthorizer(b, key, tier1Scope, timeout)
	if err != nil {
		return fmt.Errorf("failed to create authorizer: %w", err)
	}
	if err := injectHardwareAuthorizerContext(authorizer, auditorTierFloorRank); err != nil {
		return fmt.Errorf("failed to prepare hardware context: %w", err)
	}
	for _, r := range api.BaselineHWRules {
		authorizer.AddRule(r)
	}
	authorizer.AddCheck(api.BaselineHWPolicyCheck)
	for _, r := range policyRules {
		authorizer.AddRule(r)
	}
	for _, p := range api.IngressDocumentPolicies {
		authorizer.AddPolicy(p)
	}
	if err := authorizer.Authorize(); err != nil {
		return fmt.Errorf("credential does not grant publishing ingress documents: %w", err)
	}
	return nil
}

// VerifiedBiscuitClaims holds the authority facts, hardware posture, effective
// expiration, revocation IDs, TaskAuthorizationRule chain, and parsed
// third-party blocks extracted from a verified Biscuit token.
type VerifiedBiscuitClaims struct {
	Biscuit            *biscuit.Biscuit
	Parsed             *ParsedInboundBiscuit
	VerifyingKey       ed25519.PublicKey
	VerifyingPublicKey stdcrypto.PublicKey
	// Tier1Scope carries a cloned IssuerScopeConstraints whenever the token was
	// verified under a Tier-1 intermediate issuer cert (0x1/0x2), so callers
	// constructing an Authorizer via NewAuthorizer automatically re-attach
	// AttachTier1RoleCeilingCheck before loading mesh Datalog rules.
	Tier1Scope         *api.IssuerScopeConstraints
	User               string
	Email              string
	Groups             []string
	IdpRoles           []string
	Roles              []string
	Labels             map[string]string
	Claims             map[string][]string
	NodePeerID         string
	ActorNodePeerID    string
	ClientPeerID       string
	HWTier             api.HardwareTier
	HWRank             int64
	HasHWTier          bool
	HWFamily           string
	HWCapMask          uint64
	HWKeyHash          []byte
	TupleDigest        []byte
	ActorHWTier        api.HardwareTier
	ActorHWRank        int64
	HasActorHWTier     bool
	ActorHWFamily      string
	ActorHWCapMask     uint64
	ActorHWKeyHash     []byte
	ActorTupleDigest   []byte
	EffectiveHWRank    int64
	EffectiveHWTier    api.HardwareTier
	EffectiveHWCapMask uint64
	Expiration         time.Time
	RevocationIDs      [][]byte
	TaskRules          []*api.TaskAuthorizationRule

	allUsers       []string
	allPeerIDs     []string
	allHWKeyHashes [][sha256.Size]byte
}

// PeerIDs returns the deduplicated canonical peer IDs bound to this token
// across node, actor_node, and client_peer_id.
func (c *VerifiedBiscuitClaims) PeerIDs() []string {
	if c == nil {
		return nil
	}
	out := make([]string, 0, 3+len(c.allPeerIDs))
	for _, pid := range []string{c.NodePeerID, c.ActorNodePeerID, c.ClientPeerID} {
		if pid != "" && !slices.Contains(out, pid) {
			out = append(out, pid)
		}
	}
	for _, pid := range c.allPeerIDs {
		if pid != "" && !slices.Contains(out, pid) {
			out = append(out, pid)
		}
	}
	return out
}

// SubjectDigests returns the deduplicated canonical 32-byte
// SHA-256(issuer || 0x00 || subject) digests bound to this token.
func (c *VerifiedBiscuitClaims) SubjectDigests() [][sha256.Size]byte {
	if c == nil {
		return nil
	}
	issuers := c.Claims["iss"]
	if len(issuers) == 0 {
		return nil
	}
	subjects := make([]string, 0, 1+len(c.allUsers)+len(c.Claims["sub"]))
	if c.User != "" {
		subjects = append(subjects, c.User)
	}
	for _, u := range c.allUsers {
		if u != "" && !slices.Contains(subjects, u) {
			subjects = append(subjects, u)
		}
	}
	for _, sub := range c.Claims["sub"] {
		if sub != "" && !slices.Contains(subjects, sub) {
			subjects = append(subjects, sub)
		}
	}
	if len(subjects) == 0 {
		return nil
	}
	var out [][sha256.Size]byte
	for _, iss := range issuers {
		for _, sub := range subjects {
			if d, err := api.SubjectRevocationDigest(iss, sub); err == nil && !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
	}
	return out
}

// HWKeyHashes returns the deduplicated 32-byte hardware key hashes bound to
// this token across hw_key_hash, actor_hw_key_hash, and verified third-party
// block signers (e.g. tp_hw_pop, tp_declassify, tp_attest, tp_auditor_verdict).
func (c *VerifiedBiscuitClaims) HWKeyHashes() [][sha256.Size]byte {
	if c == nil {
		return nil
	}
	capHint := 2 + len(c.allHWKeyHashes)
	if c.Parsed != nil {
		capHint += len(c.Parsed.ThirdPartyBlocks)
	}
	out := make([][sha256.Size]byte, 0, capHint)
	for _, raw := range [][]byte{c.HWKeyHash, c.ActorHWKeyHash} {
		if len(raw) == sha256.Size {
			var h [sha256.Size]byte
			copy(h[:], raw)
			if !slices.Contains(out, h) {
				out = append(out, h)
			}
		}
	}
	for _, h := range c.allHWKeyHashes {
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	if c.Parsed != nil {
		for _, tp := range c.Parsed.ThirdPartyBlocks {
			if tp.KeyHash != ([sha256.Size]byte{}) && !slices.Contains(out, tp.KeyHash) {
				out = append(out, tp.KeyHash)
			}
		}
	}
	return out
}

// IdentityClaimsMap returns the attested identity claims keyed by Datalog fact
// name ("user", "email", "group", "idp_role", "node") for policy/allow matching.
func (c *VerifiedBiscuitClaims) IdentityClaimsMap() map[string][]string {
	out := make(map[string][]string)
	if c.User != "" {
		out[api.FactUser] = []string{c.User}
	}
	if c.Email != "" {
		out[api.FactEmail] = []string{c.Email}
	}
	if len(c.Groups) > 0 {
		out[api.FactGroup] = append([]string(nil), c.Groups...)
	}
	if len(c.IdpRoles) > 0 {
		out[api.FactIdpRole] = append([]string(nil), c.IdpRoles...)
	}
	if c.NodePeerID != "" {
		out[api.FactNode] = []string{c.NodePeerID}
	}
	return out
}

// Principal returns the primary subject identifier for audit logs and border
// JWTs: Email when present, otherwise User, otherwise "node:<NodePeerID>" or
// "peer:<ClientPeerID>".
func (c *VerifiedBiscuitClaims) Principal() string {
	if c.Email != "" {
		return c.Email
	}
	if c.User != "" {
		return c.User
	}
	if c.NodePeerID != "" {
		return "node:" + c.NodePeerID
	}
	if c.ClientPeerID != "" {
		return "peer:" + c.ClientPeerID
	}
	return ""
}

// InnermostTaskName returns the name of the last appended TaskAuthorizationRule
// block, or "" if the token carries no appended blocks.
func (c *VerifiedBiscuitClaims) InnermostTaskName() string {
	if len(c.TaskRules) == 0 {
		return ""
	}
	return c.TaskRules[len(c.TaskRules)-1].GetName()
}

// InspectVerifiedBiscuit parses a Biscuit, validates its appended tar_block
// and third-party block chain, verifies its signature and expiration against
// trustedPublicKeys, and extracts its authority claims, hardware posture, and
// effective expiration.
func InspectVerifiedBiscuit(biscuitData []byte, trustedPublicKeys []ed25519.PublicKey, timeout time.Duration) (*VerifiedBiscuitClaims, error) {
	return InspectVerifiedBiscuitWithOptions(biscuitData, trustedPublicKeys, timeout, InboundVerifyOptions{})
}

// InspectVerifiedBiscuitWithOptions is InspectVerifiedBiscuit with explicit
// pre-ECDSA third-party verification and hardware-key revocation options.
func InspectVerifiedBiscuitWithOptions(biscuitData []byte, trustedPublicKeys []ed25519.PublicKey, timeout time.Duration, opts InboundVerifyOptions) (*VerifiedBiscuitClaims, error) {
	parsed, err := UnmarshalInboundWithOptions(biscuitData, opts)
	if err != nil {
		return nil, err
	}
	b := parsed.Biscuit

	authOpts := AuthorizerOptions(timeout)
	var authorizer biscuit.Authorizer
	var verifyingKey ed25519.PublicKey
	var lastErr error
	for _, pubKey := range trustedPublicKeys {
		candidate, err := b.Authorizer(pubKey, authOpts...)
		if err != nil {
			lastErr = err
			continue
		}
		EnforceExpiration(candidate)
		candidate.AddPolicy(api.AllowIfTruePolicy)
		if err := candidate.Authorize(); err == nil {
			authorizer = candidate
			verifyingKey = pubKey
			break
		} else {
			lastErr = err
		}
	}
	if authorizer == nil {
		return nil, fmt.Errorf("signature or expiration verification failed: %v", lastErr)
	}
	return extractVerifiedClaims(parsed, authorizer, verifyingKey, time.Now(), false)
}

// InspectVerifiedBiscuitWithScope verifies biscuitData once via
// VerifyBiscuitWithScopeAuthorizer (honoring opts.Now, opts.Inbound, RootKeyID
// dispatch, Ed25519/P-256 keys, and Tier-1 ceilings) and extracts its claims.
func InspectVerifiedBiscuitWithScope(biscuitData []byte, timeout time.Duration, opts ScopedVerifyOptions) (*VerifiedBiscuitClaims, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	opts.Now = now
	parsed, authorizer, verifyingKey, _, _, tier1Cert, err := VerifyBiscuitWithScopeAuthorizer(biscuitData, "", timeout, opts)
	if err != nil {
		return nil, err
	}
	claims, err := extractVerifiedClaims(parsed, authorizer, verifyingKey, now, opts.AllowExpired)
	if err != nil {
		return nil, err
	}
	if tier1Cert != nil && tier1Cert.GetScope() != nil {
		claims.Tier1Scope = proto.Clone(tier1Cert.GetScope()).(*api.IssuerScopeConstraints)
	}
	return claims, nil
}

// NewAuthorizer constructs a fresh, race-safe Authorizer for c using either
// VerifyingPublicKey (Ed25519 or P-256) or legacy VerifyingKey, and
// automatically attaches AttachTier1RoleCeilingCheck whenever c was minted by
// a Tier-1 intermediate cell so caller-loaded mesh rules cannot derive roles
// outside the cell's IssuerScopeConstraints.
func (c *VerifiedBiscuitClaims) NewAuthorizer(timeout time.Duration) (biscuit.Authorizer, error) {
	if c == nil || c.Biscuit == nil {
		return nil, errors.New("missing verified biscuit claims")
	}
	pub := c.VerifyingPublicKey
	if api.IsNilInterfaceOrValue(pub) && len(c.VerifyingKey) > 0 {
		pub = c.VerifyingKey
	}
	if api.IsNilInterfaceOrValue(pub) {
		return nil, errors.New("missing verifying public key on verified biscuit claims")
	}
	auth, err := newAuthorizerWithKey(c.Biscuit, pub, timeout)
	if err != nil {
		return nil, err
	}
	if c.Tier1Scope != nil {
		AttachTier1RoleCeilingCheck(auth, c.Tier1Scope)
	}
	return auth, nil
}

func extractVerifiedClaims(parsed *ParsedInboundBiscuit, authorizer biscuit.Authorizer, verifyingPub stdcrypto.PublicKey, now time.Time, allowExpired bool) (*VerifiedBiscuitClaims, error) {
	b := parsed.Biscuit
	rules := parsed.TaskRules
	edPub, _ := verifyingPub.(ed25519.PublicKey)

	expiry, err := expirationOf(authorizer)
	if err != nil {
		return nil, err
	}
	expiry = api.EffectiveTARExpiration(expiry, rules)
	if !allowExpired && !now.Before(expiry) {
		return nil, fmt.Errorf("token tar_block expired at %s", expiry.UTC().Format(time.RFC3339))
	}

	queryStrings := func(factName string) ([]string, error) {
		facts, err := authorizer.Query(biscuit.Rule{
			Head: biscuit.Predicate{Name: "q", IDs: []biscuit.Term{biscuit.Variable("v")}},
			Body: []biscuit.Predicate{{Name: factName, IDs: []biscuit.Term{biscuit.Variable("v")}}},
		})
		if err != nil {
			return nil, fmt.Errorf("query %s facts failed: %w", factName, err)
		}
		var out []string
		for _, f := range facts {
			if len(f.IDs) == 1 {
				if s, ok := f.IDs[0].(biscuit.String); ok {
					out = append(out, string(s))
				}
			}
		}
		sort.Strings(out)
		return out, nil
	}
	firstOf := func(vals []string) string {
		if len(vals) == 0 {
			return ""
		}
		return vals[0]
	}

	queryCanonicalPeers := func(factName string) ([]string, error) {
		raws, err := queryStrings(factName)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0, len(raws))
		for _, raw := range raws {
			if raw == "" {
				continue
			}
			p, err := peer.Decode(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid %s peer ID in biscuit: %w", factName, err)
			}
			canonical := p.String()
			if !slices.Contains(out, canonical) {
				out = append(out, canonical)
			}
		}
		return out, nil
	}

	users, err := queryStrings(api.FactUser)
	if err != nil {
		return nil, err
	}
	emails, err := queryStrings(api.FactEmail)
	if err != nil {
		return nil, err
	}
	groups, err := queryStrings(api.FactGroup)
	if err != nil {
		return nil, err
	}
	idpRoles, err := queryStrings(api.FactIdpRole)
	if err != nil {
		return nil, err
	}
	roles, err := queryStrings(api.FactRole)
	if err != nil {
		return nil, err
	}
	nodePeerIDs, err := queryCanonicalPeers(api.FactNode)
	if err != nil {
		return nil, err
	}
	actorNodePeerIDs, err := queryCanonicalPeers(api.FactActorNode)
	if err != nil {
		return nil, err
	}
	clientPeerIDs, err := queryCanonicalPeers(api.FactClientPeerID)
	if err != nil {
		return nil, err
	}
	var allPeerIDs []string
	for _, list := range [][]string{nodePeerIDs, actorNodePeerIDs, clientPeerIDs} {
		for _, pid := range list {
			if !slices.Contains(allPeerIDs, pid) {
				allPeerIDs = append(allPeerIDs, pid)
			}
		}
	}

	var labels map[string]string
	labelFacts, lErr := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q", IDs: []biscuit.Term{biscuit.Variable("k"), biscuit.Variable("v")}},
		Body: []biscuit.Predicate{{Name: api.FactLabel, IDs: []biscuit.Term{biscuit.Variable("k"), biscuit.Variable("v")}}},
	})
	if lErr != nil {
		return nil, fmt.Errorf("query %s facts failed: %w", api.FactLabel, lErr)
	}
	for _, f := range labelFacts {
		if len(f.IDs) == 2 {
			k, okK := f.IDs[0].(biscuit.String)
			v, okV := f.IDs[1].(biscuit.String)
			if okK && okV {
				if labels == nil {
					labels = make(map[string]string)
				}
				labels[string(k)] = string(v)
			}
		}
	}

	var attestedClaims map[string][]string
	claimFacts, cErr := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q", IDs: []biscuit.Term{biscuit.Variable("k"), biscuit.Variable("v")}},
		Body: []biscuit.Predicate{{Name: api.FactClaim, IDs: []biscuit.Term{biscuit.Variable("k"), biscuit.Variable("v")}}},
	})
	if cErr != nil {
		return nil, fmt.Errorf("query %s facts failed: %w", api.FactClaim, cErr)
	}
	for _, f := range claimFacts {
		if len(f.IDs) == 2 {
			k, okK := f.IDs[0].(biscuit.String)
			v, okV := f.IDs[1].(biscuit.String)
			if okK && okV {
				if attestedClaims == nil {
					attestedClaims = make(map[string][]string)
				}
				attestedClaims[string(k)] = append(attestedClaims[string(k)], string(v))
			}
		}
	}
	for k := range attestedClaims {
		sort.Strings(attestedClaims[k])
	}

	queryBytes32 := func(factName string) ([][sha256.Size]byte, error) {
		facts, err := authorizer.Query(biscuit.Rule{
			Head: biscuit.Predicate{Name: "q", IDs: []biscuit.Term{biscuit.Variable("v")}},
			Body: []biscuit.Predicate{{Name: factName, IDs: []biscuit.Term{biscuit.Variable("v")}}},
		})
		if err != nil {
			return nil, fmt.Errorf("query %s facts failed: %w", factName, err)
		}
		var out [][sha256.Size]byte
		for _, f := range facts {
			if len(f.IDs) == 1 {
				if bVal, ok := f.IDs[0].(biscuit.Bytes); ok && len(bVal) == sha256.Size {
					var h [sha256.Size]byte
					copy(h[:], bVal)
					if !slices.Contains(out, h) {
						out = append(out, h)
					}
				}
			}
		}
		sort.Slice(out, func(i, j int) bool {
			return string(out[i][:]) < string(out[j][:])
		})
		return out, nil
	}

	hwKeyHashes, err := queryBytes32(api.FactHWKeyHash)
	if err != nil {
		return nil, err
	}
	actorHWKeyHashes, err := queryBytes32(api.FactActorHWKeyHash)
	if err != nil {
		return nil, err
	}
	tupleDigests, err := queryBytes32(api.FactTupleDigest)
	if err != nil {
		return nil, err
	}
	actorTupleDigests, err := queryBytes32(api.FactActorTupleDigest)
	if err != nil {
		return nil, err
	}
	var allHWKeyHashes [][sha256.Size]byte
	for _, list := range [][][sha256.Size]byte{hwKeyHashes, actorHWKeyHashes} {
		for _, h := range list {
			if !slices.Contains(allHWKeyHashes, h) {
				allHWKeyHashes = append(allHWKeyHashes, h)
			}
		}
	}
	var hwKeyHash, actorHWKeyHash, tupleDigest, actorTupleDigest []byte
	if len(hwKeyHashes) > 0 {
		hwKeyHash = slices.Clone(hwKeyHashes[0][:])
	}
	if len(actorHWKeyHashes) > 0 {
		actorHWKeyHash = slices.Clone(actorHWKeyHashes[0][:])
	}
	if len(tupleDigests) > 0 {
		tupleDigest = slices.Clone(tupleDigests[0][:])
	}
	if len(actorTupleDigests) > 0 {
		actorTupleDigest = slices.Clone(actorTupleDigests[0][:])
	}

	hwFamilies, err := queryStrings(api.FactHWFamily)
	if err != nil {
		return nil, err
	}
	actorHWFamilies, err := queryStrings(api.FactActorHWFamily)
	if err != nil {
		return nil, err
	}
	hwRank, hasHWTier, err := queryHardwareTierRank(authorizer, api.FactHWTier)
	if err != nil {
		return nil, err
	}
	actorHWRank, hasActorHWTier, err := queryHardwareTierRank(authorizer, api.FactActorHWTier)
	if err != nil {
		return nil, err
	}
	hwCaps, err := queryHardwareCapMask(authorizer, api.FactHWCap)
	if err != nil {
		return nil, err
	}
	actorHWCaps, err := queryHardwareCapMask(authorizer, api.FactActorHWCap)
	if err != nil {
		return nil, err
	}

	hwTier, err := api.HardwareTierFromRank(hwRank)
	if err != nil {
		hwTier = api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY
		hwRank = api.HardwareRankSoftwareOnly
	}
	delegated := len(actorNodePeerIDs) > 0 && len(nodePeerIDs) == 0
	actorHWTier := hwTier
	if delegated {
		if t, tErr := api.HardwareTierFromRank(actorHWRank); tErr == nil {
			actorHWTier = t
		} else {
			actorHWTier = api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY
			actorHWRank = api.HardwareRankSoftwareOnly
		}
	} else {
		actorHWRank = hwRank
		actorHWCaps = hwCaps
	}
	effRank := api.EffectiveHardwareRank(hwTier, actorHWTier, api.HardwareTier_HARDWARE_TIER_UNSPECIFIED, delegated)
	effTier, err := api.HardwareTierFromRank(effRank)
	if err != nil {
		effTier = api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY
		effRank = api.HardwareRankSoftwareOnly
	}
	effCaps := hwCaps
	if delegated {
		effCaps = hwCaps & actorHWCaps
	}

	return &VerifiedBiscuitClaims{
		Biscuit:            b,
		Parsed:             parsed,
		VerifyingKey:       edPub,
		VerifyingPublicKey: verifyingPub,
		User:               firstOf(users),
		Email:              firstOf(emails),
		Groups:             groups,
		IdpRoles:           idpRoles,
		Roles:              roles,
		Labels:             labels,
		Claims:             attestedClaims,
		NodePeerID:         firstOf(nodePeerIDs),
		ActorNodePeerID:    firstOf(actorNodePeerIDs),
		ClientPeerID:       firstOf(clientPeerIDs),
		HWTier:             hwTier,
		HWRank:             hwRank,
		HasHWTier:          hasHWTier,
		HWFamily:           firstOf(hwFamilies),
		HWCapMask:          hwCaps,
		HWKeyHash:          hwKeyHash,
		TupleDigest:        tupleDigest,
		ActorHWTier:        actorHWTier,
		ActorHWRank:        actorHWRank,
		HasActorHWTier:     hasActorHWTier,
		ActorHWFamily:      firstOf(actorHWFamilies),
		ActorHWCapMask:     actorHWCaps,
		ActorHWKeyHash:     actorHWKeyHash,
		ActorTupleDigest:   actorTupleDigest,
		EffectiveHWRank:    effRank,
		EffectiveHWTier:    effTier,
		EffectiveHWCapMask: effCaps,
		Expiration:         expiry,
		RevocationIDs:      b.RevocationIds(),
		allUsers:           users,
		allPeerIDs:         allPeerIDs,
		allHWKeyHashes:     allHWKeyHashes,
		TaskRules:          rules,
	}, nil
}
