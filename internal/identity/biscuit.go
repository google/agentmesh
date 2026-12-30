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
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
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
// attenuation block (more than api.MaxAttenuationBlocks blocks, or any block
// that does not consist solely of 0 rules, 0 checks, and 1 valid tar_block fact).
var ErrAppendedBlocks = errors.New("biscuit carries invalid appended blocks; only tar_block attenuation facts are permitted")

// UnmarshalInbound parses a token received from a peer or a client and
// validates any appended attenuation blocks BEFORE building a Datalog
// authorizer.
//
// Appending needs no root key, so appended blocks are the one place a token
// holder could otherwise put Datalog of their own (such as a self-join rule or
// check that pins a core for the evaluation budget and leaks a worker
// goroutine). UnmarshalInbound inspects the raw pb.Biscuit envelope and block
// sources first, admitting at most api.MaxAttenuationBlocks blocks and
// requiring every appended block to contain 0 rules, 0 checks, and exactly 1
// tar_block("<base64url-proto>") fact encoding a valid
// api.TaskAuthorizationRule. It returns both the parsed Biscuit and the
// decoded TaskAuthorizationRule chain so callers never parse twice.
func UnmarshalInbound(biscuitData []byte) (*biscuit.Biscuit, []*api.TaskAuthorizationRule, error) {
	b, err := biscuit.Unmarshal(biscuitData)
	if err != nil {
		return nil, nil, fmt.Errorf("malformed biscuit: %w", err)
	}
	n := b.BlockCount()
	if n == 0 {
		return b, nil, nil
	}
	if n > api.MaxAttenuationBlocks {
		return nil, nil, fmt.Errorf("%w: block count %d exceeds maximum %d", ErrAppendedBlocks, n, api.MaxAttenuationBlocks)
	}

	var container pb.Biscuit
	if err := proto.Unmarshal(biscuitData, &container); err != nil {
		return nil, nil, fmt.Errorf("malformed biscuit envelope: %w", err)
	}
	if len(container.GetBlocks()) != n {
		return nil, nil, fmt.Errorf("%w: block count mismatch (%d != %d)", ErrAppendedBlocks, len(container.GetBlocks()), n)
	}

	for i, sb := range container.GetBlocks() {
		if sb.GetExternalSignature() != nil {
			return nil, nil, fmt.Errorf("%w: block %d carries an external signature (not allowed)", ErrAppendedBlocks, i+1)
		}
		var blk pb.Block
		if err := proto.Unmarshal(sb.GetBlock(), &blk); err != nil {
			return nil, nil, fmt.Errorf("%w: block %d malformed: %w", ErrAppendedBlocks, i+1, err)
		}
		if len(blk.GetRules()) != 0 {
			return nil, nil, fmt.Errorf("%w: block %d contains %d rules (0 allowed)", ErrAppendedBlocks, i+1, len(blk.GetRules()))
		}
		if len(blk.GetChecks()) != 0 {
			return nil, nil, fmt.Errorf("%w: block %d contains %d checks (0 allowed)", ErrAppendedBlocks, i+1, len(blk.GetChecks()))
		}
		if len(blk.GetScope()) != 0 {
			return nil, nil, fmt.Errorf("%w: block %d contains %d scopes (0 allowed)", ErrAppendedBlocks, i+1, len(blk.GetScope()))
		}
		if len(blk.GetPublicKeys()) != 0 {
			return nil, nil, fmt.Errorf("%w: block %d contains %d public keys (0 allowed)", ErrAppendedBlocks, i+1, len(blk.GetPublicKeys()))
		}
		if len(blk.GetFacts()) != 1 {
			return nil, nil, fmt.Errorf("%w: block %d contains %d facts (1 tar_block fact required)", ErrAppendedBlocks, i+1, len(blk.GetFacts()))
		}
		pred := blk.GetFacts()[0].GetPredicate()
		if pred == nil || len(pred.GetTerms()) != 1 {
			return nil, nil, fmt.Errorf("%w: block %d fact must have exactly 1 term", ErrAppendedBlocks, i+1)
		}
		if _, ok := pred.GetTerms()[0].GetContent().(*pb.Term_String_); !ok {
			return nil, nil, fmt.Errorf("%w: block %d fact term must be a string", ErrAppendedBlocks, i+1)
		}
	}

	codes := b.Code()
	if len(codes) != n {
		return nil, nil, fmt.Errorf("%w: block code count mismatch (%d != %d)", ErrAppendedBlocks, len(codes), n)
	}
	rules := make([]*api.TaskAuthorizationRule, 0, n)
	for i, rawCode := range codes {
		inner := strings.TrimSpace(rawCode)
		inner = strings.TrimPrefix(inner, "Block {")
		inner = strings.TrimSuffix(inner, "}")
		inner = strings.TrimSpace(inner)
		rule, err := api.ParseTARBlockSource(inner)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: block %d: %w", ErrAppendedBlocks, i+1, err)
		}
		rules = append(rules, rule)
	}

	return b, rules, nil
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
	if rng == nil {
		rng = rand.Reader
	}
	if rng != rand.Reader && fipsmode.Enforced() {
		return nil, errors.New("FIPS 140-3 mode forbids custom non-FIPS RNG for Biscuit attenuation")
	}
	b, existingRules, err := UnmarshalInbound(biscuitData)
	if err != nil {
		return nil, err
	}
	if len(existingRules) >= api.MaxAttenuationBlocks {
		return nil, fmt.Errorf("%w: cannot append block %d (max %d)", ErrAppendedBlocks, len(existingRules)+1, api.MaxAttenuationBlocks)
	}
	fact, err := api.EncodeTARBlockFact(rule)
	if err != nil {
		return nil, err
	}
	blockBuilder := b.CreateBlock()
	if err := blockBuilder.AddFact(fact); err != nil {
		return nil, fmt.Errorf("failed to add tar_block fact: %w", err)
	}
	attenuated, err := b.Append(rng, blockBuilder.Build())
	if err != nil {
		return nil, fmt.Errorf("failed to append tar_block to biscuit: %w", err)
	}
	return attenuated.Serialize()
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
	authorizer.AddFact(biscuit.Fact{
		Predicate: biscuit.Predicate{
			Name: api.FactTime,
			IDs:  []biscuit.Term{biscuit.Date(time.Now())},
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

// MintBiscuitToken generates a signed Biscuit token for a peer with policy rules based on JWT claims.
// labels are control-plane-attested key=value claims (canonical, pre-validated); empty means no claims.
func MintBiscuitToken(signingKey ed25519.PrivateKey, claims jwt.MapClaims, token *oidc.IDToken, remotePeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, labels map[string]string) ([]byte, []string, error) {
	return MintBiscuitTokenWithClaims(signingKey, claims, token, remotePeer, biscuitExpiry, roles, policyRoles, labels, nil)
}

// MintBiscuitTokenWithClaims is MintBiscuitToken with additional verified OIDC
// claims minted as authority claim(k, v) facts.
func MintBiscuitTokenWithClaims(signingKey ed25519.PrivateKey, claims jwt.MapClaims, token *oidc.IDToken, remotePeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, labels map[string]string, attestedClaims map[string][]string) ([]byte, []string, error) {
	if claims == nil {
		return nil, nil, fmt.Errorf("claims cannot be nil")
	}

	biscuitBytes, err := mintBiscuitWithBinding(signingKey, remotePeer, false, roles, biscuitExpiry, claims, policyRoles, labels, attestedClaims)
	if err != nil {
		return nil, nil, err
	}
	return biscuitBytes, roles, nil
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
	return mintDelegatedBiscuitWithRand(rand.Reader, signingKey, claims, actorPeer, biscuitExpiry, roles, policyRoles, attestedClaims, taskRule, seal)
}

// MintDelegatedBiscuitTokenWithRand is MintDelegatedBiscuitToken with an
// explicit random source (used by deterministic conformance vector generators).
func MintDelegatedBiscuitTokenWithRand(rng io.Reader, signingKey ed25519.PrivateKey, claims jwt.MapClaims, actorPeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, taskRule *api.TaskAuthorizationRule, seal bool) ([]byte, error) {
	return mintDelegatedBiscuitWithRand(rng, signingKey, claims, actorPeer, biscuitExpiry, roles, policyRoles, nil, taskRule, seal)
}

func mintDelegatedBiscuitWithRand(rng io.Reader, signingKey ed25519.PrivateKey, claims jwt.MapClaims, actorPeer peer.ID, biscuitExpiry time.Time, roles []string, policyRoles []*api.PolicyRole, attestedClaims map[string][]string, taskRule *api.TaskAuthorizationRule, seal bool) ([]byte, error) {
	if claims == nil {
		return nil, fmt.Errorf("claims cannot be nil")
	}
	biscuitBytes, err := mintBiscuitWithBindingAndRand(rng, signingKey, actorPeer, true, roles, biscuitExpiry, claims, policyRoles, nil, attestedClaims)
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
	return mintBiscuitWithBindingAndRand(rand.Reader, signingKey, remotePeer, delegated, roles, expiration, claims, policyRoles, labels, attestedClaims)
}

func mintBiscuitWithBindingAndRand(rng io.Reader, signingKey ed25519.PrivateKey, remotePeer peer.ID, delegated bool, roles []string, expiration time.Time, claims jwt.MapClaims, policyRoles []*api.PolicyRole, labels map[string]string, attestedClaims map[string][]string) ([]byte, error) {
	if err := validateExpiration(expiration); err != nil {
		return nil, fmt.Errorf("cannot mint biscuit: %w", err)
	}

	// biscuit-go's WithRNG wraps the reader in a private rngOption struct, which
	// fails Go's fips140only.ApprovedRandomReader type check under GODEBUG=fips140=only.
	// Omit WithRNG when using crypto/rand.Reader so biscuit-go uses rand.Reader directly.
	var builder biscuit.Builder
	if rng == nil || rng == rand.Reader {
		builder = biscuit.NewBuilder(signingKey)
	} else {
		if fipsmode.Enforced() {
			return nil, errors.New("FIPS 140-3 mode forbids custom non-FIPS RNG for Biscuit minting")
		}
		builder = biscuit.NewBuilder(signingKey, biscuit.WithRNG(rng))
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

	if err := addFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactExpiration,
		IDs:  []biscuit.Term{biscuit.Date(expiration)},
	}}); err != nil {
		return nil, fmt.Errorf("failed to add expiration fact: %w", err)
	}

	if delegated {
		if err := addFact(biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactActorNode,
			IDs:  []biscuit.Term{biscuit.String(remotePeer.String())},
		}}); err != nil {
			return nil, fmt.Errorf("failed to add actor_node fact: %w", err)
		}
	} else {
		if err := addFact(biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactNode,
			IDs:  []biscuit.Term{biscuit.String(remotePeer.String())},
		}}); err != nil {
			return nil, fmt.Errorf("failed to add node fact: %w", err)
		}
	}

	if err := addFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactClientPeerID,
		IDs:  []biscuit.Term{biscuit.String(remotePeer.String())},
	}}); err != nil {
		return nil, fmt.Errorf("failed to add client_peer_id fact: %w", err)
	}

	// One signed fact per declared label so a requirement is a single exact
	// match (see api.FactLabel).
	for _, fact := range api.LabelFacts(labels) {
		if err := addFact(fact); err != nil {
			return nil, fmt.Errorf("failed to add label fact: %w", err)
		}
	}

	// Verified OIDC JWT claims configured via PolicyConfig (see api.FactClaim).
	for _, fact := range api.ClaimFacts(attestedClaims) {
		if err := addFact(fact); err != nil {
			return nil, fmt.Errorf("failed to add claim fact: %w", err)
		}
	}

	if claims != nil {
		if err := translateClaimsToFacts(addFact, claims); err != nil {
			return nil, err
		}
	}

	rolesMap := make(map[string]*api.PolicyRole)
	for _, pr := range policyRoles {
		if pr != nil {
			rolesMap[pr.Name] = pr
		}
	}

	sort.Strings(roles)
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
	for _, role := range roles {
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

		if pr, ok := rolesMap[role]; ok {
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

			for _, customEntry := range pr.CustomDatalog {
				trimmed := strings.TrimRight(strings.TrimSpace(customEntry), ";")
				if trimmed == "" {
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

	// No policy means no grants. A mesh with no roles defined used to mint
	// every non-router an unrestricted token; a fresh control plane, or one
	// whose policy was wiped, was the most permissive configuration there
	// is. Deny by default: the operator posts a policy, then nodes can talk.

	if len(errs) > 0 {
		return nil, fmt.Errorf("biscuit policy validation failed: %w", errors.Join(errs...))
	}

	t, err := builder.Build()
	if err != nil {
		return nil, fmt.Errorf("failed to build biscuit: %w", err)
	}

	bBytes, err := t.Serialize()
	if err != nil {
		return nil, fmt.Errorf("failed to serialize biscuit: %w", err)
	}

	return bBytes, nil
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

	// Extract the peer ID using Datalog query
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

	// Extract value from fact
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

// RequireRole checks that the token carries role(expectedRole) under the given
// key. It checks nothing else: a token received from a peer must already have
// passed VerifyBiscuitAndGetKey, which is where expiry and the peer binding are
// enforced, and key must be the key that verified it.
func RequireRole(b *biscuit.Biscuit, key ed25519.PublicKey, expectedRole string, timeout time.Duration) error {
	authorizer, err := newAuthorizer(b, key, timeout)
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
	authorizer, err := newAuthorizer(b, key, timeout)
	if err != nil {
		return fmt.Errorf("failed to create authorizer: %w", err)
	}
	authorizer.AddFact(api.PublishFact(svcType, svcName))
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
	authorizer, err := newAuthorizer(b, key, timeout)
	if err != nil {
		return fmt.Errorf("failed to create authorizer: %w", err)
	}
	authorizer.AddFact(api.IngressFact(svcType, svcName, mode))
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
	authorizer, err := newAuthorizer(b, key, timeout)
	if err != nil {
		return fmt.Errorf("failed to create authorizer: %w", err)
	}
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

// VerifiedBiscuitClaims holds the authority facts, effective expiration,
// revocation IDs, and TaskAuthorizationRule chain extracted from a verified
// Biscuit token.
type VerifiedBiscuitClaims struct {
	Biscuit         *biscuit.Biscuit
	VerifyingKey    ed25519.PublicKey
	User            string
	Email           string
	Groups          []string
	IdpRoles        []string
	Roles           []string
	Labels          map[string]string
	Claims          map[string][]string
	NodePeerID      string
	ActorNodePeerID string
	ClientPeerID    string
	Expiration      time.Time
	RevocationIDs   [][]byte
	TaskRules       []*api.TaskAuthorizationRule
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
// chain, verifies its signature and expiration against trustedPublicKeys, and
// extracts its authority claims and effective expiration.
func InspectVerifiedBiscuit(biscuitData []byte, trustedPublicKeys []ed25519.PublicKey, timeout time.Duration) (*VerifiedBiscuitClaims, error) {
	b, rules, err := UnmarshalInbound(biscuitData)
	if err != nil {
		return nil, err
	}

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

	expiry, err := expirationOf(authorizer)
	if err != nil {
		return nil, err
	}
	expiry = api.EffectiveTARExpiration(expiry, rules)
	if !time.Now().Before(expiry) {
		return nil, fmt.Errorf("token tar_block expired at %s", expiry.UTC().Format(time.RFC3339))
	}

	queryStrings := func(factName string) []string {
		facts, err := authorizer.Query(biscuit.Rule{
			Head: biscuit.Predicate{Name: "q", IDs: []biscuit.Term{biscuit.Variable("v")}},
			Body: []biscuit.Predicate{{Name: factName, IDs: []biscuit.Term{biscuit.Variable("v")}}},
		})
		if err != nil {
			return nil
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
		return out
	}
	firstString := func(factName string) string {
		vals := queryStrings(factName)
		if len(vals) == 0 {
			return ""
		}
		return vals[0]
	}

	canonicalPeer := func(factName string) (string, error) {
		raw := firstString(factName)
		if raw == "" {
			return "", nil
		}
		p, err := peer.Decode(raw)
		if err != nil {
			return "", fmt.Errorf("invalid %s peer ID in biscuit: %w", factName, err)
		}
		return p.String(), nil
	}
	nodePeerID, err := canonicalPeer(api.FactNode)
	if err != nil {
		return nil, err
	}
	actorNodePeerID, err := canonicalPeer(api.FactActorNode)
	if err != nil {
		return nil, err
	}
	clientPeerID, err := canonicalPeer(api.FactClientPeerID)
	if err != nil {
		return nil, err
	}

	var labels map[string]string
	if labelFacts, lErr := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q", IDs: []biscuit.Term{biscuit.Variable("k"), biscuit.Variable("v")}},
		Body: []biscuit.Predicate{{Name: api.FactLabel, IDs: []biscuit.Term{biscuit.Variable("k"), biscuit.Variable("v")}}},
	}); lErr == nil {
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
	}

	var attestedClaims map[string][]string
	if claimFacts, cErr := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "q", IDs: []biscuit.Term{biscuit.Variable("k"), biscuit.Variable("v")}},
		Body: []biscuit.Predicate{{Name: api.FactClaim, IDs: []biscuit.Term{biscuit.Variable("k"), biscuit.Variable("v")}}},
	}); cErr == nil {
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
	}

	return &VerifiedBiscuitClaims{
		Biscuit:         b,
		VerifyingKey:    verifyingKey,
		User:            firstString(api.FactUser),
		Email:           firstString(api.FactEmail),
		Groups:          queryStrings(api.FactGroup),
		IdpRoles:        queryStrings(api.FactIdpRole),
		Roles:           queryStrings(api.FactRole),
		Labels:          labels,
		Claims:          attestedClaims,
		NodePeerID:      nodePeerID,
		ActorNodePeerID: actorNodePeerID,
		ClientPeerID:    clientPeerID,
		Expiration:      expiry,
		RevocationIDs:   b.RevocationIds(),
		TaskRules:       rules,
	}, nil
}
