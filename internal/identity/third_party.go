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
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"google.golang.org/protobuf/proto"
)

const (
	// MaxTARBlocks bounds holder-appended first-party tar_block blocks.
	MaxTARBlocks = api.MaxAttenuationBlocks // 8
	// MaxThirdPartyBlocks bounds externally signed Biscuit v3.3 third-party blocks.
	MaxThirdPartyBlocks = 4
	// MaxTotalAppendedBlocks bounds all appended blocks (first-party + third-party).
	MaxTotalAppendedBlocks = MaxTARBlocks + MaxThirdPartyBlocks // 12
	// MaxAppendedBlockBytes caps any single appended pb.Block payload before unmarshaling.
	MaxAppendedBlockBytes = 4096
	// MaxThirdPartyBlockFacts bounds facts in any single third-party block.
	MaxThirdPartyBlockFacts = 8
	// MaxThirdPartyBlockSymbols bounds block-local symbols in any third-party block.
	MaxThirdPartyBlockSymbols = 16

	// HWPoPNonceBytes is the mandatory length of tp_hw_pop and tp_declassify nonces.
	HWPoPNonceBytes = 16
	// MaxHWPoPTTL caps the maximum lifetime (exp - iat) of a headerless HTTPS
	// tp_hw_pop third-party block.
	MaxHWPoPTTL = 60 * time.Second
	// HWPoPClockSkew bounds clock skew tolerance on tp_hw_pop iat/exp checks.
	HWPoPClockSkew = 5 * time.Second
)

// InboundVerifyOptions configures pre-ECDSA filtering and key pinning for
// Biscuit v3.3 third-party blocks during UnmarshalInboundWithOptions.
type InboundVerifyOptions struct {
	// RevokedHWKeys, when non-nil, rejects any third-party block signed by a
	// revoked hardware key hash BEFORE ECDSA verification or Authorizer setup.
	RevokedHWKeys func([sha256.Size]byte) bool
	// TrustedThirdPartyKeys holds Tier-0-signed third-party verifier keys
	// (from KeysResponse.trusted_third_party_keys) pinned by purpose.
	TrustedThirdPartyKeys []*api.ThirdPartyVerifierKey
	// Now overrides the wall clock for third-party verifier key validity checks.
	Now time.Time
}

// HWPoPFact is a parsed tp_hw_pop(method, target, nonce, iat, exp) fact.
type HWPoPFact struct {
	Method string
	Target string
	Nonce  []byte
	Issued time.Time
	Expiry time.Time
}

// StepUpFact is a parsed tp_step_up(fido2_key_hash, acr, iat, exp) fact.
type StepUpFact struct {
	FIDO2KeyHash [sha256.Size]byte
	ACR          string
	Issued       time.Time
	Expiry       time.Time
}

// AttestFact is a parsed tp_attest(quote_hash, tuple_digest, rot_epoch_ctr, exp) fact.
type AttestFact struct {
	QuoteHash   [sha256.Size]byte
	TupleDigest [sha256.Size]byte
	ROTEpochCtr int64
	Expiry      time.Time
}

// DeclassifyClear is one tp_declassify_clear(kind, value) entry.
type DeclassifyClear struct {
	Kind  string // "taint_label" | "flow_role"
	Value string
}

// DeclassifyFact is a parsed tp_declassify(...) + tp_declassify_clear(...) block.
type DeclassifyFact struct {
	ApproverID    string
	TargetScope   string
	PayloadSHA256 [sha256.Size]byte
	Nonce         []byte
	Expiry        time.Time
	Clears        []DeclassifyClear
}

// AuditorVerdictFact is a parsed tp_auditor_verdict(auditor_peer_id, verdict, iat, exp) fact.
type AuditorVerdictFact struct {
	AuditorPeerID string
	Verdict       string
	Issued        time.Time
	Expiry        time.Time
}

// ParsedThirdPartyBlock captures a pre-validated Biscuit v3.3 third-party block and
// its canonical external key metadata.
type ParsedThirdPartyBlock struct {
	BlockIndex   int // 1-based block index in the Biscuit
	Kind         string
	Algorithm    string
	RawPublicKey []byte
	PublicKey    stdcrypto.PublicKey
	KeyHash      [sha256.Size]byte

	HWPoP          *HWPoPFact
	StepUp         *StepUpFact
	Attest         *AttestFact
	Declassify     *DeclassifyFact
	AuditorVerdict *AuditorVerdictFact
}

// ParsedInboundBiscuit holds the unmarshaled Biscuit together with its
// pre-validated first-party TAR blocks and third-party blocks in block order.
type ParsedInboundBiscuit struct {
	Biscuit                   *biscuit.Biscuit
	TaskRules                 []*api.TaskAuthorizationRule
	TARBlockIndices           []int
	ThirdPartyBlocks          []*ParsedThirdPartyBlock
	AuthorityHWKeyHashes      [][sha256.Size]byte
	AuthorityDeclassifierKeys [][sha256.Size]byte
}

func resolveBlockSymbol(localSymbols []string, index uint64) (string, bool) {
	if index < uint64(datalog.OFFSET) {
		if index < uint64(len(datalog.DEFAULT_SYMBOLS)) {
			return datalog.DEFAULT_SYMBOLS[index], true
		}
		return "", false
	}
	offset := index - uint64(datalog.OFFSET)
	if offset < uint64(len(localSymbols)) {
		return localSymbols[offset], true
	}
	return "", false
}

func resolveProtoStringTerm(localSymbols []string, term *pb.Term) (string, bool) {
	if term == nil {
		return "", false
	}
	st, ok := term.GetContent().(*pb.Term_String_)
	if !ok {
		return "", false
	}
	return resolveBlockSymbol(localSymbols, st.String_)
}

func resolveProtoBytesTerm(term *pb.Term, expectedLen int) ([]byte, bool) {
	if term == nil {
		return nil, false
	}
	bt, ok := term.GetContent().(*pb.Term_Bytes)
	if !ok || len(bt.Bytes) != expectedLen {
		return nil, false
	}
	return slices.Clone(bt.Bytes), true
}

func resolveProtoDateTerm(term *pb.Term) (time.Time, bool) {
	if term == nil {
		return time.Time{}, false
	}
	dt, ok := term.GetContent().(*pb.Term_Date)
	if !ok || dt.Date > math.MaxInt64 {
		return time.Time{}, false
	}
	return time.Unix(int64(dt.Date), 0).UTC(), true
}

func resolveProtoIntTerm(term *pb.Term) (int64, bool) {
	if term == nil {
		return 0, false
	}
	it, ok := term.GetContent().(*pb.Term_Integer)
	if !ok {
		return 0, false
	}
	return it.Integer, true
}

func parseExternalPublicKey(pk *pb.PublicKey) (alg string, canonical []byte, pub stdcrypto.PublicKey, keyHash [sha256.Size]byte, err error) {
	if pk == nil {
		return "", nil, nil, keyHash, errors.New("missing external signature public key")
	}
	raw := pk.GetKey()
	switch pk.GetAlgorithm() {
	case pb.PublicKey_SECP256R1:
		h, hErr := api.ComputeHardwareKeyHash(api.HWKeyAlgSecp256r1, raw)
		if hErr != nil {
			return "", nil, nil, keyHash, fmt.Errorf("invalid secp256r1 external public key: %w", hErr)
		}
		ecPub, pErr := api.ECVRFParsePublicKey(raw)
		if pErr != nil {
			return "", nil, nil, keyHash, fmt.Errorf("invalid secp256r1 external public key point: %w", pErr)
		}
		return api.HWKeyAlgSecp256r1, slices.Clone(raw), ecPub, h, nil
	case pb.PublicKey_Ed25519:
		h, hErr := api.ComputeHardwareKeyHash(api.HWKeyAlgEd25519, raw)
		if hErr != nil {
			return "", nil, nil, keyHash, fmt.Errorf("invalid ed25519 external public key: %w", hErr)
		}
		edPub := ed25519.PublicKey(slices.Clone(raw))
		return api.HWKeyAlgEd25519, slices.Clone(raw), edPub, h, nil
	default:
		return "", nil, nil, keyHash, fmt.Errorf("unsupported third-party public key algorithm %v", pk.GetAlgorithm())
	}
}

func extractAuthorityKeyPins(authorityBlockBytes []byte) (hwKeyHashes [][sha256.Size]byte, declassifierKeys [][sha256.Size]byte, err error) {
	var blk pb.Block
	if err := proto.Unmarshal(authorityBlockBytes, &blk); err != nil {
		return nil, nil, fmt.Errorf("malformed authority block: %w", err)
	}
	syms := blk.GetSymbols()
	for _, f := range blk.GetFacts() {
		pred := f.GetPredicate()
		if pred == nil || pred.Name == nil || len(pred.GetTerms()) != 1 {
			continue
		}
		name, ok := resolveBlockSymbol(syms, pred.GetName())
		if !ok {
			continue
		}
		raw, ok := resolveProtoBytesTerm(pred.GetTerms()[0], sha256.Size)
		if !ok {
			continue
		}
		var h [sha256.Size]byte
		copy(h[:], raw)
		switch name {
		case api.FactHWKeyHash, api.FactActorHWKeyHash:
			if !slices.Contains(hwKeyHashes, h) {
				hwKeyHashes = append(hwKeyHashes, h)
			}
		case api.FactDeclassifierKey:
			if !slices.Contains(declassifierKeys, h) {
				declassifierKeys = append(declassifierKeys, h)
			}
		}
	}
	return hwKeyHashes, declassifierKeys, nil
}

func trustedThirdPartyKeyMatches(keys []*api.ThirdPartyVerifierKey, keyHash [sha256.Size]byte, purpose string, minApproverRank int64, now time.Time) bool {
	for _, k := range keys {
		if k == nil || k.GetPurpose() != purpose {
			continue
		}
		if nb := k.GetNotBeforeTime(); nb != nil && nb.IsValid() && now.Before(nb.AsTime()) {
			continue
		}
		if exp := k.GetExpireTime(); exp != nil && exp.IsValid() && now.After(exp.AsTime()) {
			continue
		}
		if minApproverRank >= 0 {
			if k.GetApproverHwTier() == api.HardwareTier_HARDWARE_TIER_UNSPECIFIED ||
				api.HardwareTierRank(k.GetApproverHwTier()) > minApproverRank {
				continue
			}
		}
		h, err := api.ComputeHardwareKeyHash(k.GetAlgorithm(), k.GetPublicKey())
		if err != nil {
			continue
		}
		if h == keyHash {
			return true
		}
	}
	return false
}

func parseAndPinThirdPartyBlock(
	blockIdx int,
	sb *pb.SignedBlock,
	blk *pb.Block,
	authorityHWKeyHashes [][sha256.Size]byte,
	authorityDeclassifierKeys [][sha256.Size]byte,
	opts InboundVerifyOptions,
	now time.Time,
) (*ParsedThirdPartyBlock, error) {
	if sb.GetVersion() != 1 {
		return nil, fmt.Errorf("%w: block %d third-party signature version %d (1 required)", ErrAppendedBlocks, blockIdx, sb.GetVersion())
	}
	extSig := sb.GetExternalSignature()
	if len(extSig.GetSignature()) == 0 {
		return nil, fmt.Errorf("%w: block %d third-party block missing signature", ErrAppendedBlocks, blockIdx)
	}
	alg, rawPub, pub, keyHash, err := parseExternalPublicKey(extSig.GetPublicKey())
	if err != nil {
		return nil, fmt.Errorf("%w: block %d: %v", ErrAppendedBlocks, blockIdx, err)
	}
	if opts.RevokedHWKeys != nil && opts.RevokedHWKeys(keyHash) {
		return nil, fmt.Errorf("%w: block %d signed by revoked hardware key", ErrAppendedBlocks, blockIdx)
	}
	if len(blk.GetSymbols()) > MaxThirdPartyBlockSymbols {
		return nil, fmt.Errorf("%w: block %d has %d symbols (max %d)", ErrAppendedBlocks, blockIdx, len(blk.GetSymbols()), MaxThirdPartyBlockSymbols)
	}
	facts := blk.GetFacts()
	if len(facts) == 0 || len(facts) > MaxThirdPartyBlockFacts {
		return nil, fmt.Errorf("%w: block %d has %d facts (must be 1..%d)", ErrAppendedBlocks, blockIdx, len(facts), MaxThirdPartyBlockFacts)
	}

	syms := blk.GetSymbols()
	out := &ParsedThirdPartyBlock{
		BlockIndex:   blockIdx,
		Algorithm:    alg,
		RawPublicKey: rawPub,
		PublicKey:    pub,
		KeyHash:      keyHash,
	}

	var clears []DeclassifyClear
	for fi, f := range facts {
		pred := f.GetPredicate()
		if pred == nil || pred.Name == nil {
			return nil, fmt.Errorf("%w: block %d fact %d missing predicate", ErrAppendedBlocks, blockIdx, fi)
		}
		name, ok := resolveBlockSymbol(syms, pred.GetName())
		if !ok {
			return nil, fmt.Errorf("%w: block %d fact %d uses unknown symbol %d", ErrAppendedBlocks, blockIdx, fi, pred.GetName())
		}
		terms := pred.GetTerms()
		switch name {
		case api.FactTPHWPoP:
			if out.Kind != "" {
				return nil, fmt.Errorf("%w: block %d mixes or duplicates %s", ErrAppendedBlocks, blockIdx, name)
			}
			if len(terms) != 5 {
				return nil, fmt.Errorf("%w: block %d %s expects 5 terms (got %d)", ErrAppendedBlocks, blockIdx, name, len(terms))
			}
			method, okM := resolveProtoStringTerm(syms, terms[0])
			target, okT := resolveProtoStringTerm(syms, terms[1])
			nonce, okN := resolveProtoBytesTerm(terms[2], HWPoPNonceBytes)
			iat, okI := resolveProtoDateTerm(terms[3])
			exp, okE := resolveProtoDateTerm(terms[4])
			if !okM || !okT || !okN || !okI || !okE || method == "" || target == "" {
				return nil, fmt.Errorf("%w: block %d malformed %s terms", ErrAppendedBlocks, blockIdx, name)
			}
			out.Kind = api.FactTPHWPoP
			out.HWPoP = &HWPoPFact{
				Method: method,
				Target: target,
				Nonce:  nonce,
				Issued: iat,
				Expiry: exp,
			}

		case api.FactTPStepUp:
			if out.Kind != "" {
				return nil, fmt.Errorf("%w: block %d mixes or duplicates %s", ErrAppendedBlocks, blockIdx, name)
			}
			if len(terms) != 4 {
				return nil, fmt.Errorf("%w: block %d %s expects 4 terms (got %d)", ErrAppendedBlocks, blockIdx, name, len(terms))
			}
			fidoHashBytes, okH := resolveProtoBytesTerm(terms[0], sha256.Size)
			acr, okA := resolveProtoStringTerm(syms, terms[1])
			iat, okI := resolveProtoDateTerm(terms[2])
			exp, okE := resolveProtoDateTerm(terms[3])
			if !okH || !okA || !okI || !okE || acr == "" {
				return nil, fmt.Errorf("%w: block %d malformed %s terms", ErrAppendedBlocks, blockIdx, name)
			}
			var fidoHash [sha256.Size]byte
			copy(fidoHash[:], fidoHashBytes)
			out.Kind = api.FactTPStepUp
			out.StepUp = &StepUpFact{
				FIDO2KeyHash: fidoHash,
				ACR:          acr,
				Issued:       iat,
				Expiry:       exp,
			}

		case api.FactTPAttest:
			if out.Kind != "" {
				return nil, fmt.Errorf("%w: block %d mixes or duplicates %s", ErrAppendedBlocks, blockIdx, name)
			}
			if len(terms) != 4 {
				return nil, fmt.Errorf("%w: block %d %s expects 4 terms (got %d)", ErrAppendedBlocks, blockIdx, name, len(terms))
			}
			qHashBytes, okQ := resolveProtoBytesTerm(terms[0], sha256.Size)
			tdBytes, okTD := resolveProtoBytesTerm(terms[1], sha256.Size)
			ctr, okC := resolveProtoIntTerm(terms[2])
			exp, okE := resolveProtoDateTerm(terms[3])
			if !okQ || !okTD || !okC || !okE || ctr < 0 {
				return nil, fmt.Errorf("%w: block %d malformed %s terms", ErrAppendedBlocks, blockIdx, name)
			}
			var qHash, td [sha256.Size]byte
			copy(qHash[:], qHashBytes)
			copy(td[:], tdBytes)
			out.Kind = api.FactTPAttest
			out.Attest = &AttestFact{
				QuoteHash:   qHash,
				TupleDigest: td,
				ROTEpochCtr: ctr,
				Expiry:      exp,
			}

		case api.FactTPDeclassify:
			if out.Kind != "" {
				return nil, fmt.Errorf("%w: block %d mixes or duplicates %s", ErrAppendedBlocks, blockIdx, name)
			}
			if len(terms) != 5 {
				return nil, fmt.Errorf("%w: block %d %s expects 5 terms (got %d)", ErrAppendedBlocks, blockIdx, name, len(terms))
			}
			approver, okA := resolveProtoStringTerm(syms, terms[0])
			scope, okS := resolveProtoStringTerm(syms, terms[1])
			payloadBytes, okP := resolveProtoBytesTerm(terms[2], sha256.Size)
			nonce, okN := resolveProtoBytesTerm(terms[3], HWPoPNonceBytes)
			exp, okE := resolveProtoDateTerm(terms[4])
			if !okA || !okS || !okP || !okN || !okE || approver == "" || scope == "" {
				return nil, fmt.Errorf("%w: block %d malformed %s terms", ErrAppendedBlocks, blockIdx, name)
			}
			var payloadHash [sha256.Size]byte
			copy(payloadHash[:], payloadBytes)
			out.Kind = api.FactTPDeclassify
			out.Declassify = &DeclassifyFact{
				ApproverID:    approver,
				TargetScope:   scope,
				PayloadSHA256: payloadHash,
				Nonce:         nonce,
				Expiry:        exp,
			}

		case api.FactTPDeclassifyClear:
			if len(terms) != 2 {
				return nil, fmt.Errorf("%w: block %d %s expects 2 terms (got %d)", ErrAppendedBlocks, blockIdx, name, len(terms))
			}
			kind, okK := resolveProtoStringTerm(syms, terms[0])
			val, okV := resolveProtoStringTerm(syms, terms[1])
			if !okK || !okV || (kind != "taint_label" && kind != "flow_role") || val == "" {
				return nil, fmt.Errorf("%w: block %d malformed %s terms", ErrAppendedBlocks, blockIdx, name)
			}
			clears = append(clears, DeclassifyClear{Kind: kind, Value: val})

		case api.FactTPAuditorVerdict:
			if out.Kind != "" {
				return nil, fmt.Errorf("%w: block %d mixes or duplicates %s", ErrAppendedBlocks, blockIdx, name)
			}
			if len(terms) != 4 {
				return nil, fmt.Errorf("%w: block %d %s expects 4 terms (got %d)", ErrAppendedBlocks, blockIdx, name, len(terms))
			}
			auditorPeer, okP := resolveProtoStringTerm(syms, terms[0])
			verdict, okV := resolveProtoStringTerm(syms, terms[1])
			iat, okI := resolveProtoDateTerm(terms[2])
			exp, okE := resolveProtoDateTerm(terms[3])
			if !okP || !okV || !okI || !okE || auditorPeer == "" || verdict == "" {
				return nil, fmt.Errorf("%w: block %d malformed %s terms", ErrAppendedBlocks, blockIdx, name)
			}
			out.Kind = api.FactTPAuditorVerdict
			out.AuditorVerdict = &AuditorVerdictFact{
				AuditorPeerID: auditorPeer,
				Verdict:       verdict,
				Issued:        iat,
				Expiry:        exp,
			}

		default:
			return nil, fmt.Errorf("%w: block %d predicate %q is not in the third-party allowlist", ErrAppendedBlocks, blockIdx, name)
		}
	}

	if out.Kind == "" {
		return nil, fmt.Errorf("%w: block %d missing primary third-party fact", ErrAppendedBlocks, blockIdx)
	}
	if len(clears) > 0 && out.Kind != api.FactTPDeclassify {
		return nil, fmt.Errorf("%w: block %d carries %s without %s", ErrAppendedBlocks, blockIdx, api.FactTPDeclassifyClear, api.FactTPDeclassify)
	}
	if out.Kind == api.FactTPDeclassify {
		if len(clears) == 0 || len(clears) > MaxThirdPartyBlockFacts-1 {
			return nil, fmt.Errorf("%w: block %d %s must carry 1..%d %s facts (got %d)", ErrAppendedBlocks, blockIdx, api.FactTPDeclassify, MaxThirdPartyBlockFacts-1, api.FactTPDeclassifyClear, len(clears))
		}
		out.Declassify.Clears = clears
	}

	// Mandatory pre-ECDSA key pinning by predicate family.
	switch out.Kind {
	case api.FactTPHWPoP:
		if !slices.Contains(authorityHWKeyHashes, keyHash) {
			return nil, fmt.Errorf("%w: block %d %s external key does not match Block-0 hw_key_hash/actor_hw_key_hash", ErrAppendedBlocks, blockIdx, out.Kind)
		}
	case api.FactTPStepUp:
		if !trustedThirdPartyKeyMatches(opts.TrustedThirdPartyKeys, keyHash, "step_up_attest", -1, now) {
			return nil, fmt.Errorf("%w: block %d %s external key is not a trusted step_up_attest verifier", ErrAppendedBlocks, blockIdx, out.Kind)
		}
	case api.FactTPAttest:
		if !slices.Contains(authorityHWKeyHashes, keyHash) &&
			!trustedThirdPartyKeyMatches(opts.TrustedThirdPartyKeys, keyHash, "rot_attest", -1, now) {
			return nil, fmt.Errorf("%w: block %d %s external key is neither Block-0 hardware key nor trusted rot_attest verifier", ErrAppendedBlocks, blockIdx, out.Kind)
		}
	case api.FactTPDeclassify:
		if !slices.Contains(authorityDeclassifierKeys, keyHash) {
			return nil, fmt.Errorf("%w: block %d %s external key is not pinned in Block-0 declassifier_key", ErrAppendedBlocks, blockIdx, out.Kind)
		}
		if !trustedThirdPartyKeyMatches(opts.TrustedThirdPartyKeys, keyHash, "declassify", api.HardwareRankHWRootedHost, now) {
			return nil, fmt.Errorf("%w: block %d %s external key is not an active trusted declassifier with approver_hw_tier <= tier_3", ErrAppendedBlocks, blockIdx, out.Kind)
		}
	case api.FactTPAuditorVerdict:
		if !trustedThirdPartyKeyMatches(opts.TrustedThirdPartyKeys, keyHash, "auditor_verdict", -1, now) {
			return nil, fmt.Errorf("%w: block %d %s external key is not a trusted auditor_verdict verifier", ErrAppendedBlocks, blockIdx, out.Kind)
		}
	}

	return out, nil
}

// AppendHWPoPBlock appends a hardware-signed Biscuit v3.3 third-party block
// carrying tp_hw_pop(method, target, nonce, iat, exp) to biscuitData.
// signer may be an *ecdsa.PrivateKey (P-256), ed25519.PrivateKey, or any
// opaque crypto.Signer backed by YubiKey PIV, TPM 2.0, Apple SE, StrongBox,
// or KMS/HSM.
func AppendHWPoPBlock(biscuitData []byte, signer stdcrypto.Signer, method, target string, nonce []byte, iat, exp time.Time) ([]byte, error) {
	return AppendHWPoPBlockWithRand(rand.Reader, biscuitData, signer, method, target, nonce, iat, exp)
}

// AppendHWPoPBlockWithRand is AppendHWPoPBlock with an explicit rng.
func AppendHWPoPBlockWithRand(rng io.Reader, biscuitData []byte, signer stdcrypto.Signer, method, target string, nonce []byte, iat, exp time.Time) ([]byte, error) {
	if rng == nil {
		rng = rand.Reader
	}
	if rng != rand.Reader && fipsmode.Enforced() {
		return nil, errors.New("FIPS 140-3 mode forbids custom non-FIPS RNG for Biscuit third-party signing")
	}
	if signer == nil {
		return nil, errors.New("tp_hw_pop signer is required")
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	target = strings.TrimSpace(target)
	if method == "" || target == "" {
		return nil, errors.New("tp_hw_pop method and target are required")
	}
	if len(nonce) == 0 {
		nonce = make([]byte, HWPoPNonceBytes)
		if _, err := io.ReadFull(rng, nonce); err != nil {
			return nil, fmt.Errorf("generate tp_hw_pop nonce: %w", err)
		}
	}
	if len(nonce) != HWPoPNonceBytes {
		return nil, fmt.Errorf("tp_hw_pop nonce must be %d bytes (got %d)", HWPoPNonceBytes, len(nonce))
	}
	if iat.IsZero() {
		iat = time.Now().UTC()
	}
	if exp.IsZero() {
		exp = iat.Add(MaxHWPoPTTL)
	}
	if exp.Before(iat) || exp.Sub(iat) > MaxHWPoPTTL {
		return nil, fmt.Errorf("tp_hw_pop TTL %s must be in [0, %s]", exp.Sub(iat), MaxHWPoPTTL)
	}
	b, err := biscuit.Unmarshal(biscuitData)
	if err != nil {
		return nil, fmt.Errorf("unmarshal biscuit: %w", err)
	}
	req, err := b.ThirdPartyBlockRequest()
	if err != nil {
		return nil, fmt.Errorf("create third-party request: %w", err)
	}
	bb := biscuit.NewThirdPartyBlockBuilder()
	if err := bb.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactTPHWPoP,
		IDs: []biscuit.Term{
			biscuit.String(method),
			biscuit.String(target),
			biscuit.Bytes(slices.Clone(nonce)),
			biscuit.Date(iat.UTC()),
			biscuit.Date(exp.UTC()),
		},
	}}); err != nil {
		return nil, fmt.Errorf("add tp_hw_pop fact: %w", err)
	}
	contents, err := req.SignRequest(signer, bb)
	if err != nil {
		return nil, fmt.Errorf("sign tp_hw_pop third-party block: %w", err)
	}
	appended, err := b.AppendThirdPartyBlock(rng, signer.Public(), contents)
	if err != nil {
		return nil, fmt.Errorf("append tp_hw_pop third-party block: %w", err)
	}
	return appended.Serialize()
}

// AppendDeclassifyBlock appends a hardware-signed Biscuit v3.3 third-party
// declassification block carrying tp_declassify(...) and 1..7
// tp_declassify_clear(kind, value) facts.
func AppendDeclassifyBlock(biscuitData []byte, signer stdcrypto.Signer, approverID, targetScope string, payloadSHA256, nonce []byte, exp time.Time, clears []DeclassifyClear) ([]byte, error) {
	return AppendDeclassifyBlockWithRand(rand.Reader, biscuitData, signer, approverID, targetScope, payloadSHA256, nonce, exp, clears)
}

// AppendDeclassifyBlockWithRand is AppendDeclassifyBlock with an explicit rng.
func AppendDeclassifyBlockWithRand(rng io.Reader, biscuitData []byte, signer stdcrypto.Signer, approverID, targetScope string, payloadSHA256, nonce []byte, exp time.Time, clears []DeclassifyClear) ([]byte, error) {
	if rng == nil {
		rng = rand.Reader
	}
	if rng != rand.Reader && fipsmode.Enforced() {
		return nil, errors.New("FIPS 140-3 mode forbids custom non-FIPS RNG for Biscuit third-party signing")
	}
	if signer == nil {
		return nil, errors.New("tp_declassify signer is required")
	}
	if strings.TrimSpace(approverID) == "" || strings.TrimSpace(targetScope) == "" {
		return nil, errors.New("tp_declassify approver_id and target_scope are required")
	}
	if len(payloadSHA256) != sha256.Size {
		return nil, fmt.Errorf("tp_declassify payload_sha256 must be %d bytes", sha256.Size)
	}
	if len(nonce) == 0 {
		nonce = make([]byte, HWPoPNonceBytes)
		if _, err := io.ReadFull(rng, nonce); err != nil {
			return nil, fmt.Errorf("generate tp_declassify nonce: %w", err)
		}
	}
	if len(nonce) != HWPoPNonceBytes {
		return nil, fmt.Errorf("tp_declassify nonce must be %d bytes", HWPoPNonceBytes)
	}
	if exp.IsZero() {
		return nil, errors.New("tp_declassify expiry is required")
	}
	now := time.Now().UTC()
	if exp.Sub(now) > MaxDeclassifyTTL+HWPoPClockSkew {
		return nil, fmt.Errorf("tp_declassify TTL %s exceeds maximum %s", exp.Sub(now), MaxDeclassifyTTL)
	}
	if len(clears) == 0 || len(clears) > MaxThirdPartyBlockFacts-1 {
		return nil, fmt.Errorf("tp_declassify requires 1..%d clears", MaxThirdPartyBlockFacts-1)
	}
	b, err := biscuit.Unmarshal(biscuitData)
	if err != nil {
		return nil, fmt.Errorf("unmarshal biscuit: %w", err)
	}
	req, err := b.ThirdPartyBlockRequest()
	if err != nil {
		return nil, fmt.Errorf("create third-party request: %w", err)
	}
	bb := biscuit.NewThirdPartyBlockBuilder()
	if err := bb.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactTPDeclassify,
		IDs: []biscuit.Term{
			biscuit.String(approverID),
			biscuit.String(targetScope),
			biscuit.Bytes(slices.Clone(payloadSHA256)),
			biscuit.Bytes(slices.Clone(nonce)),
			biscuit.Date(exp.UTC()),
		},
	}}); err != nil {
		return nil, fmt.Errorf("add tp_declassify fact: %w", err)
	}
	for _, c := range clears {
		if (c.Kind != "taint_label" && c.Kind != "flow_role") || strings.TrimSpace(c.Value) == "" {
			return nil, fmt.Errorf("invalid tp_declassify_clear(%q, %q)", c.Kind, c.Value)
		}
		if err := bb.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{
			Name: api.FactTPDeclassifyClear,
			IDs:  []biscuit.Term{biscuit.String(c.Kind), biscuit.String(c.Value)},
		}}); err != nil {
			return nil, fmt.Errorf("add tp_declassify_clear fact: %w", err)
		}
	}
	contents, err := req.SignRequest(signer, bb)
	if err != nil {
		return nil, fmt.Errorf("sign tp_declassify third-party block: %w", err)
	}
	appended, err := b.AppendThirdPartyBlock(rng, signer.Public(), contents)
	if err != nil {
		return nil, fmt.Errorf("append tp_declassify third-party block: %w", err)
	}
	return appended.Serialize()
}

// HWPoPNonceCache is a bounded thread-safe replay cache for single-use
// tp_hw_pop nonces (60-second window).
type HWPoPNonceCache struct {
	mu         sync.Mutex
	maxEntries int
	entries    map[[sha256.Size]byte]time.Time
}

// NewHWPoPNonceCache returns a bounded replay cache for tp_hw_pop nonces.
func NewHWPoPNonceCache(maxEntries int) *HWPoPNonceCache {
	if maxEntries <= 0 {
		maxEntries = 16384
	}
	return &HWPoPNonceCache{
		maxEntries: maxEntries,
		entries:    make(map[[sha256.Size]byte]time.Time),
	}
}

// IsReplayed reports whether (keyHash, nonce) is already present and unexpired
// in the cache without consuming the slot. Used for pre-body validation passes
// (such as MCP request pre-checks) prior to the atomic CheckAndMark on the
// final authorization pass.
func (c *HWPoPNonceCache) IsReplayed(keyHash [sha256.Size]byte, nonce []byte, now time.Time) bool {
	if c == nil || len(nonce) != HWPoPNonceBytes {
		return true
	}
	if now.IsZero() {
		now = time.Now()
	}
	h := sha256.New()
	h.Write(keyHash[:])
	h.Write(nonce)
	var k [sha256.Size]byte
	h.Sum(k[:0])

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		return false
	}
	prevExp, exists := c.entries[k]
	return exists && !now.After(prevExp)
}

// CheckAndMark returns true if (keyHash, nonce) has not been seen yet and
// records it until exp (capped at now + MaxHWPoPTTL + HWPoPClockSkew).
// Returns false on replay or invalid inputs.
func (c *HWPoPNonceCache) CheckAndMark(keyHash [sha256.Size]byte, nonce []byte, exp, now time.Time) bool {
	if c == nil || len(nonce) != HWPoPNonceBytes {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	h := sha256.New()
	h.Write(keyHash[:])
	h.Write(nonce)
	var k [sha256.Size]byte
	h.Sum(k[:0])

	maxExp := now.Add(MaxHWPoPTTL + HWPoPClockSkew)
	if exp.After(maxExp) {
		exp = maxExp
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[[sha256.Size]byte]time.Time)
	}
	if prevExp, exists := c.entries[k]; exists && !now.After(prevExp) {
		return false
	}
	if len(c.entries) >= c.maxEntries {
		for ek, eExp := range c.entries {
			if now.After(eExp) {
				delete(c.entries, ek)
			}
		}
		if len(c.entries) >= c.maxEntries {
			// Fail closed rather than evicting an unexpired nonce (prevents cross-key eviction replay).
			return false
		}
	}
	c.entries[k] = exp
	return true
}

// VerifyHWPoPInAuthorizer verifies that the already root-verified authorizer
// contains a cryptographically authentic, fresh, un-replayed tp_hw_pop block
// matching (method, target) and signed by a key pinned in Block 0's
// hw_key_hash or actor_hw_key_hash.
func VerifyHWPoPInAuthorizer(authorizer biscuit.Authorizer, parsed *ParsedInboundBiscuit, method, target string, now time.Time, replay *HWPoPNonceCache) error {
	return verifyHWPoPInAuthorizer(authorizer, parsed, method, target, now, replay, false)
}

// VerifyHWPoPInAuthorizerPreCheck validates tp_hw_pop cryptographic binding,
// freshness, target match, and rejects already-seen nonces without consuming
// the replay cache slot (reserved for the final authorization pass).
func VerifyHWPoPInAuthorizerPreCheck(authorizer biscuit.Authorizer, parsed *ParsedInboundBiscuit, method, target string, now time.Time, replay *HWPoPNonceCache) error {
	return verifyHWPoPInAuthorizer(authorizer, parsed, method, target, now, replay, true)
}

func verifyHWPoPInAuthorizer(authorizer biscuit.Authorizer, parsed *ParsedInboundBiscuit, method, target string, now time.Time, replay *HWPoPNonceCache, preCheckOnly bool) error {
	if authorizer == nil || parsed == nil {
		return errors.New("missing tp_hw_pop proof for hardware-tiered HTTPS request")
	}
	if replay == nil {
		return errors.New("tp_hw_pop replay cache is not configured")
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	target = strings.TrimSpace(target)
	if method == "" || target == "" {
		return errors.New("tp_hw_pop verification requires HTTP method and target")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Read Block-0 authenticated hardware key hashes directly from the
	// root-verified authorizer so Block 0 binding is cryptographically anchored.
	var authHWKeys [][sha256.Size]byte
	for _, factName := range []string{api.FactHWKeyHash, api.FactActorHWKeyHash} {
		facts, err := authorizer.Query(biscuit.Rule{
			Head: biscuit.Predicate{Name: "q_hwk", IDs: []biscuit.Term{biscuit.Variable("h")}},
			Body: []biscuit.Predicate{{Name: factName, IDs: []biscuit.Term{biscuit.Variable("h")}}},
		})
		if err != nil {
			return fmt.Errorf("query %s for tp_hw_pop: %w", factName, err)
		}
		for _, f := range facts {
			if len(f.IDs) == 1 {
				if raw, ok := f.IDs[0].(biscuit.Bytes); ok && len(raw) == sha256.Size {
					var h [sha256.Size]byte
					copy(h[:], raw)
					if !slices.Contains(authHWKeys, h) {
						authHWKeys = append(authHWKeys, h)
					}
				}
			}
		}
	}
	if len(authHWKeys) == 0 {
		return errors.New("token has no Block-0 hw_key_hash/actor_hw_key_hash to verify tp_hw_pop")
	}

	var popBlock *ParsedThirdPartyBlock
	for _, tp := range parsed.ThirdPartyBlocks {
		if tp != nil && tp.Kind == api.FactTPHWPoP {
			popBlock = tp
			break
		}
	}
	if popBlock == nil {
		return errors.New("missing required tp_hw_pop third-party block on hardware-tiered HTTPS request")
	}
	if !slices.Contains(authHWKeys, popBlock.KeyHash) {
		return errors.New("tp_hw_pop external key does not match verified Block-0 hw_key_hash/actor_hw_key_hash")
	}

	popPK, err := biscuit.PublicKeyFrom(popBlock.PublicKey)
	if err != nil {
		return fmt.Errorf("build tp_hw_pop trust scope: %w", err)
	}
	trustScope := biscuit.TrustingPublicKey(popPK)
	facts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{
			Name: "q_pop",
			IDs:  []biscuit.Term{biscuit.Variable("n"), biscuit.Variable("iat"), biscuit.Variable("exp")},
		},
		Body: []biscuit.Predicate{{
			Name: api.FactTPHWPoP,
			IDs: []biscuit.Term{
				biscuit.String(method),
				biscuit.String(target),
				biscuit.Variable("n"),
				biscuit.Variable("iat"),
				biscuit.Variable("exp"),
			},
		}},
		Scopes: []biscuit.Scope{trustScope},
	})
	if err != nil {
		return fmt.Errorf("query tp_hw_pop fact: %w", err)
	}
	if len(facts) == 0 {
		return fmt.Errorf("tp_hw_pop does not match request (%s %s)", method, target)
	}

	var lastErr error
	for _, f := range facts {
		if len(f.IDs) != 3 {
			continue
		}
		nonceTerm, okN := f.IDs[0].(biscuit.Bytes)
		iatTerm, okI := f.IDs[1].(biscuit.Date)
		expTerm, okE := f.IDs[2].(biscuit.Date)
		if !okN || !okI || !okE || len(nonceTerm) != HWPoPNonceBytes {
			lastErr = errors.New("malformed tp_hw_pop fact terms")
			continue
		}
		iat := time.Time(iatTerm).UTC()
		exp := time.Time(expTerm).UTC()
		if exp.Before(iat) || exp.Sub(iat) > MaxHWPoPTTL {
			lastErr = fmt.Errorf("tp_hw_pop TTL %s exceeds maximum %s", exp.Sub(iat), MaxHWPoPTTL)
			continue
		}
		if iat.After(now.Add(HWPoPClockSkew)) {
			lastErr = fmt.Errorf("tp_hw_pop iat %s is in the future", iat.Format(time.RFC3339))
			continue
		}
		if now.After(exp) {
			lastErr = fmt.Errorf("tp_hw_pop expired at %s", exp.Format(time.RFC3339))
			continue
		}
		if preCheckOnly {
			if replay.IsReplayed(popBlock.KeyHash, []byte(nonceTerm), now) {
				return errors.New("tp_hw_pop nonce replay detected")
			}
			return nil
		}
		if !replay.CheckAndMark(popBlock.KeyHash, []byte(nonceTerm), exp, now) {
			return errors.New("tp_hw_pop nonce replay detected")
		}
		return nil
	}
	if lastErr != nil {
		return lastErr
	}
	return errors.New("tp_hw_pop verification failed")
}
