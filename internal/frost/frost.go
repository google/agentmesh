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

// Package frost implements pure-Go, constant-time RFC 9591 FROST(Ed25519, SHA-512)
// threshold signing with Feldman VSS identifiable abort, an on-die monotonic-counter
// Round-2 gate (defending against DDRop DRAM write-drop nonce replay), and an
// asynchronous ROAST coordinator producing standard RFC 8032 Ed25519 signatures.
package frost

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sync"

	"filippo.io/edwards25519"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
)

const (
	// RFC 9591 Section 6.5 FROST(Ed25519, SHA-512) context string.
	contextString    = "FROST-ED25519-SHA512-v1"
	maxPendingNonces = 4096
)

// ErrMonotonicCounterViolation is returned when a Round-2 signing attempt tries
// to reuse or roll back a nonce's monotonic hardware counter ticket (e.g., after
// a DDRop DRAM write-drop rolls back in-RAM nonce-consumption state).
var ErrMonotonicCounterViolation = errors.New("frost: monotonic hardware counter violation (nonce replay blocked)")

// Identifier is a non-zero FROST participant identifier (1..65535).
type Identifier uint16

func (id Identifier) toScalar() *edwards25519.Scalar {
	return scalarFromUint64(uint64(id))
}

func (id Identifier) bytes() [32]byte {
	return scalarBytes(id.toScalar())
}

// ShareVerificationError identifies a participant that submitted a corrupt
// FROST signature share failing Feldman VSS verification.
type ShareVerificationError struct {
	Culprit Identifier
	Reason  string
}

func (e *ShareVerificationError) Error() string {
	return fmt.Sprintf("frost: invalid signature share from participant %d: %s", e.Culprit, e.Reason)
}

// MonotonicCounter models an external, non-DDR on-die/HSM monotonic counter
// (e.g. Caliptra, TPM 2.0 NV_Increment, or FIPS 140-3 HSM SRAM counter) that
// survives DDR5 DRAM write-drop rollbacks.
type MonotonicCounter interface {
	Read() uint64
	// AdvanceTo atomically verifies ctr > current and updates current = ctr,
	// returning ErrMonotonicCounterViolation otherwise.
	AdvanceTo(ctr uint64) error
}

// SimulatedHWCounter is a concurrency-safe in-process MonotonicCounter stored
// separately from a Signer's RAM nonce map for local testing and DDRop proofs.
type SimulatedHWCounter struct {
	mu  sync.Mutex
	val uint64
}

// Read returns the current counter value.
func (c *SimulatedHWCounter) Read() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.val
}

// AdvanceTo strictly advances the counter to ctr or returns ErrMonotonicCounterViolation.
func (c *SimulatedHWCounter) AdvanceTo(ctr uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctr == 0 || ctr <= c.val {
		return ErrMonotonicCounterViolation
	}
	c.val = ctr
	return nil
}

// KeyPackage holds a single participant's secret share and Feldman VSS metadata.
type KeyPackage struct {
	ID          Identifier
	MinSigners  int
	MaxSigners  int
	secretShare edwards25519.Scalar
	GroupKey    [32]byte
	Commitments [][32]byte
}

// Zero overwrites secret share material in memory.
func (kp *KeyPackage) Zero() {
	if kp != nil {
		zeroScalar(&kp.secretShare)
	}
}

// PublicKeyPackage holds the public group verifying key and per-participant
// Feldman VSS verifying shares.
type PublicKeyPackage struct {
	MinSigners      int
	MaxSigners      int
	GroupKey        [32]byte
	VerifyingShares map[Identifier][32]byte
	Commitments     [][32]byte
}

// GroupPublicKey returns a copy of the standard 32-byte RFC 8032 Ed25519 public key.
func (p *PublicKeyPackage) GroupPublicKey() ed25519.PublicKey {
	return ed25519.PublicKey(slices.Clone(p.GroupKey[:]))
}

// Clone returns a deep copy of p so callers cannot mutate shared verifying
// shares or VSS commitments.
func (p *PublicKeyPackage) Clone() *PublicKeyPackage {
	if p == nil {
		return nil
	}
	vs := make(map[Identifier][32]byte, len(p.VerifyingShares))
	for id, b := range p.VerifyingShares {
		vs[id] = b
	}
	return &PublicKeyPackage{
		MinSigners:      p.MinSigners,
		MaxSigners:      p.MaxSigners,
		GroupKey:        p.GroupKey,
		VerifyingShares: vs,
		Commitments:     slices.Clone(p.Commitments),
	}
}

// SigningCommitments is a participant's public Round-1 commitment pair.
type SigningCommitments struct {
	ID      Identifier
	Hiding  [32]byte
	Binding [32]byte
}

type signingNonces struct {
	hiding       edwards25519.Scalar
	binding      edwards25519.Scalar
	hidingPt     *edwards25519.Point
	bindingPt    *edwards25519.Point
	hidingPub    [32]byte
	bindingPub   [32]byte
	committedCtr uint64
	consumed     bool
}

func (n *signingNonces) zero() {
	zeroScalar(&n.hiding)
	zeroScalar(&n.binding)
	n.hidingPt = nil
	n.bindingPt = nil
	n.consumed = true
}

// SignatureShare is a participant's Round-2 response share z_i.
type SignatureShare struct {
	ID    Identifier
	Share [32]byte
}

func hashToScalar(parts ...[]byte) *edwards25519.Scalar {
	h := sha512.New()
	defer h.Reset()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	var sum [64]byte
	defer clear(sum[:])
	h.Sum(sum[:0])
	s, err := edwards25519.NewScalar().SetUniformBytes(sum[:])
	if err != nil {
		panic("frost: SetUniformBytes(64B): " + err.Error())
	}
	return s
}

func h1(m []byte) *edwards25519.Scalar { return hashToScalar([]byte(contextString), []byte("rho"), m) }

func h3(parts ...[]byte) *edwards25519.Scalar {
	all := make([][]byte, 0, len(parts)+2)
	all = append(all, []byte(contextString), []byte("nonce"))
	all = append(all, parts...)
	return hashToScalar(all...)
}

func h4(msg []byte) [64]byte {
	h := sha512.New()
	_, _ = h.Write([]byte(contextString))
	_, _ = h.Write([]byte("msg"))
	_, _ = h.Write(msg)
	var sum [64]byte
	h.Sum(sum[:0])
	return sum
}

func h5(encodedList []byte) [64]byte {
	h := sha512.New()
	_, _ = h.Write([]byte(contextString))
	_, _ = h.Write([]byte("com"))
	_, _ = h.Write(encodedList)
	var sum [64]byte
	h.Sum(sum[:0])
	return sum
}

// ValidateMixedFaultQuorum verifies the static mixed-fault BFT quorum bounds
// (f Byzantine + w simultaneous golden-image wipes): t >= 2f + w + 1 and
// n >= 3f + 2w + 1 (guaranteeing intersection >= f + 1 and liveness >= t).
func ValidateMixedFaultQuorum(n, t, f, w int) error {
	if n < 2 || n > 65535 {
		return fmt.Errorf("frost: replicas n=%d must be in [2, 65535]", n)
	}
	if t < 2 || t > n {
		return fmt.Errorf("frost: threshold t=%d must be in [2, n=%d]", t, n)
	}
	if f < 0 || w < 0 || f > n || w > n {
		return fmt.Errorf("frost: fault counts f=%d, w=%d must be in [0, n=%d]", f, w, n)
	}
	if t < 2*f+w+1 {
		return fmt.Errorf("frost: threshold t=%d violates mixed-fault BFT quorum bound (need >= 2f+w+1 = %d)", t, 2*f+w+1)
	}
	if n < 3*f+2*w+1 {
		return fmt.Errorf("frost: replicas n=%d violates mixed-fault BFT quorum bound (need >= 3f+2w+1 = %d)", n, 3*f+2*w+1)
	}
	return nil
}

// TrustedDealerKeygen generates t-of-n FROST(Ed25519, SHA-512) key shares with
// Feldman VSS commitments for participant IDs 1..n.
func TrustedDealerKeygen(minSigners, maxSigners int, rng io.Reader) (map[Identifier]*KeyPackage, *PublicKeyPackage, error) {
	if minSigners < 2 || maxSigners < minSigners || maxSigners > 65535 {
		return nil, nil, fmt.Errorf("frost: invalid threshold parameters t=%d, n=%d", minSigners, maxSigners)
	}
	if rng == nil {
		rng = rand.Reader
	}
	if rng != rand.Reader && fipsmode.Enforced() {
		return nil, nil, errors.New("frost: FIPS 140-3 mode forbids custom non-FIPS RNG")
	}
	coeffs := make([]*edwards25519.Scalar, minSigners)
	defer func() {
		for i := range coeffs {
			zeroScalar(coeffs[i])
		}
	}()
	commitBytes := make([][32]byte, minSigners)
	for {
		var err error
		coeffs[0], err = randomNonZeroScalar(rng)
		if err != nil {
			return nil, nil, err
		}
		pt := edwards25519.NewIdentityPoint().ScalarBaseMult(coeffs[0])
		if !isSmallOrder(pt) {
			commitBytes[0] = pointBytes(pt)
			break
		}
	}
	for k := 1; k < minSigners; k++ {
		c, err := randomNonZeroScalar(rng)
		if err != nil {
			return nil, nil, err
		}
		coeffs[k] = c
		pt := edwards25519.NewIdentityPoint().ScalarBaseMult(c)
		commitBytes[k] = pointBytes(pt)
	}

	pubPkg := &PublicKeyPackage{
		MinSigners:      minSigners,
		MaxSigners:      maxSigners,
		GroupKey:        commitBytes[0],
		VerifyingShares: make(map[Identifier][32]byte, maxSigners),
		Commitments:     slices.Clone(commitBytes),
	}
	keyPkgs := make(map[Identifier]*KeyPackage, maxSigners)
	for i := 1; i <= maxSigners; i++ {
		id := Identifier(i)
		x := id.toScalar()
		// Horner's method for f(x).
		val := edwards25519.NewScalar().Set(coeffs[minSigners-1])
		for k := minSigners - 2; k >= 0; k-- {
			val.MultiplyAdd(val, x, coeffs[k])
		}
		yi := edwards25519.NewIdentityPoint().ScalarBaseMult(val)
		if isSmallOrder(yi) {
			return nil, nil, errors.New("frost: generated degenerate verifying share; retry keygen")
		}
		pubPkg.VerifyingShares[id] = pointBytes(yi)
		kp := &KeyPackage{
			ID:          id,
			MinSigners:  minSigners,
			MaxSigners:  maxSigners,
			secretShare: *val,
			GroupKey:    commitBytes[0],
			Commitments: slices.Clone(commitBytes),
		}
		zeroScalar(val)
		if err := VerifyKeyPackage(kp); err != nil {
			return nil, nil, err
		}
		keyPkgs[id] = kp
	}
	return keyPkgs, pubPkg, nil
}

func evalVSSCommitments(id Identifier, commitments []*edwards25519.Point) *edwards25519.Point {
	x := id.toScalar()
	xPow := edwards25519.NewScalar().Set(scalarOne)
	scalars := make([]*edwards25519.Scalar, len(commitments))
	for i := range commitments {
		scalars[i] = edwards25519.NewScalar().Set(xPow)
		xPow.Multiply(xPow, x)
	}
	return edwards25519.NewIdentityPoint().VarTimeMultiScalarMult(scalars, commitments)
}

func parseAndValidateVSSCommitments(groupKey [32]byte, raw [][32]byte, minSigners int) ([]*edwards25519.Point, error) {
	if len(raw) != minSigners || minSigners < 2 {
		return nil, errors.New("frost: malformed VSS commitment vector")
	}
	if raw[0] != groupKey {
		return nil, errors.New("frost: commitment[0] does not match group key")
	}
	pts := make([]*edwards25519.Point, len(raw))
	for i, cb := range raw {
		p, err := decodePrimeOrderPoint(cb[:])
		if err != nil {
			return nil, fmt.Errorf("frost: invalid VSS commitment[%d]: %w", i, err)
		}
		pts[i] = p
	}
	return pts, nil
}

// VerifyKeyPackage validates a participant's secret share against its Feldman
// VSS polynomial commitments.
func VerifyKeyPackage(kp *KeyPackage) error {
	if kp == nil || kp.ID == 0 || len(kp.Commitments) != kp.MinSigners || kp.MinSigners < 2 {
		return errors.New("frost: malformed key package")
	}
	if kp.MaxSigners < kp.MinSigners || kp.MaxSigners > 65535 || int(kp.ID) > kp.MaxSigners {
		return errors.New("frost: key package ID or MaxSigners out of range")
	}
	if scalarIsZero(&kp.secretShare) {
		return errors.New("frost: secret share cannot be zero")
	}
	commitPts, err := parseAndValidateVSSCommitments(kp.GroupKey, kp.Commitments, kp.MinSigners)
	if err != nil {
		return err
	}
	lhs := edwards25519.NewIdentityPoint().ScalarBaseMult(&kp.secretShare)
	if isSmallOrder(lhs) {
		return errors.New("frost: degenerate verifying share")
	}
	rhs := evalVSSCommitments(kp.ID, commitPts)
	if lhs.Equal(rhs) != 1 {
		return errors.New("frost: secret share fails Feldman VSS verification")
	}
	return nil
}

// Signer is a single FROST participant holding one secret share and gated on
// Round 2 by an external MonotonicCounter.
type Signer struct {
	mu      sync.Mutex
	kp      *KeyPackage
	counter MonotonicCounter
	nextCtr uint64
	nonces  map[[16]byte]*signingNonces
}

// NewSigner constructs a FROST participant signer. counter must be non-nil so
// Round-2 signing is always gated by a monotonic hardware counter.
func NewSigner(kp *KeyPackage, counter MonotonicCounter) (*Signer, error) {
	if err := VerifyKeyPackage(kp); err != nil {
		return nil, err
	}
	if api.IsNilInterfaceOrValue(counter) {
		return nil, errors.New("frost: monotonic counter is required")
	}
	return &Signer{
		kp:      kp,
		counter: counter,
		nextCtr: counter.Read(),
		nonces:  make(map[[16]byte]*signingNonces),
	}, nil
}

// ID returns this participant's FROST identifier.
func (s *Signer) ID() Identifier { return s.kp.ID }

// Commit runs FROST Round 1, generating a single-use nonce pair bound to the
// next strictly increasing hardware counter ticket and returning the public
// commitment plus an opaque session token.
func (s *Signer) Commit(rng io.Reader) (SigningCommitments, [16]byte, error) {
	if rng == nil {
		rng = rand.Reader
	}
	if rng != rand.Reader && fipsmode.Enforced() {
		return SigningCommitments{}, [16]byte{}, errors.New("frost: FIPS 140-3 mode forbids custom non-FIPS RNG")
	}
	var token [16]byte
	if _, err := io.ReadFull(rng, token[:]); err != nil {
		return SigningCommitments{}, token, err
	}
	var hRand, bRand [32]byte
	defer clear(hRand[:])
	defer clear(bRand[:])
	if _, err := io.ReadFull(rng, hRand[:]); err != nil {
		return SigningCommitments{}, token, err
	}
	if _, err := io.ReadFull(rng, bRand[:]); err != nil {
		return SigningCommitments{}, token, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.counter.Read()
	if cur > s.nextCtr {
		s.nextCtr = cur
	}
	if len(s.nonces) >= maxPendingNonces {
		for k, ent := range s.nonces {
			if ent == nil || ent.consumed || ent.committedCtr <= cur {
				if ent != nil {
					ent.zero()
				}
				delete(s.nonces, k)
			}
		}
		if len(s.nonces) >= maxPendingNonces {
			// Evict the oldest unconsumed pending entries (lowest counter
			// tickets) and advance the monotonic hardware counter past them so
			// DDRop rollback cannot resurrect evicted nonces while preventing
			// unconsumed Commit floods from wedging the signer permanently.
			type pendingEntry struct {
				key [16]byte
				ctr uint64
			}
			pending := make([]pendingEntry, 0, len(s.nonces))
			for k, ent := range s.nonces {
				pending = append(pending, pendingEntry{key: k, ctr: ent.committedCtr})
			}
			slices.SortFunc(pending, func(a, b pendingEntry) int {
				if a.ctr < b.ctr {
					return -1
				}
				if a.ctr > b.ctr {
					return 1
				}
				return 0
			})
			evictCount := max(1, maxPendingNonces/16)
			if evictCount > len(pending) {
				evictCount = len(pending)
			}
			maxEvictedCtr := pending[evictCount-1].ctr
			if err := s.counter.AdvanceTo(maxEvictedCtr); err != nil {
				return SigningCommitments{}, [16]byte{}, fmt.Errorf("frost: advance hardware counter to evict stale nonces: %w", err)
			}
			if maxEvictedCtr > s.nextCtr {
				s.nextCtr = maxEvictedCtr
			}
			for _, p := range pending[:evictCount] {
				if ent := s.nonces[p.key]; ent != nil {
					ent.zero()
				}
				delete(s.nonces, p.key)
			}
		}
	}
	if _, dup := s.nonces[token]; dup {
		return SigningCommitments{}, [16]byte{}, errors.New("frost: duplicate session token")
	}
	if s.nextCtr == math.MaxUint64 {
		return SigningCommitments{}, [16]byte{}, errors.New("frost: monotonic hardware counter exhausted")
	}
	s.nextCtr++
	ctr := s.nextCtr
	var ctrBuf [8]byte
	binary.LittleEndian.PutUint64(ctrBuf[:], ctr)
	secBytes := scalarBytes(&s.kp.secretShare)
	defer clear(secBytes[:])

	// Extends RFC 9591 §4.1 nonce_generate with explicit (token || ctr || role)
	// domain separation so every Round-1 nonce is cryptographically bound to its
	// unique DDRop monotonic hardware counter ticket.
	d := h3(hRand[:], token[:], ctrBuf[:], []byte{0x01}, secBytes[:])
	e := h3(bRand[:], token[:], ctrBuf[:], []byte{0x02}, secBytes[:])
	defer zeroScalar(d)
	defer zeroScalar(e)
	if scalarIsZero(d) || scalarIsZero(e) {
		return SigningCommitments{}, [16]byte{}, errors.New("frost: derived zero nonce")
	}
	dp := edwards25519.NewIdentityPoint().ScalarBaseMult(d)
	ep := edwards25519.NewIdentityPoint().ScalarBaseMult(e)
	if isSmallOrder(dp) || isSmallOrder(ep) {
		return SigningCommitments{}, [16]byte{}, errors.New("frost: derived small-order commitment")
	}
	db, eb := pointBytes(dp), pointBytes(ep)
	s.nonces[token] = &signingNonces{
		hiding:       *d,
		binding:      *e,
		hidingPt:     dp,
		bindingPt:    ep,
		hidingPub:    db,
		bindingPub:   eb,
		committedCtr: ctr,
	}
	return SigningCommitments{ID: s.kp.ID, Hiding: db, Binding: eb}, token, nil
}

type parsedCommitment struct {
	id      Identifier
	idBytes [32]byte
	hiding  *edwards25519.Point
	binding *edwards25519.Point
	raw     SigningCommitments
}

func validateAndSortCommitments(list []SigningCommitments, minSigners, maxSigners int) ([]parsedCommitment, []byte, error) {
	if maxSigners < minSigners || maxSigners > 65535 {
		return nil, nil, fmt.Errorf("frost: invalid max_signers %d (min_signers %d)", maxSigners, minSigners)
	}
	if len(list) < minSigners {
		return nil, nil, fmt.Errorf("frost: commitment list has %d entries, need >= %d", len(list), minSigners)
	}
	if len(list) > maxSigners {
		return nil, nil, fmt.Errorf("frost: commitment list has %d entries, exceeds max_signers %d", len(list), maxSigners)
	}
	parsed := make([]parsedCommitment, len(list))
	for i, c := range list {
		if c.ID == 0 || int(c.ID) > maxSigners {
			return nil, nil, fmt.Errorf("frost: commitment identifier %d out of range", c.ID)
		}
		hp, err := decodePrimeOrderPoint(c.Hiding[:])
		if err != nil {
			return nil, nil, fmt.Errorf("frost: invalid hiding commitment from %d: %w", c.ID, err)
		}
		bp, err := decodePrimeOrderPoint(c.Binding[:])
		if err != nil {
			return nil, nil, fmt.Errorf("frost: invalid binding commitment from %d: %w", c.ID, err)
		}
		parsed[i] = parsedCommitment{
			id:      c.ID,
			idBytes: c.ID.bytes(),
			hiding:  hp,
			binding: bp,
			raw:     c,
		}
	}
	return sortValidatedCommitments(parsed, minSigners)
}

func sortValidatedCommitments(parsed []parsedCommitment, minSigners int) ([]parsedCommitment, []byte, error) {
	if len(parsed) < minSigners {
		return nil, nil, fmt.Errorf("frost: commitment list has %d entries, need >= %d", len(parsed), minSigners)
	}
	slices.SortFunc(parsed, func(a, b parsedCommitment) int {
		if a.id < b.id {
			return -1
		}
		if a.id > b.id {
			return 1
		}
		return 0
	})
	encoded := make([]byte, 0, len(parsed)*96)
	for i := range parsed {
		if i > 0 && parsed[i].id == parsed[i-1].id {
			return nil, nil, fmt.Errorf("frost: duplicate commitment for participant %d", parsed[i].id)
		}
		encoded = append(encoded, parsed[i].idBytes[:]...)
		encoded = append(encoded, parsed[i].raw.Hiding[:]...)
		encoded = append(encoded, parsed[i].raw.Binding[:]...)
	}
	return parsed, encoded, nil
}

func computeBindingFactorsAndR(groupKey [32]byte, parsed []parsedCommitment, encodedList, msg []byte) ([]*edwards25519.Scalar, [32]byte, error) {
	msgHash := h4(msg)
	listHash := h5(encodedList)
	prefix := make([]byte, 0, 32+64+64+32)
	prefix = append(prefix, groupKey[:]...)
	prefix = append(prefix, msgHash[:]...)
	prefix = append(prefix, listHash[:]...)

	rhos := make([]*edwards25519.Scalar, len(parsed))
	bindings := make([]*edwards25519.Point, len(parsed))
	for i := range parsed {
		buf := append(prefix[:32+64+64], parsed[i].idBytes[:]...)
		rhos[i] = h1(buf)
		bindings[i] = parsed[i].binding
	}
	// All binding factors and commitments are public protocol inputs.
	R := edwards25519.NewIdentityPoint().VarTimeMultiScalarMult(rhos, bindings)
	for i := range parsed {
		R.Add(R, parsed[i].hiding)
	}
	if isSmallOrder(R) {
		return nil, [32]byte{}, errors.New("frost: degenerate small-order group commitment R")
	}
	return rhos, pointBytes(R), nil
}

func computeChallenge(rb [32]byte, groupKey [32]byte, msg []byte) *edwards25519.Scalar {
	return hashToScalar(rb[:], groupKey[:], msg)
}

func lagrangeCoeff(id Identifier, parsed []parsedCommitment) (*edwards25519.Scalar, error) {
	xi := id.toScalar()
	num := edwards25519.NewScalar().Set(scalarOne)
	den := edwards25519.NewScalar().Set(scalarOne)
	diff := edwards25519.NewScalar()
	for i := range parsed {
		if parsed[i].id == id {
			continue
		}
		xj := parsed[i].id.toScalar()
		num.Multiply(num, xj)
		diff.Subtract(xj, xi)
		den.Multiply(den, diff)
	}
	denInv, ok := invertNonZeroScalar(den)
	if !ok {
		return nil, errors.New("frost: duplicate identifier in Lagrange interpolation")
	}
	return edwards25519.NewScalar().Multiply(num, denInv), nil
}

// Sign executes FROST Round 2 for sessionToken. It permanently zeroes the
// local nonce pair and atomically advances the external MonotonicCounter
// before emitting z_i.
func (s *Signer) Sign(sessionToken [16]byte, commitments []SigningCommitments, msg []byte) (SignatureShare, error) {
	if len(commitments) < s.kp.MinSigners {
		return SignatureShare{}, fmt.Errorf("frost: commitment list has %d entries, need >= %d", len(commitments), s.kp.MinSigners)
	}
	if len(commitments) > s.kp.MaxSigners {
		return SignatureShare{}, fmt.Errorf("frost: commitment list has %d entries, exceeds max_signers %d", len(commitments), s.kp.MaxSigners)
	}
	s.mu.Lock()
	n, ok := s.nonces[sessionToken]
	if !ok || n == nil || n.consumed {
		s.mu.Unlock()
		return SignatureShare{}, errors.New("frost: unknown or already-consumed signing nonce")
	}
	// Verify signer's own commitment bytes match before consuming the nonce.
	matchedSelf := false
	for _, c := range commitments {
		if c.ID == s.kp.ID {
			if c.Hiding != n.hidingPub || c.Binding != n.bindingPub {
				s.mu.Unlock()
				return SignatureShare{}, errors.New("frost: commitment list does not match signer's Round-1 commitment")
			}
			matchedSelf = true
			break
		}
	}
	if !matchedSelf {
		s.mu.Unlock()
		return SignatureShare{}, fmt.Errorf("frost: commitment list omits signer %d", s.kp.ID)
	}
	delete(s.nonces, sessionToken)
	n.consumed = true
	hiding := edwards25519.NewScalar().Set(&n.hiding)
	binding := edwards25519.NewScalar().Set(&n.binding)
	hidingPt := n.hidingPt
	bindingPt := n.bindingPt
	committedCtr := n.committedCtr
	n.zero()
	s.mu.Unlock()

	defer zeroScalar(hiding)
	defer zeroScalar(binding)

	parsed := make([]parsedCommitment, len(commitments))
	for i, c := range commitments {
		if c.ID == 0 || (s.kp.MaxSigners > 0 && int(c.ID) > s.kp.MaxSigners) {
			return SignatureShare{}, fmt.Errorf("frost: commitment identifier %d out of range", c.ID)
		}
		if c.ID == s.kp.ID {
			parsed[i] = parsedCommitment{
				id:      c.ID,
				idBytes: c.ID.bytes(),
				hiding:  hidingPt,
				binding: bindingPt,
				raw:     c,
			}
			continue
		}
		hp, err := decodePrimeOrderPoint(c.Hiding[:])
		if err != nil {
			return SignatureShare{}, fmt.Errorf("frost: invalid hiding commitment from %d: %w", c.ID, err)
		}
		bp, err := decodePrimeOrderPoint(c.Binding[:])
		if err != nil {
			return SignatureShare{}, fmt.Errorf("frost: invalid binding commitment from %d: %w", c.ID, err)
		}
		parsed[i] = parsedCommitment{
			id:      c.ID,
			idBytes: c.ID.bytes(),
			hiding:  hp,
			binding: bp,
			raw:     c,
		}
	}
	parsed, encodedList, err := sortValidatedCommitments(parsed, s.kp.MinSigners)
	if err != nil {
		return SignatureShare{}, err
	}
	selfIdx := -1
	for i := range parsed {
		if parsed[i].id == s.kp.ID {
			selfIdx = i
			break
		}
	}
	if selfIdx < 0 {
		return SignatureShare{}, fmt.Errorf("frost: commitment list omits signer %d", s.kp.ID)
	}

	rhos, rb, err := computeBindingFactorsAndR(s.kp.GroupKey, parsed, encodedList, msg)
	if err != nil {
		return SignatureShare{}, err
	}
	c := computeChallenge(rb, s.kp.GroupKey, msg)
	lambda, err := lagrangeCoeff(s.kp.ID, parsed)
	if err != nil {
		return SignatureShare{}, err
	}

	// Mandatory DDRop gate: strictly advance external on-die hardware counter
	// BEFORE computing or returning the Round-2 share z_i.
	if err := s.counter.AdvanceTo(committedCtr); err != nil {
		return SignatureShare{}, err
	}

	lc := edwards25519.NewScalar().Multiply(lambda, c)
	z := edwards25519.NewScalar().MultiplyAdd(rhos[selfIdx], binding, hiding)
	z.MultiplyAdd(lc, &s.kp.secretShare, z)
	defer zeroScalar(lc)
	defer zeroScalar(z)

	return SignatureShare{ID: s.kp.ID, Share: scalarBytes(z)}, nil
}

// VerifySignatureShare verifies a single participant's Round-2 share against
// its Feldman VSS verifying share Y_i (identifiable abort).
func VerifySignatureShare(pub *PublicKeyPackage, commitments []SigningCommitments, msg []byte, share SignatureShare) error {
	if pub == nil {
		return errors.New("frost: nil public key package")
	}
	if _, err := decodePrimeOrderPoint(pub.GroupKey[:]); err != nil {
		return errors.New("frost: invalid group public key")
	}
	parsed, encodedList, err := validateAndSortCommitments(commitments, pub.MinSigners, pub.MaxSigners)
	if err != nil {
		return err
	}
	rhos, rb, err := computeBindingFactorsAndR(pub.GroupKey, parsed, encodedList, msg)
	if err != nil {
		return err
	}
	c := computeChallenge(rb, pub.GroupKey, msg)
	return verifySharePrepared(pub, parsed, rhos, c, share, nil)
}

func verifySharePrepared(pub *PublicKeyPackage, parsed []parsedCommitment, rhos []*edwards25519.Scalar, c *edwards25519.Scalar, share SignatureShare, cachedY map[Identifier]*edwards25519.Point) error {
	idx := -1
	for i := range parsed {
		if parsed[i].id == share.ID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return &ShareVerificationError{Culprit: share.ID, Reason: "participant not in commitment list"}
	}
	var yi *edwards25519.Point
	if cached, ok := cachedY[share.ID]; ok {
		yi = cached
	} else {
		yiBytes, ok := pub.VerifyingShares[share.ID]
		if !ok {
			return &ShareVerificationError{Culprit: share.ID, Reason: "unknown verifying share"}
		}
		var err error
		yi, err = decodePrimeOrderPoint(yiBytes[:])
		if err != nil {
			return &ShareVerificationError{Culprit: share.ID, Reason: "invalid verifying share"}
		}
	}
	zi, err := edwards25519.NewScalar().SetCanonicalBytes(share.Share[:])
	if err != nil {
		return &ShareVerificationError{Culprit: share.ID, Reason: err.Error()}
	}
	lambda, err := lagrangeCoeff(share.ID, parsed)
	if err != nil {
		return &ShareVerificationError{Culprit: share.ID, Reason: err.Error()}
	}
	lc := edwards25519.NewScalar().Multiply(lambda, c)
	// z_i, rho_i, lambda_i*c, D_i, E_i, and Y_i are all public values.
	lhs := edwards25519.NewIdentityPoint().ScalarBaseMult(zi)
	rhs := edwards25519.NewIdentityPoint().VarTimeMultiScalarMult(
		[]*edwards25519.Scalar{rhos[idx], lc},
		[]*edwards25519.Point{parsed[idx].binding, yi},
	)
	rhs.Add(parsed[idx].hiding, rhs)
	if lhs.Equal(rhs) != 1 {
		return &ShareVerificationError{Culprit: share.ID, Reason: "VSS share equation mismatch"}
	}
	return nil
}

// Aggregate combines verified signature shares into a standard 64-byte RFC 8032
// Ed25519 signature. On any invalid share it returns *ShareVerificationError.
func Aggregate(pub *PublicKeyPackage, commitments []SigningCommitments, msg []byte, shares []SignatureShare) ([]byte, error) {
	if pub == nil {
		return nil, errors.New("frost: nil public key package")
	}
	if _, err := decodePrimeOrderPoint(pub.GroupKey[:]); err != nil {
		return nil, errors.New("frost: invalid group public key")
	}
	parsed, encodedList, err := validateAndSortCommitments(commitments, pub.MinSigners, pub.MaxSigners)
	if err != nil {
		return nil, err
	}
	rhos, rb, err := computeBindingFactorsAndR(pub.GroupKey, parsed, encodedList, msg)
	if err != nil {
		return nil, err
	}
	c := computeChallenge(rb, pub.GroupKey, msg)
	return aggregatePrepared(pub, parsed, rhos, rb, c, msg, shares, nil)
}

func aggregatePrepared(pub *PublicKeyPackage, parsed []parsedCommitment, rhos []*edwards25519.Scalar, rb [32]byte, c *edwards25519.Scalar, msg []byte, shares []SignatureShare, cachedY map[Identifier]*edwards25519.Point) ([]byte, error) {
	if len(shares) != len(parsed) {
		return nil, fmt.Errorf("frost: got %d signature shares for %d commitments", len(shares), len(parsed))
	}
	seen := make(map[Identifier]bool, len(shares))
	zSum := edwards25519.NewScalar()
	for _, sh := range shares {
		if seen[sh.ID] {
			return nil, fmt.Errorf("frost: duplicate signature share from %d", sh.ID)
		}
		seen[sh.ID] = true
		zi, err := edwards25519.NewScalar().SetCanonicalBytes(sh.Share[:])
		if err != nil {
			return nil, &ShareVerificationError{Culprit: sh.ID, Reason: err.Error()}
		}
		zSum.Add(zSum, zi)
	}
	// Verify every commitment participant supplied a share.
	for _, pc := range parsed {
		if !seen[pc.id] {
			return nil, fmt.Errorf("frost: missing signature share from %d", pc.id)
		}
	}
	zb := scalarBytes(zSum)
	sig := make([]byte, ed25519.SignatureSize)
	copy(sig[:32], rb[:])
	copy(sig[32:], zb[:])
	if ed25519.Verify(pub.GroupKey[:], msg, sig) {
		if rb == [32]byte{} {
			return nil, errors.New("frost: degenerate zero R")
		}
		return sig, nil
	}
	// Optimistic aggregate failed: pinpoint exact culprit(s) via Feldman VSS.
	for _, sh := range shares {
		if err := verifySharePrepared(pub, parsed, rhos, c, sh, cachedY); err != nil {
			return nil, err
		}
	}
	return nil, errors.New("frost: aggregated signature failed ed25519 verification")
}
