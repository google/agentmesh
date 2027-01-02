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

package frost

import (
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/edwards25519"
	"github.com/eclipse-biscuit/biscuit-go/v2"
)

func TestEdwards25519MatchesStdlibEd25519(t *testing.T) {
	// Cross-check scalarBaseMult and point encoding against crypto/ed25519.NewKeyFromSeed.
	for range 16 {
		var seed [32]byte
		if _, err := rand.Read(seed[:]); err != nil {
			t.Fatal(err)
		}
		priv := ed25519.NewKeyFromSeed(seed[:])
		wantPub := priv.Public().(ed25519.PublicKey)

		h := sha512.Sum512(seed[:])
		h[0] &= 248
		h[31] &= 127
		h[31] |= 64
		var wide [64]byte
		copy(wide[:32], h[:32])
		s, err := edwards25519.NewScalar().SetUniformBytes(wide[:])
		if err != nil {
			t.Fatal(err)
		}
		p := edwards25519.NewIdentityPoint().ScalarBaseMult(s)
		got := pointBytes(p)
		if !bytes.Equal(got[:], wantPub) {
			t.Fatalf("scalarBaseMult mismatch:\ngot  %x\nwant %x", got, wantPub)
		}
		p2 := edwards25519.NewIdentityPoint().ScalarMult(s, edwards25519.NewGeneratorPoint())
		if p.Equal(p2) != 1 {
			t.Fatal("ScalarMult(s, B) != ScalarBaseMult(s)")
		}
		dec, err := decodeCanonicalPoint(got[:])
		if err != nil || dec.Equal(p) != 1 {
			t.Fatalf("decodeCanonicalPoint round-trip failed: err=%v", err)
		}
	}

	// Reject non-canonical y >= p (2^255 - 19).
	nonCanon := bytes.Repeat([]byte{0xff}, 32)
	nonCanon[0] = 0xed
	nonCanon[31] = 0x7f
	if _, err := decodeCanonicalPoint(nonCanon); err == nil {
		t.Fatal("expected decodeCanonicalPoint to reject y == p")
	}
	// Reject non-canonical negative zero x (y = 1, sign = 1).
	negZero := make([]byte, 32)
	negZero[0] = 1
	negZero[31] = 0x80
	if _, err := decodeCanonicalPoint(negZero); err == nil {
		t.Fatal("expected decodeCanonicalPoint to reject negative zero x")
	}
	// Reject non-canonical scalar >= l.
	lBytes := []byte{
		0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
		0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
	}
	if _, err := edwards25519.NewScalar().SetCanonicalBytes(lBytes); err == nil {
		t.Fatal("expected SetCanonicalBytes to reject scalar == l")
	}
	// Scalar invert round-trip.
	a, err := randomNonZeroScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	inv, ok := invertNonZeroScalar(a)
	if !ok {
		t.Fatal("invertNonZeroScalar failed on non-zero scalar")
	}
	prod := edwards25519.NewScalar().Multiply(a, inv)
	if scalarBytes(prod) != scalarBytes(scalarOne) {
		t.Fatalf("a * a^-1 != 1: %x", scalarBytes(prod))
	}
	// Small-order points detected.
	idPt, err := decodeCanonicalPoint(append([]byte{1}, make([]byte, 31)...))
	if err != nil {
		t.Fatal(err)
	}
	if !isSmallOrder(idPt) {
		t.Fatal("identity must be reported as small-order")
	}
}

func TestValidateMixedFaultQuorum(t *testing.T) {
	if err := ValidateMixedFaultQuorum(6, 4, 1, 1); err != nil {
		t.Fatalf("n=6,t=4,f=1,w=1 should pass: %v", err)
	}
	if err := ValidateMixedFaultQuorum(12, 8, 3, 1); err != nil {
		t.Fatalf("n=12,t=8,f=3,w=1 should pass: %v", err)
	}
	if err := ValidateMixedFaultQuorum(5, 3, 1, 1); err == nil {
		t.Fatal("naive n=3f+w+1, t=2f+1 must fail mixed-fault BFT quorum bound")
	}
}

type faultParticipant struct {
	inner       *Signer
	wiped       bool
	corrupt     bool
	silent      bool
	waitCommit  <-chan struct{}
	onSignStart func()
}

func (f *faultParticipant) ID() Identifier { return f.inner.ID() }

func (f *faultParticipant) Commit(ctx context.Context) (SigningCommitments, [16]byte, error) {
	if f.waitCommit != nil {
		select {
		case <-f.waitCommit:
		case <-ctx.Done():
			return SigningCommitments{}, [16]byte{}, ctx.Err()
		}
	}
	if f.wiped {
		return SigningCommitments{}, [16]byte{}, errors.New("replica wiped (SIGKILL)")
	}
	if f.silent {
		<-ctx.Done()
		return SigningCommitments{}, [16]byte{}, ctx.Err()
	}
	return f.inner.Commit(rand.Reader)
}

func (f *faultParticipant) Sign(ctx context.Context, tok [16]byte, comms []SigningCommitments, msg []byte) (SignatureShare, error) {
	if f.onSignStart != nil {
		f.onSignStart()
	}
	if f.wiped {
		return SignatureShare{}, errors.New("replica wiped (SIGKILL)")
	}
	if f.silent {
		<-ctx.Done()
		return SignatureShare{}, ctx.Err()
	}
	sh, err := f.inner.Sign(tok, comms, msg)
	if err != nil {
		return sh, err
	}
	if f.corrupt {
		sh.Share[0] ^= 0xff
	}
	return sh, nil
}

func TestROASTMixedFaultByzantineAndWipeAndBiscuitInterop(t *testing.T) {
	kps, pub, err := TrustedDealerKeygen(4, 6, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parts := make([]Participant, 0, 6)
	faults := make(map[Identifier]*faultParticipant, 6)
	for i := Identifier(1); i <= 6; i++ {
		s, err := NewSigner(kps[i], &SimulatedHWCounter{})
		if err != nil {
			t.Fatal(err)
		}
		fp := &faultParticipant{inner: s}
		faults[i] = fp
		parts = append(parts, fp)
	}
	// Inject simultaneous f=1 Byzantine (corrupt share on #1) and w=1 wiped (#6).
	// Gate one honest participant (#5) until #1 enters Session 0 Sign() so the
	// corrupt share is deterministically exercised rather than raced out by {2,3,4,5}.
	corruptSigned := make(chan struct{})
	var closeOnce sync.Once
	faults[1].corrupt = true
	faults[1].onSignStart = func() { closeOnce.Do(func() { close(corruptSigned) }) }
	faults[5].waitCommit = corruptSigned
	faults[6].wiped = true

	coord, err := NewCoordinator(pub, parts)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("agentmesh:frost:mixed-fault-quorum")
	sig, err := coord.SignContext(context.Background(), msg)
	if err != nil {
		t.Fatalf("ROAST SignContext failed under f=1 Byzantine + w=1 wipe: %v", err)
	}
	if !ed25519.Verify(pub.GroupPublicKey(), msg, sig) {
		t.Fatal("ROAST signature failed stdlib ed25519.Verify")
	}
	if culprits := coord.Culprits(); !slices.Equal(culprits, []Identifier{1}) {
		t.Fatalf("expected culprit [1], got %v", culprits)
	}

	// Verify crypto.Signer rejects pre-hashed digests.
	if _, err := coord.Sign(rand.Reader, make([]byte, 64), stdcrypto.SHA512); err == nil {
		t.Fatal("expected PureEd25519 signer to reject SHA-512 pre-hash")
	}

	// Mint a real Biscuit with opaque ROAST crypto.Signer + WithRootKeyID and verify via AuthorizerFrom.
	const tier0ID uint32 = 0x0000_1001
	builder := biscuit.NewBuilderWithSigner(coord, biscuit.WithRootKeyID(tier0ID))
	if err := builder.AddAuthorityFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: "role",
		IDs:  []biscuit.Term{biscuit.String("mesh:role:router")},
	}}); err != nil {
		t.Fatal(err)
	}
	tok, err := builder.Build()
	if err != nil {
		t.Fatalf("biscuit Build with ROAST signer: %v", err)
	}
	raw, err := tok.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := biscuit.Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.RootKeyID() == nil || *parsed.RootKeyID() != tier0ID {
		t.Fatalf("unexpected RootKeyID: %v", parsed.RootKeyID())
	}
	auth, err := parsed.AuthorizerFrom(pub.GroupPublicKey())
	if err != nil {
		t.Fatalf("AuthorizerFrom failed on ROAST-signed biscuit: %v", err)
	}
	auth.AddPolicy(biscuit.Policy{Kind: biscuit.PolicyKindAllow, Queries: []biscuit.Rule{{Body: []biscuit.Predicate{{Name: "role", IDs: []biscuit.Term{biscuit.String("mesh:role:router")}}}}}})
	if err := auth.Authorize(); err != nil {
		t.Fatalf("Authorize failed: %v", err)
	}

	// Also verify silent (non-returning) f=1 stall + w=1 wipe completes without deadlock.
	faults2 := make(map[Identifier]*faultParticipant, 6)
	parts2 := make([]Participant, 0, 6)
	for i := Identifier(1); i <= 6; i++ {
		s, err := NewSigner(kps[i], &SimulatedHWCounter{})
		if err != nil {
			t.Fatal(err)
		}
		fp := &faultParticipant{inner: s}
		faults2[i] = fp
		parts2 = append(parts2, fp)
	}
	faults2[2].silent = true
	faults2[6].wiped = true
	coord2, err := NewCoordinator(pub, parts2)
	if err != nil {
		t.Fatal(err)
	}
	sig2, err := coord2.SignContext(context.Background(), msg)
	if err != nil {
		t.Fatalf("ROAST failed under f=1 silent + w=1 wipe: %v", err)
	}
	if !ed25519.Verify(pub.GroupPublicKey(), msg, sig2) {
		t.Fatal("sig2 failed ed25519.Verify")
	}

	// Fewer than t shares cannot forge a signature.
	if _, err := Aggregate(pub, nil, msg, nil); err == nil {
		t.Fatal("expected Aggregate to reject < t shares")
	}
}

func TestDDRopMonotonicCounterBlocksNonceReplay(t *testing.T) {
	kps, _, err := TrustedDealerKeygen(2, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hwCtr1 := &SimulatedHWCounter{}
	s1, err := NewSigner(kps[1], hwCtr1)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := NewSigner(kps[2], &SimulatedHWCounter{})
	if err != nil {
		t.Fatal(err)
	}
	c1, tok1, err := s1.Commit(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c2, _, err := s2.Commit(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Snapshot s1's DDR5 RAM nonce entry BEFORE Round 2.
	s1.mu.Lock()
	saved := *s1.nonces[tok1]
	s1.mu.Unlock()

	comms := []SigningCommitments{c1, c2}
	if _, err := s1.Sign(tok1, comms, []byte("message-1")); err != nil {
		t.Fatalf("first Sign failed: %v", err)
	}
	if hwCtr1.Read() != 1 {
		t.Fatalf("expected hwCtr1 == 1, got %d", hwCtr1.Read())
	}

	// Simulate active DDRop write-drop: roll s1's RAM nonce map back to pre-Round-2
	// state (consumed=false) while keeping on-die hwCtr1 at 1.
	restored := saved
	s1.mu.Lock()
	s1.nonces[tok1] = &restored
	s1.mu.Unlock()

	if _, err := s1.Sign(tok1, comms, []byte("message-2-fork")); !errors.Is(err, ErrMonotonicCounterViolation) {
		t.Fatalf("DDRop nonce replay MUST fail with ErrMonotonicCounterViolation, got %v", err)
	}
}

type hungParticipant struct {
	id      Identifier
	release <-chan struct{}
}

func (h hungParticipant) ID() Identifier { return h.id }
func (h hungParticipant) Commit(context.Context) (SigningCommitments, [16]byte, error) {
	<-h.release
	return SigningCommitments{}, [16]byte{}, errors.New("released")
}
func (h hungParticipant) Sign(context.Context, [16]byte, []SigningCommitments, []byte) (SignatureShare, error) {
	<-h.release
	return SignatureShare{}, errors.New("released")
}

func TestFROSTBoundaryAndConcurrencyRegressions(t *testing.T) {
	// Integer overflow, t > n, t < 2 rejected.
	for _, tc := range [][4]int{
		{1, 0, 1 << 62, 0},
		{6, 100, 1, 1},
		{1, 1, 0, 0},
		{6, 4, 2, 0},
	} {
		if err := ValidateMixedFaultQuorum(tc[0], tc[1], tc[2], tc[3]); err == nil {
			t.Fatalf("ValidateMixedFaultQuorum(%v) expected error", tc)
		}
	}

	// hung Byzantine participant ignoring ctx cancellation must NOT block
	// saveUnused() or deadlock subsequent SignContext calls.
	kps, pub, err := TrustedDealerKeygen(2, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	s1, err := NewSigner(kps[1], &SimulatedHWCounter{})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := NewSigner(kps[2], &SimulatedHWCounter{})
	if err != nil {
		t.Fatal(err)
	}
	coord, err := NewCoordinator(pub, []Participant{
		LocalParticipant{Signer: s1},
		LocalParticipant{Signer: s2},
		hungParticipant{id: 3, release: release},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		sig, err := coord.SignContext(ctx, []byte{byte(i), 0x42})
		cancel()
		if err != nil {
			t.Fatalf("SignContext[%d] with hung ctx-ignoring peer failed: %v", i, err)
		}
		if !ed25519.Verify(pub.GroupPublicKey(), []byte{byte(i), 0x42}, sig) {
			t.Fatalf("SignContext[%d] signature invalid", i)
		}
	}

	// VerifyKeyPackage rejects zero secret & identity commitment; Sign rejects > maxSigners.
	idBytes := pointBytes(identityPoint)
	badKP := &KeyPackage{ID: 1, MinSigners: 2, MaxSigners: 3, GroupKey: idBytes, Commitments: [][32]byte{idBytes, idBytes}}
	if err := VerifyKeyPackage(badKP); err == nil {
		t.Fatal("VerifyKeyPackage accepted zero secret / identity commitment")
	}
	_, tok, err := s1.Commit(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tooMany := make([]SigningCommitments, 4)
	if _, err := s1.Sign(tok, tooMany, []byte("m")); err == nil {
		t.Fatal("Signer.Sign accepted len(commitments) > maxSigners")
	}

	// isTorsionFree rejects mixed-order point B + T (order 2 torsion).
	var order2 [32]byte // (0, -1): y = p - 1 = 0xec, 0xff...0xff, 0x7f
	order2[0] = 0xec
	for i := 1; i < 31; i++ {
		order2[i] = 0xff
	}
	order2[31] = 0x7f
	tPt, err := decodeCanonicalPoint(order2[:])
	if err != nil {
		t.Fatalf("decodeCanonicalPoint(order2): %v", err)
	}
	if !isSmallOrder(tPt) {
		t.Fatal("expected order-2 point to be small-order")
	}
	mixed := edwards25519.NewIdentityPoint().Add(edwards25519.NewGeneratorPoint(), tPt)
	if isSmallOrder(mixed) || isTorsionFree(mixed) {
		t.Fatal("expected mixed-order B+T to be non-small-order and NOT torsion-free")
	}
	if !isTorsionFree(edwards25519.NewGeneratorPoint()) {
		t.Fatal("expected basepoint B to be torsion-free")
	}

	// counter at math.MaxUint64 returns overflow error instead of wrapping.
	maxCtr := &SimulatedHWCounter{val: math.MaxUint64}
	sMax, err := NewSigner(kps[1], maxCtr)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sMax.Commit(rand.Reader); err == nil {
		t.Fatal("Commit at math.MaxUint64 must fail")
	}

	// typed-nil MonotonicCounter and LocalParticipant{Signer: nil} rejected.
	var nilCtr *SimulatedHWCounter
	if _, err := NewSigner(kps[1], nilCtr); err == nil {
		t.Fatal("NewSigner accepted typed-nil MonotonicCounter")
	}
	if _, err := NewCoordinator(pub, []Participant{LocalParticipant{Signer: nil}, LocalParticipant{Signer: s2}}); err == nil {
		t.Fatal("NewCoordinator accepted LocalParticipant with nil Signer")
	}
}

type countingHungParticipant struct {
	id      Identifier
	release chan struct{}
	calls   atomic.Int32
}

func (h *countingHungParticipant) ID() Identifier { return h.id }
func (h *countingHungParticipant) Commit(context.Context) (SigningCommitments, [16]byte, error) {
	h.calls.Add(1)
	<-h.release
	return SigningCommitments{}, [16]byte{}, errors.New("released")
}
func (h *countingHungParticipant) Sign(context.Context, [16]byte, []SigningCommitments, []byte) (SignatureShare, error) {
	return SignatureShare{}, errors.New("unreachable")
}

func TestFROSTRound2ShareAndSessionRegressions(t *testing.T) {
	kps, pub, err := TrustedDealerKeygen(2, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// MaxSigners == 0 rejected in VerifyKeyPackage and NewCoordinator.
	badKP := *kps[1]
	badKP.MaxSigners = 0
	if err := VerifyKeyPackage(&badKP); err == nil {
		t.Fatal("VerifyKeyPackage accepted MaxSigners == 0")
	}
	badPub := pub.Clone()
	badPub.MaxSigners = 0
	s1, err := NewSigner(kps[1], &SimulatedHWCounter{})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := NewSigner(kps[2], &SimulatedHWCounter{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCoordinator(badPub, []Participant{LocalParticipant{Signer: s1}, LocalParticipant{Signer: s2}}); err == nil {
		t.Fatal("NewCoordinator accepted MaxSigners == 0")
	}
	// VerifySignatureShare rejects non-torsion-free verifying share when cachedY == nil.
	c1, tok1, err := s1.Commit(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c2, _, err := s2.Commit(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	comms := []SigningCommitments{c1, c2}
	sh1, err := s1.Sign(tok1, comms, []byte("msg"))
	if err != nil {
		t.Fatal(err)
	}
	order2Bytes := [32]byte{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}
	order2, err := decodeCanonicalPoint(order2Bytes[:])
	if err != nil {
		t.Fatal(err)
	}
	y1Bytes := pub.VerifyingShares[1]
	y1, err := decodeCanonicalPoint(y1Bytes[:])
	if err != nil {
		t.Fatal(err)
	}
	badY := edwards25519.NewIdentityPoint().Add(y1, order2)
	torsionPub := pub.Clone()
	torsionPub.VerifyingShares[1] = pointBytes(badY)
	if err := VerifySignatureShare(torsionPub, comms, []byte("msg"), sh1); err == nil {
		t.Fatal("VerifySignatureShare accepted non-torsion-free verifying share")
	}
	// hung participant ignoring runCtx spawns at most 1 goroutine across calls,
	// and PublicKeyPackage() returns a deep copy.
	hung := &countingHungParticipant{id: 3, release: make(chan struct{})}
	defer close(hung.release)
	coord, err := NewCoordinator(pub, []Participant{LocalParticipant{Signer: s1}, LocalParticipant{Signer: s2}, hung})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		sig, err := coord.SignContext(context.Background(), []byte{byte(i)})
		if err != nil {
			t.Fatalf("SignContext[%d]: %v", i, err)
		}
		if !ed25519.Verify(pub.GroupPublicKey(), []byte{byte(i)}, sig) {
			t.Fatalf("SignContext[%d]: invalid signature", i)
		}
	}
	if got := hung.calls.Load(); got != 1 {
		t.Fatalf("hung participant Commit called %d times across 5 SignContext calls, want 1", got)
	}
	cloned := coord.PublicKeyPackage()
	cloned.VerifyingShares[1] = [32]byte{}
	if coord.PublicKeyPackage().VerifyingShares[1] == ([32]byte{}) {
		t.Fatal("PublicKeyPackage returned aliased VerifyingShares map")
	}
}

func TestSignerCommitPendingPoolEvictionAdvancesCounter(t *testing.T) {
	kps, _, err := TrustedDealerKeygen(2, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctr := &SimulatedHWCounter{}
	s, err := NewSigner(kps[1], ctr)
	if err != nil {
		t.Fatal(err)
	}
	var firstTok [16]byte
	var firstComm SigningCommitments
	for i := range maxPendingNonces {
		comm, tok, err := s.Commit(rand.Reader)
		if err != nil {
			t.Fatalf("Commit[%d]: %v", i, err)
		}
		if i == 0 {
			firstTok = tok
			firstComm = comm
		}
	}
	if ctr.Read() != 0 {
		t.Fatalf("counter before overflow = %d, want 0", ctr.Read())
	}
	// One more Commit beyond maxPendingNonces must evict oldest pending entries
	// and advance the monotonic counter past them instead of wedging.
	if _, _, err := s.Commit(rand.Reader); err != nil {
		t.Fatalf("Commit past maxPendingNonces failed: %v", err)
	}
	if ctr.Read() == 0 {
		t.Fatal("expected monotonic counter to advance past evicted pending nonces")
	}
	// Evicted ticket can no longer sign.
	if _, err := s.Sign(firstTok, []SigningCommitments{firstComm, {ID: 2, Hiding: firstComm.Hiding, Binding: firstComm.Binding}}, []byte("msg")); err == nil {
		t.Fatal("expected evicted session token to be rejected")
	}
}

func BenchmarkROASTTier1_2of3(b *testing.B) {
	kps, pub, err := TrustedDealerKeygen(2, 3, rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	parts := make([]Participant, 0, 3)
	for i := Identifier(1); i <= 3; i++ {
		s, err := NewSigner(kps[i], &SimulatedHWCounter{})
		if err != nil {
			b.Fatal(err)
		}
		parts = append(parts, LocalParticipant{Signer: s})
	}
	coord, err := NewCoordinator(pub, parts)
	if err != nil {
		b.Fatal(err)
	}
	msg := []byte("agentmesh:bench:tier1-2of3-biscuit-authority-block")
	// Warm up cached Round-1 commitments.
	if _, err := coord.SignContext(context.Background(), msg); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		if _, err := coord.SignContext(context.Background(), msg); err != nil {
			b.Fatal(err)
		}
	}
}
