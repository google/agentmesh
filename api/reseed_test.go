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

package api

import (
	"bytes"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func mustTestPeerID(t *testing.T) peer.ID {
	t.Helper()
	_, pub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := peer.IDFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

func TestRestoreReseedResponseSignAndVerify(t *testing.T) {
	pidA := mustTestPeerID(t)
	pidB := mustTestPeerID(t)
	nonceA := bytes.Repeat([]byte{0x11}, 32)
	nonceB := bytes.Repeat([]byte{0x22}, 32)
	entropy := bytes.Repeat([]byte{0x33}, 32)

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tier0Ed, err := EncodeRootKeyID(RootKeyClassTier0BFTRoot, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	tier0P256, err := EncodeRootKeyID(RootKeyClassTier0BFTRoot, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	tier1ID, err := EncodeRootKeyID(RootKeyClassTier1WorkloadCell, 1, 3)
	if err != nil {
		t.Fatal(err)
	}

	trustedTier0 := map[uint32]stdcrypto.PublicKey{
		tier0Ed:   edPub,
		tier0P256: &p256Priv.PublicKey,
	}

	for _, tc := range []struct {
		name   string
		kid    uint32
		signer stdcrypto.Signer
		legacy []ed25519.PublicKey
		tier0  map[uint32]stdcrypto.PublicKey
	}{
		{"tier0-ed25519", tier0Ed, edPriv, nil, trustedTier0},
		{"tier0-p256", tier0P256, p256Priv, nil, trustedTier0},
		{"legacy-ed25519", 0, edPriv, []ed25519.PublicKey{edPub}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &RestoreReseedResponse{
				QuorumEntropy:  append([]byte(nil), entropy...),
				QuorumMinEpoch: 4,
				CloneDetected:  true,
			}
			if err := SignRestoreReseedResponse(resp, nonceA, pidA.String(), tc.kid, tc.signer); err != nil {
				t.Fatalf("SignRestoreReseedResponse: %v", err)
			}
			if err := VerifyRestoreReseedResponse(resp, nonceA, pidA.String(), tc.legacy, tc.tier0); err != nil {
				t.Fatalf("VerifyRestoreReseedResponse: %v", err)
			}
			if err := VerifyRestoreReseedResponse(resp, nonceB, pidA.String(), tc.legacy, tc.tier0); err == nil {
				t.Fatal("accepted cross-clone nonce swap")
			}
			if err := VerifyRestoreReseedResponse(resp, nonceA, pidB.String(), tc.legacy, tc.tier0); err == nil {
				t.Fatal("accepted cross-peer swap")
			}
			tampered := &RestoreReseedResponse{
				QuorumEntropy:   resp.QuorumEntropy,
				QuorumMinEpoch:  resp.QuorumMinEpoch,
				CloneDetected:   false,
				SigningKeyId:    resp.SigningKeyId,
				QuorumSignature: resp.QuorumSignature,
			}
			if err := VerifyRestoreReseedResponse(tampered, nonceA, pidA.String(), tc.legacy, tc.tier0); err == nil {
				t.Fatal("accepted tampered clone_detected")
			}
		})
	}

	// Tier-1 signing key ID rejected, zero entropy/nonce/epoch rejected, unknown field rejected.
	resp := &RestoreReseedResponse{QuorumEntropy: entropy, QuorumMinEpoch: 1}
	if err := SignRestoreReseedResponse(resp, nonceA, pidA.String(), tier1ID, edPriv); err == nil {
		t.Fatal("SignRestoreReseedResponse accepted Tier-1 key ID")
	}
	if err := SignRestoreReseedResponse(resp, make([]byte, 32), pidA.String(), 0, edPriv); err == nil {
		t.Fatal("accepted all-zero nonce")
	}
	if err := SignRestoreReseedResponse(&RestoreReseedResponse{QuorumEntropy: make([]byte, 32), QuorumMinEpoch: 1}, nonceA, pidA.String(), 0, edPriv); err == nil {
		t.Fatal("accepted all-zero quorum_entropy")
	}
	if err := SignRestoreReseedResponse(&RestoreReseedResponse{QuorumEntropy: entropy, QuorumMinEpoch: 0}, nonceA, pidA.String(), 0, edPriv); err == nil {
		t.Fatal("accepted quorum_min_epoch == 0")
	}
	var typedNilSigner *ecdsa.PrivateKey
	if err := SignRestoreReseedResponse(resp, nonceA, pidA.String(), tier0P256, typedNilSigner); err == nil {
		t.Fatal("accepted typed-nil signer")
	}
	if err := SignRestoreReseedResponse(resp, nonceA, pidA.String(), tier0Ed, edPriv); err != nil {
		t.Fatal(err)
	}
	resp.ProtoReflect().SetUnknown([]byte{0xf8, 0x03, 0x01})
	if err := VerifyRestoreReseedResponse(resp, nonceA, pidA.String(), nil, trustedTier0); err == nil {
		t.Fatal("accepted response with unknown protobuf field")
	}
	// Unverified non-nil Roughtime and untagged responses under Tier-0 pinning must fail closed.
	rtResp := &RestoreReseedResponse{QuorumEntropy: entropy, QuorumMinEpoch: 1, Roughtime: &RoughtimeAnchor{}}
	if err := SignRestoreReseedResponse(rtResp, nonceA, pidA.String(), tier0Ed, edPriv); err == nil {
		t.Fatal("accepted response with unverified Roughtime anchor")
	}
	legResp := &RestoreReseedResponse{QuorumEntropy: entropy, QuorumMinEpoch: 1}
	if err := SignRestoreReseedResponse(legResp, nonceA, pidA.String(), 0, edPriv); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRestoreReseedResponse(legResp, nonceA, pidA.String(), []ed25519.PublicKey{edPub}, trustedTier0); err == nil {
		t.Fatal("accepted untagged response when Tier-0 keys are pinned")
	}
}

func TestPeerReseedSessionCommitReveal(t *testing.T) {
	pid := mustTestPeerID(t)
	nonce := bytes.Repeat([]byte{0x44}, 32)
	r1 := bytes.Repeat([]byte{0x01}, 32)
	r2 := bytes.Repeat([]byte{0x02}, 32)
	r3 := bytes.Repeat([]byte{0x04}, 32)

	c1, err := ComputePeerReseedCommit("domain-a", "p1", 3, nonce, pid.String(), r1)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := ComputePeerReseedCommit("domain-b", "p2", 3, nonce, pid.String(), r2)
	if err != nil {
		t.Fatal(err)
	}
	c3, err := ComputePeerReseedCommit("domain-c", "p3", 3, nonce, pid.String(), r3)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := NewPeerReseedSession(1, 1, nonce, pid.String()); err == nil {
		t.Fatal("accepted threshold < 2")
	}
	sess, err := NewPeerReseedSession(2, 3, nonce, pid.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.AddCommit("domain-a", "p1", c1); err != nil {
		t.Fatal(err)
	}
	if err := sess.AddCommit("domain-a", "p1", c1); err == nil {
		t.Fatal("accepted duplicate participant")
	}
	if err := sess.AddCommit("DOMAIN-A", "p4", c2); err == nil {
		t.Fatal("accepted duplicate case-folded operator domain")
	}
	if err := sess.AddReveal("p1", r1); err == nil {
		t.Fatal("accepted reveal before threshold commits")
	}
	if err := sess.AddCommit("domain-b", "p2", c2); err != nil {
		t.Fatal(err)
	}
	if err := sess.AddReveal("uncommitted", r3); err == nil {
		t.Fatal("accepted uncommitted reveal")
	}
	if err := sess.AddReveal("p1", r2); err == nil {
		t.Fatal("accepted mismatched reveal")
	}
	if err := sess.AddReveal("p1", r1[:16]); err == nil {
		t.Fatal("accepted short reveal")
	}
	if err := sess.AddReveal("p1", r1); err != nil {
		t.Fatalf("AddReveal(p1): %v", err)
	}
	if err := sess.AddReveal("p1", r1); err == nil {
		t.Fatal("accepted duplicate reveal")
	}
	if err := sess.AddCommit("domain-c", "p3", c3); err == nil {
		t.Fatal("accepted late commit after reveal phase started")
	}
	if _, err := sess.Finalize(); err == nil {
		t.Fatal("finalized before all committed participants revealed")
	}
	if err := sess.AddReveal("p2", r2); err != nil {
		t.Fatalf("AddReveal(p2): %v", err)
	}
	out, err := sess.Finalize()
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	if IsAllZeroBytes(out[:]) {
		t.Fatal("derived all-zero entropy")
	}
	if _, err := sess.Finalize(); err == nil {
		t.Fatal("accepted double finalize")
	}

	// replaying a Round-1 commit from epoch 3 into epoch 4 fails AddReveal.
	sessReplay, _ := NewPeerReseedSession(2, 4, nonce, pid.String())
	_ = sessReplay.AddCommit("domain-a", "p1", c1)
	_ = sessReplay.AddCommit("domain-b", "p2", c2)
	if err := sessReplay.AddReveal("p1", r1); err == nil {
		t.Fatal("accepted cross-session replayed commit/reveal")
	}
	// Abort closes session and rejects subsequent calls.
	sessReplay.Abort()
	if err := sessReplay.AddReveal("p2", r2); err == nil {
		t.Fatal("accepted reveal after Abort")
	}

	// Changing epoch with matching session-bound commits produces different entropy.
	c1e4, _ := ComputePeerReseedCommit("domain-a", "p1", 4, nonce, pid.String(), r1)
	c2e4, _ := ComputePeerReseedCommit("domain-b", "p2", 4, nonce, pid.String(), r2)
	sess2, _ := NewPeerReseedSession(2, 4, nonce, pid.String())
	_ = sess2.AddCommit("domain-a", "p1", c1e4)
	_ = sess2.AddCommit("domain-b", "p2", c2e4)
	_ = sess2.AddReveal("p1", r1)
	_ = sess2.AddReveal("p2", r2)
	out2, err := sess2.Finalize()
	if err != nil || out2 == out {
		t.Fatalf("expected distinct entropy across epochs: err=%v same=%v", err, out2 == out)
	}

	// All-zero XOR rejected.
	c2Dup, _ := ComputePeerReseedCommit("domain-b", "p2", 3, nonce, pid.String(), r1)
	sessZero, _ := NewPeerReseedSession(2, 3, nonce, pid.String())
	_ = sessZero.AddCommit("domain-a", "p1", c1)
	_ = sessZero.AddCommit("domain-b", "p2", c2Dup)
	_ = sessZero.AddReveal("p1", r1)
	_ = sessZero.AddReveal("p2", r1)
	if _, err := sessZero.Finalize(); err == nil {
		t.Fatal("accepted all-zero combined XOR reveal")
	}
}
