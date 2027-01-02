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

package revocation

import (
	"bytes"
	stdcrypto "crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestEventExpiry(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	future := now.Add(2 * time.Hour)
	past := now.Add(-time.Hour)

	cases := []struct {
		name  string
		event *api.MeshEvent
		want  time.Time
	}{
		{
			name:  "nil event falls back to BiscuitTokenTTL",
			event: nil,
			want:  now.Add(api.BiscuitTokenTTL),
		},
		{
			name:  "missing expiry falls back to BiscuitTokenTTL",
			event: &api.MeshEvent{},
			want:  now.Add(api.BiscuitTokenTTL),
		},
		{
			name:  "past expiry falls back to BiscuitTokenTTL",
			event: &api.MeshEvent{RevocationExpireTime: timestamppb.New(past)},
			want:  now.Add(api.BiscuitTokenTTL),
		},
		{
			name:  "future expiry honored",
			event: &api.MeshEvent{RevocationExpireTime: timestamppb.New(future)},
			want:  future,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := EventExpiry(tc.event, now); !got.Equal(tc.want) {
				t.Fatalf("EventExpiry() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStoreCheckClaimsNotRevoked(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	revSum := sha256.Sum256([]byte("biscuit-rev-id"))
	revID := revSum[:]
	subjDigest, err := api.SubjectRevocationDigest("https://idp.example", "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	hwHash := sha256.Sum256([]byte("hw-key-1"))
	bannedPeer := testPeerID(t)
	_, tier1Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tier1KeyID, err := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 7)
	if err != nil {
		t.Fatal(err)
	}
	tier1Biscuit, err := biscuit.NewBuilderWithSigner(tier1Priv, biscuit.WithRootKeyID(tier1KeyID)).Build()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		setup      func(*Store)
		claims     *identity.VerifiedBiscuitClaims
		wantErrSub string
	}{
		{
			name:   "clean claims allowed",
			setup:  func(*Store) {},
			claims: &identity.VerifiedBiscuitClaims{RevocationIDs: [][]byte{revID}},
		},
		{
			name: "revoked intermediate key rejected",
			setup: func(s *Store) {
				s.RevokeIntermediateKeyID(tier1KeyID, exp, now)
			},
			claims:     &identity.VerifiedBiscuitClaims{Biscuit: tier1Biscuit},
			wantErrSub: "intermediate issuer key is revoked",
		},
		{
			name: "revoked biscuit rejected",
			setup: func(s *Store) {
				s.RevokeBiscuitID(hex.EncodeToString(revID), exp, now)
			},
			claims:     &identity.VerifiedBiscuitClaims{RevocationIDs: [][]byte{revID}},
			wantErrSub: "biscuit is revoked",
		},
		{
			name: "banned peer rejected",
			setup: func(s *Store) {
				s.BanPeer(bannedPeer.String(), now)
			},
			claims:     &identity.VerifiedBiscuitClaims{ActorNodePeerID: bannedPeer.String()},
			wantErrSub: "is banned",
		},
		{
			name: "revoked subject rejected",
			setup: func(s *Store) {
				s.RevokeSubjectDigest(subjDigest, exp, now)
			},
			claims: &identity.VerifiedBiscuitClaims{
				User:   "alice@example.com",
				Claims: map[string][]string{"iss": {"https://idp.example"}},
			},
			wantErrSub: "subject is revoked",
		},
		{
			name: "revoked hw key rejected",
			setup: func(s *Store) {
				s.RevokeHWKeyHash(hwHash, exp, now)
			},
			claims:     &identity.VerifiedBiscuitClaims{HWKeyHash: hwHash[:]},
			wantErrSub: "hardware key is revoked",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var s Store
			tc.setup(&s)
			err := s.CheckClaimsNotRevoked(tc.claims, now)
			if tc.wantErrSub == "" {
				if err != nil {
					t.Fatalf("CheckClaimsNotRevoked() unexpected err = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Fatalf("CheckClaimsNotRevoked() err = %v, want substring %q", err, tc.wantErrSub)
			}
		})
	}
}

func TestPushGuard(t *testing.T) {
	var g PushGuard
	p := peer.ID("peer-1")

	t.Run("AcquirePushSlot enforces concurrency cap and releases cleanly", func(t *testing.T) {
		var releases []func()
		for i := range PushMaxConcurrentPerPeer {
			rel, ok := g.AcquirePushSlot(p)
			if !ok {
				t.Fatalf("slot %d rejected prematurely", i)
			}
			releases = append(releases, rel)
		}
		if _, ok := g.AcquirePushSlot(p); ok {
			t.Fatal("expected slot above PushMaxConcurrentPerPeer to be rejected")
		}
		releases[0]()
		rel, ok := g.AcquirePushSlot(p)
		if !ok {
			t.Fatal("expected slot to be available after release")
		}
		rel()
		for _, r := range releases[1:] {
			r()
		}
	})

	t.Run("TriggerUnknownKeySync enforces cooldown", func(t *testing.T) {
		base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
		calls := 0
		inc := func() { calls++ }
		g.TriggerUnknownKeySync(base, inc)
		g.TriggerUnknownKeySync(base.Add(time.Second), inc)
		if calls != 1 {
			t.Fatalf("calls within cooldown = %d, want 1", calls)
		}
		g.TriggerUnknownKeySync(base.Add(UnknownKeySyncCooldown), inc)
		if calls != 2 {
			t.Fatalf("calls after cooldown = %d, want 2", calls)
		}
	})

	t.Run("AllowReplay accepts burst then throttles", func(t *testing.T) {
		allowed := 0
		for range 30 {
			if g.AllowReplay(p) {
				allowed++
			}
		}
		if allowed == 0 || allowed == 30 {
			t.Fatalf("AllowReplay allowed %d/30, want burst throttling", allowed)
		}
	})
}

type fakePushConn struct {
	network.Conn
	remote peer.ID
}

func (c *fakePushConn) RemotePeer() peer.ID { return c.remote }

type fakePushStream struct {
	network.Stream
	buf     *bytes.Buffer
	readErr error
	remote  peer.ID
	closed  bool
	reset   bool
}

func newFakePushStream(t *testing.T, remote peer.ID, event *api.MeshEvent) *fakePushStream {
	t.Helper()
	var b bytes.Buffer
	if event != nil {
		raw, err := proto.Marshal(event)
		if err != nil {
			t.Fatalf("marshal event: %v", err)
		}
		if err := msgio.NewVarintWriter(&b).WriteMsg(raw); err != nil {
			t.Fatalf("write varint msg: %v", err)
		}
	}
	return &fakePushStream{buf: &b, remote: remote}
}

func (s *fakePushStream) Read(p []byte) (int, error) {
	if s.readErr != nil {
		return 0, s.readErr
	}
	return s.buf.Read(p)
}
func (s *fakePushStream) SetReadDeadline(time.Time) error { return nil }
func (s *fakePushStream) Close() error                    { s.closed = true; return nil }
func (s *fakePushStream) Reset() error                    { s.reset = true; return nil }
func (s *fakePushStream) Conn() network.Conn              { return &fakePushConn{remote: s.remote} }

func TestHandlePushStream(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	unknownKeyID, err := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	remote := testPeerID(t)
	target := testPeerID(t)
	now := time.Now().UTC()

	makeSigned := func(t *testing.T, ev *api.MeshEvent, kid uint32, signer ed25519.PrivateKey, at time.Time) *api.MeshEvent {
		t.Helper()
		if err := api.SignMeshEvent(ev, kid, signer, at); err != nil {
			t.Fatalf("SignMeshEvent: %v", err)
		}
		return ev
	}

	validEvent := makeSigned(t, &api.MeshEvent{
		Type:        api.MeshEvent_BANNED,
		PeerId:      target.String(),
		QuorumEpoch: 1,
		SeqNo:       1,
		EventTime:   timestamppb.New(now),
	}, keyID, priv, now)

	staleEvent := makeSigned(t, &api.MeshEvent{
		Type:        api.MeshEvent_BANNED,
		PeerId:      target.String(),
		QuorumEpoch: 1,
		SeqNo:       2,
		EventTime:   timestamppb.New(now.Add(-10 * time.Minute)),
	}, keyID, priv, now.Add(-10*time.Minute))

	unknownKeyEvent := makeSigned(t, &api.MeshEvent{
		Type:        api.MeshEvent_BANNED,
		PeerId:      target.String(),
		QuorumEpoch: 1,
		SeqNo:       3,
		EventTime:   timestamppb.New(now),
	}, unknownKeyID, otherPriv, now)

	badSigEvent := proto.Clone(validEvent).(*api.MeshEvent)
	badSigEvent.Signature[0] ^= 0xff

	nonPriorityEvent := &api.MeshEvent{
		Type:      api.MeshEvent_POLICY_UPDATE,
		PeerId:    target.String(),
		EventTime: timestamppb.New(now),
	}

	cases := []struct {
		name            string
		stream          func(*testing.T) *fakePushStream
		setup           func(*Store, *StrikeTracker, *PushGuard)
		allowPeer       func(peer.ID) bool
		allowUnknownKey func(peer.ID) bool
		wantClosed      bool
		wantReset       bool
		wantVerified    bool
		wantStrike      bool
		wantSync        bool
	}{
		{
			name:         "valid priority event verified and closed",
			stream:       func(t *testing.T) *fakePushStream { return newFakePushStream(t, remote, validEvent) },
			wantClosed:   true,
			wantVerified: true,
		},
		{
			name:      "disallowed peer reset without strike",
			stream:    func(t *testing.T) *fakePushStream { return newFakePushStream(t, remote, validEvent) },
			allowPeer: func(peer.ID) bool { return false },
			wantReset: true,
		},
		{
			name:   "blocked peer reset without reading",
			stream: func(t *testing.T) *fakePushStream { return newFakePushStream(t, remote, validEvent) },
			setup: func(_ *Store, st *StrikeTracker, _ *PushGuard) {
				st.RecordInvalid(remote.String(), now)
				st.RecordInvalid(remote.String(), now)
			},
			wantReset: true,
		},
		{
			name:   "push slot exhaustion triggers strike and reset",
			stream: func(t *testing.T) *fakePushStream { return newFakePushStream(t, remote, validEvent) },
			setup: func(_ *Store, _ *StrikeTracker, g *PushGuard) {
				for range PushMaxConcurrentPerPeer {
					_, _ = g.AcquirePushSlot(remote)
				}
			},
			wantReset:  true,
			wantStrike: true,
		},
		{
			name: "stream read error triggers strike and reset",
			stream: func(_ *testing.T) *fakePushStream {
				return &fakePushStream{buf: &bytes.Buffer{}, readErr: io.ErrUnexpectedEOF, remote: remote}
			},
			wantReset:  true,
			wantStrike: true,
		},
		{
			name: "malformed protobuf payload triggers strike and reset",
			stream: func(t *testing.T) *fakePushStream {
				var b bytes.Buffer
				if err := msgio.NewVarintWriter(&b).WriteMsg([]byte{0xff, 0xff, 0xff, 0xff}); err != nil {
					t.Fatalf("write raw msg: %v", err)
				}
				return &fakePushStream{buf: &b, remote: remote}
			},
			wantReset:  true,
			wantStrike: true,
		},
		{
			name:       "non-priority event triggers strike and reset",
			stream:     func(t *testing.T) *fakePushStream { return newFakePushStream(t, remote, nonPriorityEvent) },
			wantReset:  true,
			wantStrike: true,
		},
		{
			name:   "already seen event short-circuits without re-verifying",
			stream: func(t *testing.T) *fakePushStream { return newFakePushStream(t, remote, validEvent) },
			setup: func(s *Store, _ *StrikeTracker, _ *PushGuard) {
				if _, err := s.AcceptEventOrder(validEvent); err != nil {
					t.Fatalf("AcceptEventOrder: %v", err)
				}
			},
			wantClosed: true,
		},
		{
			name:      "stale event reset without strike within replay budget",
			stream:    func(t *testing.T) *fakePushStream { return newFakePushStream(t, remote, staleEvent) },
			wantReset: true,
		},
		{
			name:            "unknown key from authorized peer triggers sync without strike",
			stream:          func(t *testing.T) *fakePushStream { return newFakePushStream(t, remote, unknownKeyEvent) },
			allowUnknownKey: func(peer.ID) bool { return true },
			wantReset:       true,
			wantSync:        true,
		},
		{
			name:            "unknown key from unauthorized peer triggers strike",
			stream:          func(t *testing.T) *fakePushStream { return newFakePushStream(t, remote, unknownKeyEvent) },
			allowUnknownKey: func(peer.ID) bool { return false },
			wantReset:       true,
			wantStrike:      true,
		},
		{
			name:       "bad signature triggers strike and reset",
			stream:     func(t *testing.T) *fakePushStream { return newFakePushStream(t, remote, badSigEvent) },
			wantReset:  true,
			wantStrike: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewStore()
			strikes := NewStrikeTracker(2, time.Minute, 16)
			var guard PushGuard
			if tc.setup != nil {
				tc.setup(store, strikes, &guard)
			}
			var gotVerified, gotStrike, gotSync bool
			s := tc.stream(t)
			HandlePushStream(s, PushStreamConfig{
				Store:               store,
				Strikes:             strikes,
				Guard:               &guard,
				Freshness:           2 * time.Minute,
				AllowPeer:           tc.allowPeer,
				AllowUnknownKeySync: tc.allowUnknownKey,
				TrustedKeys: func() ([]ed25519.PublicKey, map[uint32]stdcrypto.PublicKey) {
					return nil, map[uint32]stdcrypto.PublicKey{keyID: pub}
				},
				OnUnknownKeySync: func(time.Time) { gotSync = true },
				OnStrike:         func(peer.ID, time.Time, bool) { gotStrike = true },
				OnVerifiedEvent:  func(peer.ID, *api.MeshEvent) { gotVerified = true },
			})
			if s.closed != tc.wantClosed || s.reset != tc.wantReset {
				t.Fatalf("stream closed=%v reset=%v, want closed=%v reset=%v", s.closed, s.reset, tc.wantClosed, tc.wantReset)
			}
			if gotVerified != tc.wantVerified || gotStrike != tc.wantStrike || gotSync != tc.wantSync {
				t.Fatalf("verified=%v strike=%v sync=%v, want verified=%v strike=%v sync=%v",
					gotVerified, gotStrike, gotSync, tc.wantVerified, tc.wantStrike, tc.wantSync)
			}
		})
	}
}
