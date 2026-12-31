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

package router

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
)

func attachWithDocumentGrant(t *testing.T, r *Router, allowDocs bool) host.Host {
	t.Helper()
	m := newClient(t, r)
	r.authenticatedPeers.Store(m.ID(), time.Now().Add(time.Hour))
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	role := &api.PolicyRole{Name: "member", AllowIngressDocuments: allowDocs}
	tok, _, err := identity.MintBiscuitToken(priv, jwt.MapClaims{"sub": "member"}, nil, m.ID(), time.Now().Add(time.Hour), []string{"member"}, []*api.PolicyRole{role}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := biscuit.Unmarshal(tok)
	if err != nil {
		t.Fatal(err)
	}
	r.credentials.Store(m.ID(), memberCredential{biscuit: b, key: pub})
	return m
}

func TestRouterSignedIngressDocumentsDHTAndHTTP(t *testing.T) {
	a := newDirectoryRouter(t)
	b := newDirectoryRouter(t)
	a.isReady.Store(true)
	b.isReady.Store(true)
	b.config.IngressURL = "https://hub.sam-mesh.dev/ingress"
	federate(t, a, b)

	// Member without allow_ingress_documents is denied.
	unpermitted := attachWithDocumentGrant(t, a, false)
	now := time.Now().UTC().Truncate(time.Second)
	unpermittedDocs, err := api.SignIngressDocuments(
		unpermitted.Peerstore().PrivKey(unpermitted.ID()),
		unpermitted.ID(),
		[]*api.IngressDocument{{
			Path:        api.WellKnownJWKSPath,
			ContentType: "application/json",
			Body:        []byte(`{"keys":[]}`),
		}},
		now,
		time.Hour,
	)
	if err != nil {
		t.Fatalf("SignIngressDocuments (unpermitted): %v", err)
	}
	denyResp := ask(t, unpermitted, a.Host.ID(), &api.DirectoryRequest{
		Request: &api.DirectoryRequest_Provide{
			Provide: &api.DirectoryProvide{
				Key:       api.PeerKey(unpermitted.ID()),
				Addrs:     []string{unpermitted.Addrs()[0].String()},
				Documents: unpermittedDocs,
			},
		},
	})
	if denyResp.GetError() == "" {
		t.Fatal("expected unpermitted member's DirectoryProvide.documents to be denied")
	}

	// Permitted member publishes signed documents to router A; Kademlia places
	// them on router B, and router B serves them over HTTP without opening any
	// stream to the member!
	member := attachWithDocumentGrant(t, a, true)
	priv := member.Peerstore().PrivKey(member.ID())
	docs := []*api.IngressDocument{
		{
			Path:        api.WellKnownJWKSPath,
			ContentType: "application/json",
			Body:        []byte(`{"keys":[{"kid":"k1","kty":"OKP","crv":"Ed25519","x":"AAAA"}]}`),
		},
		{
			Path:               api.WellKnownHTTPSigDirPath,
			ContentType:        "application/http-message-signatures-directory+json",
			Body:               []byte(`{"keys":[{"kid":"k1","kty":"OKP","crv":"Ed25519","x":"AAAA"}]}`),
			SignatureAuthority: "hub.sam-mesh.dev",
			Headers: map[string]string{
				"signature-input": `sig1=("@authority" "content-digest");keyid="k1";tag="http-message-signatures-directory"`,
				"signature":       `sig1=:BBBB:`,
				"content-digest":  `sha-256=:CCCC:`,
			},
		},
		{
			Path:        ".well-known/ucp-profile.json",
			ContentType: "application/json",
			Body:        []byte(`{"ucp":{"version":"2026-08-25"}}`),
			Headers: map[string]string{
				"repr-digest": `sha-256=:DDDD:`,
			},
		},
	}
	signedV2, err := api.SignIngressDocuments(priv, member.ID(), docs, now, time.Hour)
	if err != nil {
		t.Fatalf("SignIngressDocuments (v2): %v", err)
	}
	okResp := ask(t, member, a.Host.ID(), &api.DirectoryRequest{
		Request: &api.DirectoryRequest_Provide{
			Provide: &api.DirectoryProvide{
				Key:       api.PeerKey(member.ID()),
				Addrs:     []string{member.Addrs()[0].String()},
				Documents: signedV2,
			},
		},
	})
	if okResp.GetError() != "" {
		t.Fatalf("permitted DirectoryProvide.documents failed: %s", okResp.GetError())
	}

	// Rollback with an older sign_time must be refused.
	signedV1, err := api.SignIngressDocuments(priv, member.ID(), docs[:1], now.Add(-time.Minute), time.Hour)
	if err != nil {
		t.Fatalf("SignIngressDocuments (v1): %v", err)
	}
	rollbackResp := ask(t, member, a.Host.ID(), &api.DirectoryRequest{
		Request: &api.DirectoryRequest_Provide{
			Provide: &api.DirectoryProvide{
				Key:       api.PeerKey(member.ID()),
				Addrs:     []string{member.Addrs()[0].String()},
				Documents: signedV1,
			},
		},
	})
	if rollbackResp.GetError() == "" {
		t.Fatal("expected rollback with older sign_time to be rejected")
	}

	// Another mesh peer on router B can retrieve and offline-verify via FindPeer.
	lookupPeer := attachWithDocumentGrant(t, b, false)
	findResp := ask(t, lookupPeer, b.Host.ID(), &api.DirectoryRequest{
		Request: &api.DirectoryRequest_FindPeer{
			FindPeer: &api.DirectoryFindPeer{PeerId: member.ID().String()},
		},
	})
	if findResp.GetError() != "" || findResp.GetPeer().GetDocuments() == nil {
		t.Fatalf("FindPeer from router B missing documents: resp=%+v", findResp)
	}
	if _, err := api.VerifySignedIngressDocuments(member.ID(), findResp.GetPeer().GetDocuments(), now.Add(time.Second)); err != nil {
		t.Fatalf("VerifySignedIngressDocuments from FindPeer: %v", err)
	}

	// Router B serves the documents over HTTP External Ingress directly from DHT.
	httpSrv := httptest.NewServer(b.IngressHandler())
	defer httpSrv.Close()

	t.Run("serves jwks.json with strict security headers", func(t *testing.T) {
		resp, err := http.Get(httpSrv.URL + "/ingress/" + member.ID().String() + "/.well-known/jwks.json")
		if err != nil {
			t.Fatalf("GET jwks.json: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%s)", resp.StatusCode, string(body))
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", ct)
		}
		if nosniff := resp.Header.Get("X-Content-Type-Options"); nosniff != "nosniff" {
			t.Errorf("X-Content-Type-Options = %q, want nosniff", nosniff)
		}
		if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "sandbox") {
			t.Errorf("CSP = %q, want sandbox", csp)
		}
		if !strings.Contains(string(body), `"kid":"k1"`) {
			t.Errorf("body = %s, missing k1", string(body))
		}
	})

	t.Run("serves pre-signed WBA directory when authority matches", func(t *testing.T) {
		resp, err := http.Get(httpSrv.URL + "/ingress/" + member.ID().String() + "/.well-known/http-message-signatures-directory")
		if err != nil {
			t.Fatalf("GET http-message-signatures-directory: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/http-message-signatures-directory+json" {
			t.Errorf("Content-Type = %q", ct)
		}
		if got := resp.Header.Get("Signature"); got != "sig1=:BBBB:" {
			t.Errorf("Signature = %q, want sig1=:BBBB:", got)
		}
		if got := resp.Header.Get("Content-Digest"); got != "sha-256=:CCCC:" {
			t.Errorf("Content-Digest = %q, want sha-256=:CCCC:", got)
		}
	})

	t.Run("serves generic custom UCP profile document", func(t *testing.T) {
		resp, err := http.Get(httpSrv.URL + "/ingress/" + member.ID().String() + "/.well-known/ucp-profile.json")
		if err != nil {
			t.Fatalf("GET ucp-profile.json: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "2026-08-25") {
			t.Fatalf("status=%d body=%s", resp.StatusCode, string(body))
		}
	})

	t.Run("rejects POST with 405 Method Not Allowed", func(t *testing.T) {
		resp, err := http.Post(httpSrv.URL+"/ingress/"+member.ID().String()+"/.well-known/jwks.json", "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("POST jwks.json: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("POST status = %d, want 405", resp.StatusCode)
		}
	})

	t.Run("banned peer immediately returns 404", func(t *testing.T) {
		b.revocations.BanPeer(member.ID().String(), time.Now())
		defer b.revocations.UnbanPeer(member.ID().String())
		resp, err := http.Get(httpSrv.URL + "/ingress/" + member.ID().String() + "/.well-known/jwks.json")
		if err != nil {
			t.Fatalf("GET jwks.json (banned): %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("banned peer status = %d, want 404", resp.StatusCode)
		}
	})

	t.Run("HEAD omits Content-Digest and paired Signature headers while preserving Repr-Digest", func(t *testing.T) {
		headResp, err := http.Head(httpSrv.URL + "/ingress/" + member.ID().String() + "/.well-known/http-message-signatures-directory")
		if err != nil {
			t.Fatalf("HEAD directory: %v", err)
		}
		_ = headResp.Body.Close()
		if headResp.StatusCode != http.StatusOK {
			t.Fatalf("HEAD status = %d, want 200", headResp.StatusCode)
		}
		if got := headResp.Header.Get("Content-Digest"); got != "" {
			t.Errorf("HEAD Content-Digest = %q, want empty (RFC 9530 §6.3)", got)
		}
		if got := headResp.Header.Get("Signature"); got != "" {
			t.Errorf("HEAD Signature = %q, want empty when Content-Digest is stripped", got)
		}
		if got := headResp.Header.Get("Signature-Input"); got != "" {
			t.Errorf("HEAD Signature-Input = %q, want empty when Content-Digest is stripped", got)
		}

		headProf, err := http.Head(httpSrv.URL + "/ingress/" + member.ID().String() + "/.well-known/ucp-profile.json")
		if err != nil {
			t.Fatalf("HEAD ucp-profile: %v", err)
		}
		_ = headProf.Body.Close()
		if headProf.StatusCode != http.StatusOK {
			t.Fatalf("HEAD ucp-profile status = %d, want 200", headProf.StatusCode)
		}
		if got := headProf.Header.Get("Repr-Digest"); got != "sha-256=:DDDD:" {
			t.Errorf("HEAD Repr-Digest = %q, want sha-256=:DDDD:", got)
		}
	})

	t.Run("reserved egress prefix still returns 404", func(t *testing.T) {
		resp, err := http.Get(httpSrv.URL + "/ingress/" + member.ID().String() + "/egress/flowers.ucpsandbox.com")
		if err != nil {
			t.Fatalf("GET egress: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("egress prefix status = %d, want 404", resp.StatusCode)
		}
	})
}

func TestRouterSignedIngressDocumentsAntiRollbackAndSecurity(t *testing.T) {
	a := newDirectoryRouter(t)
	b := newDirectoryRouter(t)
	a.isReady.Store(true)
	b.isReady.Store(true)
	federate(t, a, b)

	member := attachWithDocumentGrant(t, a, true)
	priv := member.Peerstore().PrivKey(member.ID())
	now := time.Now().UTC().Truncate(time.Second)

	docV1 := []*api.IngressDocument{{
		Path:        api.WellKnownJWKSPath,
		ContentType: "application/json",
		Body:        []byte(`{"keys":[{"kid":"compromised-k1"}]}`),
	}}
	docV2 := []*api.IngressDocument{{
		Path:        api.WellKnownJWKSPath,
		ContentType: "application/json",
		Body:        []byte(`{"keys":[{"kid":"rotated-k2"}]}`),
	}}
	signedV1, err := api.SignIngressDocuments(priv, member.ID(), docV1, now.Add(-2*time.Minute), 2*time.Hour)
	if err != nil {
		t.Fatalf("SignIngressDocuments(v1): %v", err)
	}
	signedV2, err := api.SignIngressDocuments(priv, member.ID(), docV2, now, 2*time.Hour)
	if err != nil {
		t.Fatalf("SignIngressDocuments(v2): %v", err)
	}
	signedV2Alt, err := api.SignIngressDocuments(priv, member.ID(), docV1, now, 2*time.Hour)
	if err != nil {
		t.Fatalf("SignIngressDocuments(v2alt): %v", err)
	}

	// Publish V2 on router A (places onto B).
	if resp := ask(t, member, a.Host.ID(), &api.DirectoryRequest{
		Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
			Key:       api.PeerKey(member.ID()),
			Addrs:     []string{member.Addrs()[0].String()},
			Documents: signedV2,
		}},
	}); resp.GetError() != "" {
		t.Fatalf("publish v2 failed: %s", resp.GetError())
	}

	t.Run("equal sign_time with different payload is rejected", func(t *testing.T) {
		resp := ask(t, member, a.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:       api.PeerKey(member.ID()),
				Addrs:     []string{member.Addrs()[0].String()},
				Documents: signedV2Alt,
			}},
		})
		if resp.GetError() == "" {
			t.Fatal("expected conflicting bundle at equal sign_time to be rejected")
		}
	})

	t.Run("null-overwrite cannot clear anti-rollback watermark", func(t *testing.T) {
		// Null-overwrite with Documents: nil.
		if resp := ask(t, member, a.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:   api.PeerKey(member.ID()),
				Addrs: []string{member.Addrs()[0].String()},
			}},
		}); resp.GetError() != "" {
			t.Fatalf("plain provide failed: %s", resp.GetError())
		}
		// Replay of older V1 must still be refused!
		resp := ask(t, member, a.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:       api.PeerKey(member.ID()),
				Addrs:     []string{member.Addrs()[0].String()},
				Documents: signedV1,
			}},
		})
		if resp.GetError() == "" {
			t.Fatal("expected rollback after null-overwrite to be rejected")
		}
	})

	t.Run("withdrawal cannot clear anti-rollback watermark", func(t *testing.T) {
		if resp := ask(t, member, a.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Withdraw{Withdraw: &api.DirectoryWithdraw{
				Key: api.PeerKey(member.ID()),
			}},
		}); resp.GetError() != "" {
			t.Fatalf("withdraw failed: %s", resp.GetError())
		}
		resp := ask(t, member, a.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:       api.PeerKey(member.ID()),
				Addrs:     []string{member.Addrs()[0].String()},
				Documents: signedV1,
			}},
		})
		if resp.GetError() == "" {
			t.Fatal("expected rollback after withdraw to be rejected")
		}
	})

	t.Run("record TTL sweep cannot clear watermark before bundle expires", func(t *testing.T) {
		// Advance past 15m directory record TTL, but before 2h bundle expiry.
		a.records.sweep(now.Add(30 * time.Minute))
		resp := ask(t, member, a.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:       api.PeerKey(member.ID()),
				Addrs:     []string{member.Addrs()[0].String()},
				Documents: signedV1,
			}},
		})
		if resp.GetError() == "" {
			t.Fatal("expected rollback after recordStore.sweep() to be rejected")
		}
	})

	t.Run("placed record for banned peer and PeerKey eclipse are rejected", func(t *testing.T) {
		other := attachWithDocumentGrant(t, a, true)
		// Compromised router A attempts to place other under member's PeerKey.
		eclipseResp := ask(t, a.Host, b.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:      api.PeerKey(member.ID()),
				Provider: other.ID().String(),
				Addrs:    []string{other.Addrs()[0].String()},
			}},
		})
		if eclipseResp.GetError() == "" {
			t.Fatal("expected placed PeerKey eclipse record to be rejected")
		}

		// Router B bans member; lagging router A tries to place member's record.
		b.revocations.BanPeer(member.ID().String(), time.Now())
		defer b.revocations.UnbanPeer(member.ID().String())
		bannedResp := ask(t, a.Host, b.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:       api.PeerKey(member.ID()),
				Provider:  member.ID().String(),
				Addrs:     []string{member.Addrs()[0].String()},
				Documents: signedV2,
			}},
		})
		if bannedResp.GetError() == "" {
			t.Fatal("expected placed record for banned peer to be rejected")
		}
	})

	t.Run("policy revocation stops serving immediately and sweeps local cache", func(t *testing.T) {
		// Re-publish V2 on router A.
		if resp := ask(t, member, a.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
				Key:       api.PeerKey(member.ID()),
				Addrs:     []string{member.Addrs()[0].String()},
				Documents: signedV2,
			}},
		}); resp.GetError() != "" {
			t.Fatalf("re-publish v2 failed: %s", resp.GetError())
		}
		// Replace member's credential on router A with one lacking AllowIngressDocuments.
		pub, edPriv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		tok, _, err := identity.MintBiscuitToken(edPriv, jwt.MapClaims{"sub": "member"}, nil, member.ID(), time.Now().Add(time.Hour), []string{"member"}, []*api.PolicyRole{{Name: "member", AllowIngressDocuments: false}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		revokedBiscuit, err := biscuit.Unmarshal(tok)
		if err != nil {
			t.Fatal(err)
		}
		a.credentials.Store(member.ID(), memberCredential{biscuit: revokedBiscuit, key: pub})

		httpSrvA := httptest.NewServer(a.IngressHandler())
		defer httpSrvA.Close()
		resp, err := http.Get(httpSrvA.URL + "/ingress/" + member.ID().String() + "/.well-known/jwks.json")
		if err != nil {
			t.Fatalf("GET revoked doc: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("revoked member doc status = %d, want 404", resp.StatusCode)
		}

		a.sweepRevokedIngressDocuments()
		if got := a.records.peerDocuments(member.ID(), time.Now()); got != nil {
			t.Fatal("expected sweepRevokedIngressDocuments to clear cached documents")
		}
		// R3-S06-03: placed peer-router copy on router B must also be cleared
		// and find_peer on router A must return no stale documents.
		if got := b.records.peerDocuments(member.ID(), time.Now()); got != nil {
			t.Fatal("expected sweepRevokedIngressDocuments to purge placed copy on peer router B")
		}
		asker := attach(t, a)
		found := ask(t, asker, a.Host.ID(), &api.DirectoryRequest{
			Request: &api.DirectoryRequest_FindPeer{FindPeer: &api.DirectoryFindPeer{PeerId: member.ID().String()}},
		})
		if found.GetPeer().GetDocuments() != nil {
			t.Fatal("find_peer on A returned stale documents after policy revocation")
		}
	})
}

// TestDocWatermarkKeepsLongestExpiryAndAppliesToLookupMerge covers R3-S06-04:
// a shorter-lifetime rotation cannot shorten an unexpired watermark, and
// findProviders lookup merges drop remote document bundles older than the
// local anti-rollback watermark.
func TestDocWatermarkKeepsLongestExpiryAndAppliesToLookupMerge(t *testing.T) {
	a, b := newDirectoryRouter(t), newDirectoryRouter(t)
	federate(t, a, b)

	member := attachWithDocumentGrant(t, a, true)
	priv := member.Peerstore().PrivKey(member.ID())
	peerKey := api.PeerKey(member.ID())

	t1 := time.Now().Add(-2 * time.Minute)
	t2 := time.Now().Add(-1 * time.Minute)
	d1, err := api.SignIngressDocuments(priv, member.ID(), []*api.IngressDocument{
		{Path: ".well-known/jwks.json", ContentType: "application/json", Body: []byte(`{"v":1}`)},
	}, t1, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignIngressDocuments(d1): %v", err)
	}
	d2, err := api.SignIngressDocuments(priv, member.ID(), []*api.IngressDocument{
		{Path: ".well-known/jwks.json", ContentType: "application/json", Body: []byte(`{"v":2}`)},
	}, t2, 2*time.Minute)
	if err != nil {
		t.Fatalf("SignIngressDocuments(d2): %v", err)
	}

	// Store D1 (24h expiry), then D2 (2m expiry) in an isolated store.
	store := newRecordStore(time.Hour)
	if err := store.putRecord(peerKey, member.ID(), member.Addrs(), nil, d1, t1, t1.Add(24*time.Hour), t2); err != nil {
		t.Fatalf("putRecord(d1): %v", err)
	}
	if err := store.putRecord(peerKey, member.ID(), member.Addrs(), nil, d2, t2, t2.Add(2*time.Minute), t2); err != nil {
		t.Fatalf("putRecord(d2): %v", err)
	}
	// Advance clock well past D2 expiry + clock skew while D1 is still unexpired:
	// D1 must STILL be rejected as a rollback.
	afterD2 := t2.Add(30 * time.Minute)
	if err := store.putRecord(peerKey, member.ID(), member.Addrs(), nil, d1, t1, t1.Add(24*time.Hour), afterD2); !errors.Is(err, errDocRollback) {
		t.Fatalf("putRecord(d1 after shorter d2 expired) = %v, want errDocRollback", err)
	}

	// Lookup merge: router A has watermark T2 (and withdrew documents locally);
	// lagging peer router B still holds D1 (T1). Lookup on A must drop D1.
	now := time.Now()
	if err := a.records.putRecord(peerKey, member.ID(), member.Addrs(), nil, d2, t2, t2.Add(time.Hour), now); err != nil {
		t.Fatalf("A putRecord(d2): %v", err)
	}
	if err := a.records.putRecord(peerKey, member.ID(), member.Addrs(), nil, nil, time.Time{}, time.Time{}, now); err != nil {
		t.Fatalf("A putRecord(nil docs): %v", err)
	}
	if err := b.records.putRecord(peerKey, member.ID(), member.Addrs(), nil, d1, t1, t1.Add(24*time.Hour), now); err != nil {
		t.Fatalf("B putRecord(d1): %v", err)
	}

	entries, _ := a.findProviders(context.Background(), peerKey, directoryMaxLimit)
	for _, entry := range entries {
		if entry.info.ID == member.ID() && entry.documents != nil {
			t.Fatal("findProviders merged stale D1 bundle from lagging router B despite newer local watermark T2")
		}
	}
}

// TestRevocationPurgesPeerRouterReplicas covers R3-S06-03: revoking a member's
// Biscuit evicts the member locally AND withdraws placed service/peer replicas
// from peer routers.
func TestRevocationPurgesPeerRouterReplicas(t *testing.T) {
	a, b := newDirectoryRouter(t), newDirectoryRouter(t)
	federate(t, a, b)

	cpPub, cpPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	member := attachWithRole(t, a, cpPub, cpPriv, &api.PolicyRole{
		Name:           "svc-pub",
		AllowedPublish: []string{"mcp://*"},
	})
	svcKey, err := api.ServiceKey(api.ServiceType_SERVICE_TYPE_MCP, "revoked-svc")
	if err != nil {
		t.Fatal(err)
	}
	memberAddr := member.Addrs()[0].String() + "/p2p/" + member.ID().String()
	if resp := ask(t, member, a.Host.ID(), &api.DirectoryRequest{
		Request: &api.DirectoryRequest_Provide{Provide: &api.DirectoryProvide{
			Key:     svcKey,
			Service: "mcp://revoked-svc",
			Addrs:   []string{memberAddr},
		}},
	}); resp.GetError() != "" {
		t.Fatalf("provide failed: %s", resp.GetError())
	}
	if len(b.records.providers(svcKey, time.Now())) != 1 {
		t.Fatalf("expected replica placed on router B before revocation")
	}

	rawCred, ok := a.credentials.Load(member.ID())
	if !ok {
		t.Fatal("member credential not found on router A")
	}
	cred := rawCred.(memberCredential)
	for _, revID := range cred.biscuit.RevocationIds() {
		a.recordRevokedBiscuitID(base64.RawURLEncoding.EncodeToString(revID), time.Now().Add(time.Hour))
	}
	a.evictRevokedCredentials()

	if got := b.records.providers(svcKey, time.Now()); len(got) != 0 {
		t.Fatalf("router B still holds %d provider record(s) after revocation eviction, want 0", len(got))
	}
}

var _ peer.ID // ensure peer package stays referenced
