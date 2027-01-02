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
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// A router pointed at a plaintext control plane on another host has no way
// to know who it is talking to, so Options refuse it unless the operator
// says the network is trusted. Loopback is the standalone case.
func TestOptionsValidateControlPlaneTransport(t *testing.T) {
	tests := []struct {
		url      string
		insecure bool
		wantErr  bool
	}{
		{"http://127.0.0.1:8080", false, false},
		{"https://cp.example.com", false, false},
		{"http://agentmesh-control-plane:8080", false, true},
		{"http://agentmesh-control-plane:8080", true, false},
	}
	for _, tt := range tests {
		o := Options{ControlPlaneURL: tt.url, AllowInsecureControlPlane: tt.insecure}
		o.Default()
		err := o.Validate()
		if (err != nil) != tt.wantErr {
			t.Errorf("Validate(%q, insecure=%v) = %v, wantErr %v", tt.url, tt.insecure, err, tt.wantErr)
		}
		if tt.wantErr && !errors.Is(err, api.ErrInsecureControlPlaneURL) {
			t.Errorf("Validate(%q) = %v, want %v", tt.url, err, api.ErrInsecureControlPlaneURL)
		}
	}
}

// The transport re-checks the policy on every hop, so a stored or redirected
// plaintext URL is refused just like a flag-supplied one.
func TestControlPlaneClientRefusesPlaintextHop(t *testing.T) {
	r := &Router{config: Options{}}
	req, err := http.NewRequest(http.MethodGet, "http://agentmesh-control-plane:8080/keys", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.controlPlaneClient(time.Second).Do(req)
	if !errors.Is(err, api.ErrInsecureControlPlaneURL) {
		t.Fatalf("Do = %v, want %v", err, api.ErrInsecureControlPlaneURL)
	}
}

func TestRouterCACertValidationAndTransport(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := proto.Marshal(&api.ControlPlaneInfoResponse{OidcIssuer: "https://issuer.example"})
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	// Misconfiguration: --ca-cert with plaintext http:// fails fast in Validate.
	badOpts := Options{ControlPlaneURL: "http://127.0.0.1:8080", CACertPath: caPath}
	badOpts.Default()
	if err := badOpts.Validate(); err == nil {
		t.Fatal("Validate with CACertPath and http://: got nil, want error")
	}

	// Missing CA file fails fast in NewRouter.
	if _, err := NewRouter(context.Background(), Options{
		ControlPlaneURL: srv.URL,
		CACertPath:      filepath.Join(t.TempDir(), "missing.pem"),
	}); err == nil {
		t.Fatal("NewRouter with missing CACertPath: got nil, want error")
	}

	// Valid CACertPath lets the router talk to private-CA HTTPS without AllowInsecureControlPlane.
	r, err := NewRouter(context.Background(), Options{
		ControlPlaneURL: srv.URL,
		CACertPath:      caPath,
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })

	info, err := r.controlPlane(5 * time.Second).FetchInfo(context.Background())
	if err != nil {
		t.Fatalf("FetchInfo with CACertPath: %v", err)
	}
	if info.GetOidcIssuer() != "https://issuer.example" {
		t.Fatalf("OidcIssuer = %q, want https://issuer.example", info.GetOidcIssuer())
	}
}

// /keys may only replace the trust set when signed by a key already in it.
func TestSyncKeysRequiresTrustedSignature(t *testing.T) {
	oldPub, oldPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPub, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	attackerPub, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	newRouter := func() *Router {
		return &Router{ctx: context.Background(), config: Options{ControlPlaneURL: srv.URL}, trustedPublicKeys: []ed25519.PublicKey{oldPub}}
	}
	marshal := func(resp *api.KeysResponse) []byte {
		data, err := proto.Marshal(resp)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	t.Run("rotation signed by the retiring key is adopted", func(t *testing.T) {
		resp := &api.KeysResponse{PublicKeys: [][]byte{oldPub, newPub}}
		if err := api.SignKeysResponse(resp, []ed25519.PrivateKey{oldPriv, newPriv}, time.Now()); err != nil {
			t.Fatal(err)
		}
		body = marshal(resp)
		r := newRouter()
		if err := r.syncKeys(); err != nil {
			t.Fatalf("syncKeys: %v", err)
		}
		if keys := r.getTrustedPublicKeys(); len(keys) != 2 || !keys[1].Equal(newPub) {
			t.Errorf("trusted keys = %d, want old and new", len(keys))
		}
	})

	t.Run("empty set preserves trusted keys", func(t *testing.T) {
		body = marshal(&api.KeysResponse{SignTime: timestamppb.Now()})
		router := newRouter()
		if err := router.syncKeys(); err == nil {
			t.Fatal("an empty /keys answer must not be adopted")
		}
		if keys := router.getTrustedPublicKeys(); len(keys) != 1 || !keys[0].Equal(oldPub) {
			t.Errorf("trust set changed on an empty answer: %d keys", len(keys))
		}
	})

	t.Run("unsigned set is refused", func(t *testing.T) {
		body = marshal(&api.KeysResponse{PublicKeys: [][]byte{oldPub, attackerPub}})
		r := newRouter()
		if err := r.syncKeys(); err == nil {
			t.Fatal("an unsigned /keys answer must not be adopted")
		}
		if keys := r.getTrustedPublicKeys(); len(keys) != 1 || !keys[0].Equal(oldPub) {
			t.Errorf("trust set changed on a refused answer: %d keys", len(keys))
		}
	})

	t.Run("set signed only by a stranger is refused", func(t *testing.T) {
		resp := &api.KeysResponse{PublicKeys: [][]byte{oldPub, attackerPub}}
		if err := api.SignKeysResponse(resp, []ed25519.PrivateKey{attackerPriv, attackerPriv}, time.Now()); err != nil {
			t.Fatal(err)
		}
		body = marshal(resp)
		r := newRouter()
		if err := r.syncKeys(); err == nil {
			t.Fatal("a /keys answer signed by an untrusted key must not be adopted")
		}
		if keys := r.getTrustedPublicKeys(); len(keys) != 1 || !keys[0].Equal(oldPub) {
			t.Errorf("trust set changed on a refused answer: %d keys", len(keys))
		}
	})
}

// TestControlPlaneSyncLoopCoalescesTriggers pins two properties of the one
// control plane loop: a burst of mesh events while a pass is in flight costs
// one follow-up pass, and readers of the trust set never wait on the control
// plane. The fake control plane holds /keys until released and answers the
// rest of the pass with empty documents; the router is not enrolled, so the
// lease and policy steps log and move on.
func TestControlPlaneSyncLoopCoalescesTriggers(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := &api.KeysResponse{PublicKeys: [][]byte{publicKey}}
	if err := api.SignKeysResponse(keys, []ed25519.PrivateKey{privateKey}, time.Now()); err != nil {
		t.Fatal(err)
	}
	body, err := proto.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan struct{}, 4)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/keys" {
			w.Header().Set("Content-Type", "application/x-protobuf")
			return
		}
		requests <- struct{}{}
		select {
		case <-release:
			_, _ = w.Write(body)
		case <-request.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	router, err := NewRouter(context.Background(), Options{ControlPlaneURL: server.URL, ControlPlaneSyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	router.trustedPublicKeys = []ed25519.PublicKey{publicKey}
	router.wg.Add(1)
	go router.runControlPlaneSyncLoop()
	t.Cleanup(func() {
		router.cancel()
		router.wg.Wait()
	})
	await := func(signal <-chan struct{}, message string) {
		t.Helper()
		select {
		case <-signal:
		case <-time.After(2 * time.Second):
			t.Fatal(message)
		}
	}
	// The loop's first pass runs at start.
	await(requests, "the first pass did not start")
	notified := make(chan struct{})
	go func() {
		for range 10 {
			router.triggerSync()
		}
		router.getTrustedPublicKeys()
		close(notified)
	}()
	await(notified, "notifications or key readers blocked on the control-plane request")
	if pending := len(router.syncTrigger); pending != 1 {
		t.Fatalf("pending triggers = %d, want one coalesced follow-up", pending)
	}
	release <- struct{}{}
	await(requests, "the follow-up pass was lost")
	if pending := len(router.syncTrigger); pending != 0 {
		t.Fatalf("pending triggers = %d after the follow-up", pending)
	}
	release <- struct{}{}
}

func TestSyncKeysRefreshesOnRotation(t *testing.T) {
	oldPub, oldPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPub, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerID, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	fresh := mintRouterBiscuit(t, newPriv, peerID, api.RoleRouter)
	keys := &api.KeysResponse{PublicKeys: [][]byte{oldPub, newPub}}
	if err := api.SignKeysResponse(keys, []ed25519.PrivateKey{oldPriv, newPriv}, time.Now()); err != nil {
		t.Fatal(err)
	}
	var refreshes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		var response proto.Message
		switch request.URL.Path {
		case "/keys":
			response = keys
		case "/refresh":
			if refreshes.Add(1) == 1 {
				http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
				return
			}
			response = &api.TokenRefreshResponse{BiscuitToken: fresh, ExpireTime: timestamppb.New(time.Now().Add(24 * time.Hour))}
		default:
			t.Errorf("unexpected request to %s", request.URL.Path)
			http.NotFound(w, request)
			return
		}
		body, marshalErr := proto.Marshal(response)
		if marshalErr != nil {
			t.Error(marshalErr)
			return
		}
		_, _ = w.Write(body)
	}))
	defer server.Close()
	router := &Router{
		ctx:               context.Background(),
		privKey:           priv,
		credential:        credential{biscuit: mintRouterBiscuit(t, oldPriv, peerID, api.RoleRouter), issuedUnder: []ed25519.PublicKey{oldPub}},
		trustedPublicKeys: []ed25519.PublicKey{oldPub},
		config:            Options{ControlPlaneURL: server.URL, RequiredRole: api.RoleRouter, BiscuitTimeout: time.Second},
	}
	if err := router.syncKeys(); err == nil {
		t.Fatal("rotation sync must report the failed credential refresh")
	}
	if err := router.syncKeys(); err != nil {
		t.Fatalf("retry refresh: %v", err)
	}
	if !bytes.Equal(router.credential.biscuit, fresh) {
		t.Fatal("router kept a credential signed by the retiring key")
	}
	if err := router.syncKeys(); err != nil {
		t.Fatalf("unchanged keys: %v", err)
	}
	if got := refreshes.Load(); got != 2 {
		t.Fatalf("refresh attempts = %d, want one failure and one success", got)
	}

	// A freshly enrolled router knows one key; its first sync learns the
	// grace key too. That is not a rotation its new biscuit predates.
	enrolled := &Router{
		ctx:               context.Background(),
		privKey:           priv,
		credential:        credential{biscuit: fresh},
		trustedPublicKeys: []ed25519.PublicKey{newPub},
		config:            Options{ControlPlaneURL: server.URL, RequiredRole: api.RoleRouter, BiscuitTimeout: time.Second},
	}
	if err := enrolled.syncKeys(); err != nil {
		t.Fatalf("first sync after enrollment: %v", err)
	}
	if got := refreshes.Load(); got != 2 {
		t.Fatalf("first sync after enrollment refreshed (%d attempts total)", got)
	}
	if len(enrolled.credential.issuedUnder) != 2 {
		t.Fatalf("issuance set = %d keys, want the synced pair", len(enrolled.credential.issuedUnder))
	}
}

// The control plane redeems only the last biscuit it issued, so the keys
// loop, the renewal loop and lease recovery must not refresh concurrently.
func TestRouterConcurrentRefreshesAreSerialized(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerID, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	lastIssued := mintRouterBiscuit(t, cpPriv, peerID, api.RoleRouter)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		presented, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "))
		if err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if !bytes.Equal(presented, lastIssued) {
			http.Error(w, "Biscuit already rotated", http.StatusUnauthorized)
			return
		}
		lastIssued = mintRouterBiscuit(t, cpPriv, peerID, api.RoleRouter)
		body, err := proto.Marshal(&api.TokenRefreshResponse{BiscuitToken: lastIssued, ExpireTime: timestamppb.New(time.Now().Add(time.Hour))})
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = w.Write(body)
	}))
	defer server.Close()
	router := &Router{
		privKey:           priv,
		credential:        credential{biscuit: lastIssued},
		trustedPublicKeys: []ed25519.PublicKey{cpPub},
		config:            Options{ControlPlaneURL: server.URL, RequiredRole: api.RoleRouter, BiscuitTimeout: time.Second},
	}
	errs := make(chan error, 2)
	for range 2 {
		go func() { errs <- router.RefreshEnrollment(context.Background()) }()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent refresh: %v", err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if !bytes.Equal(router.credential.biscuit, lastIssued) {
		t.Fatal("router does not hold the last biscuit the control plane issued")
	}
}

func mintRouterBiscuit(t *testing.T, priv ed25519.PrivateKey, peerID peer.ID, role string) []byte {
	t.Helper()
	builder := biscuit.NewBuilder(priv)
	for _, f := range []biscuit.Fact{
		{Predicate: biscuit.Predicate{Name: api.FactNode, IDs: []biscuit.Term{biscuit.String(peerID.String())}}},
		{Predicate: biscuit.Predicate{Name: api.FactRole, IDs: []biscuit.Term{biscuit.String(role)}}},
		{Predicate: biscuit.Predicate{Name: api.FactExpiration, IDs: []biscuit.Term{biscuit.Date(time.Now().Add(24 * time.Hour))}}},
	} {
		if err := builder.AddAuthorityFact(f); err != nil {
			t.Fatal(err)
		}
	}
	tok, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}
	b, err := tok.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A 403 from /refresh is reported, not obeyed with an exit; and a refreshed
// token is held to the enrollment bar (trusted signer, this peer, router role).
func TestRouterRefreshEnrollmentHardening(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, strangerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerID, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	current := mintRouterBiscuit(t, cpPriv, peerID, api.RoleRouter)

	var respond func(w http.ResponseWriter)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/refresh" {
			t.Errorf("unexpected request to %s", r.URL.Path)
			http.Error(w, "unexpected", http.StatusInternalServerError)
			return
		}
		respond(w)
	}))
	defer srv.Close()

	newRouter := func() *Router {
		return &Router{
			privKey:           priv,
			credential:        credential{biscuit: current},
			trustedPublicKeys: []ed25519.PublicKey{cpPub},
			config:            Options{ControlPlaneURL: srv.URL, RequiredRole: api.RoleRouter, BiscuitTimeout: time.Second},
		}
	}
	tokenResponse := func(token []byte) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			data, err := proto.Marshal(&api.TokenRefreshResponse{BiscuitToken: token, ExpireTime: timestamppb.New(time.Now().Add(time.Hour))})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write(data)
		}
	}

	t.Run("403 is an error, not an exit", func(t *testing.T) {
		respond = func(w http.ResponseWriter) { http.Error(w, "router banned", http.StatusForbidden) }
		r := newRouter()
		err := r.RefreshEnrollment(context.Background())
		if err == nil || !strings.Contains(err.Error(), "403") {
			t.Fatalf("RefreshEnrollment = %v, want a 403 error", err)
		}
		if !bytes.Equal(r.credential.biscuit, current) {
			t.Error("the current biscuit must be kept on a refused refresh")
		}
	})

	for name, token := range map[string][]byte{
		"token signed by an untrusted key": mintRouterBiscuit(t, strangerPriv, peerID, api.RoleRouter),
		"token bound to another peer":      mintRouterBiscuit(t, cpPriv, newTestPeerID(t), api.RoleRouter),
		"token without the router role":    mintRouterBiscuit(t, cpPriv, peerID, api.RoleNode),
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			respond = tokenResponse(token)
			r := newRouter()
			if err := r.RefreshEnrollment(context.Background()); err == nil {
				t.Fatal("RefreshEnrollment adopted a token it must have refused")
			}
			if !bytes.Equal(r.credential.biscuit, current) {
				t.Error("the current biscuit must be kept when the refreshed one is refused")
			}
		})
	}

	t.Run("a good token is adopted", func(t *testing.T) {
		fresh := mintRouterBiscuit(t, cpPriv, peerID, api.RoleRouter)
		respond = tokenResponse(fresh)
		r := newRouter()
		if err := r.RefreshEnrollment(context.Background()); err != nil {
			t.Fatalf("RefreshEnrollment: %v", err)
		}
		if !bytes.Equal(r.credential.biscuit, fresh) {
			t.Error("a valid refreshed token must replace the current one")
		}
		sealed := r.getSealedBiscuit()
		if len(sealed) == 0 || bytes.Equal(sealed, fresh) {
			t.Fatal("getSealedBiscuit must return a distinct sealed credential")
		}
		if _, err := identity.AttenuateBiscuit(sealed, &api.TaskAuthorizationRule{
			Name:  "offline-router-attenuation",
			Rules: []*api.TaskRule{{AllowedServices: []string{"*"}}},
		}); err == nil {
			t.Fatal("router wire biscuit must be sealed against offline attenuation")
		}
	})
}

// TestMeshEventReplayDedupeAndSyncFloor covers R3-S06-05: replaying the same
// signed MeshEvent triggers at most one sync, rapid distinct triggers obey the
// eventSyncFloor interval, and a replayed BANNED event cannot undo a newer unban.
func TestMeshEventReplayDedupeAndSyncFloor(t *testing.T) {
	t.Run("replayed POLICY_UPDATE triggers one sync", func(t *testing.T) {
		r := &Router{syncTrigger: make(chan struct{}, 1)}
		ev := &api.MeshEvent{
			Type:      api.MeshEvent_POLICY_UPDATE,
			EventTime: timestamppb.Now(),
			Signature: []byte("sig-policy-update-1"),
		}
		triggered := 0
		for range 50 {
			r.handleMeshEvent(ev)
			select {
			case <-r.syncTrigger:
				triggered++
			default:
			}
		}
		if triggered != 1 {
			t.Fatalf("triggered = %d, want 1 for 50 replayed deliveries", triggered)
		}
	})

	t.Run("eventSyncFloor bounds consecutive event-triggered passes", func(t *testing.T) {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys := &api.KeysResponse{PublicKeys: [][]byte{publicKey}}
		if err := api.SignKeysResponse(keys, []ed25519.PrivateKey{privateKey}, time.Now()); err != nil {
			t.Fatal(err)
		}
		body, err := proto.Marshal(keys)
		if err != nil {
			t.Fatal(err)
		}
		// The fake control plane notes when each pass starts: /keys is the
		// first request of a pass.
		var (
			startsMu sync.Mutex
			starts   []time.Time
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path == "/keys" {
				startsMu.Lock()
				starts = append(starts, time.Now())
				startsMu.Unlock()
				_, _ = w.Write(body)
				return
			}
			w.Header().Set("Content-Type", "application/x-protobuf")
		}))
		t.Cleanup(srv.Close)

		r, err := NewRouter(context.Background(), Options{
			ControlPlaneURL:          srv.URL,
			ControlPlaneSyncInterval: time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		r.trustedPublicKeys = []ed25519.PublicKey{publicKey}
		r.eventSyncFloor = 300 * time.Millisecond
		startupBefore := syncPasses(t, syncPassStartup)
		eventBefore := syncPasses(t, syncPassEvent)
		r.wg.Add(1)
		go r.runControlPlaneSyncLoop()
		t.Cleanup(func() {
			r.cancel()
			r.wg.Wait()
		})

		// Wait for the startup pass to complete, not only to start: triggers
		// fired while a pass runs collapse into one pass after it.
		awaitSyncPasses(t, syncPassStartup, startupBefore, 1)

		// The first event after startup runs a pass at once.
		r.triggerSync()
		awaitSyncPasses(t, syncPassEvent, eventBefore, 1)

		// A burst inside the floor waits for it. However the burst lands
		// against the loop, consecutive event passes start at least one
		// floor apart: the next one runs only once the floor has elapsed
		// since the previous one completed.
		for range 10 {
			r.triggerSync()
		}
		awaitSyncPasses(t, syncPassEvent, eventBefore, 2)

		startsMu.Lock()
		got := append([]time.Time(nil), starts...)
		startsMu.Unlock()
		if len(got) < 3 {
			t.Fatalf("passes started = %d, want at least 3 (startup, first event, coalesced burst)", len(got))
		}
		for i := 2; i < len(got); i++ {
			if gap := got[i].Sub(got[i-1]); gap < r.eventSyncFloor {
				t.Errorf("event pass %d started %v after the one before it, want at least the floor %v", i, gap, r.eventSyncFloor)
			}
		}
	})

	t.Run("replayed BANNED event does not undo unban", func(t *testing.T) {
		r := &Router{records: newRecordStore(time.Minute)}
		p := newTestPeerID(t)
		t1 := time.Now().Add(-10 * time.Second)
		ev1 := &api.MeshEvent{
			Type:      api.MeshEvent_BANNED,
			PeerId:    p.String(),
			EventTime: timestamppb.New(t1),
			Signature: []byte("sig-ban-1"),
		}
		r.handleMeshEvent(ev1)
		if !r.IsPeerBanned(p) {
			t.Fatal("peer must be banned after initial BANNED event")
		}
		// Control plane unbans peer in a newer /info reconciliation at T2 > T1.
		t2 := time.Now().Add(time.Second)
		r.reconcileBannedPeers(nil, t2)
		if r.IsPeerBanned(p) {
			t.Fatal("peer must be unbanned after reconciliation")
		}
		// Replay exact event (caught by dedupe) and same-timestamp different sig
		// (caught by ban/unban ordering).
		r.handleMeshEvent(ev1)
		r.handleMeshEvent(&api.MeshEvent{
			Type:      api.MeshEvent_BANNED,
			PeerId:    p.String(),
			EventTime: timestamppb.New(t1),
			Signature: []byte("sig-ban-1-re-signed"),
		})
		if r.IsPeerBanned(p) {
			t.Fatal("replayed BANNED event must not undo a newer unban")
		}
		// A genuinely newer ban at T3 > T2 must apply.
		r.handleMeshEvent(&api.MeshEvent{
			Type:      api.MeshEvent_BANNED,
			PeerId:    p.String(),
			EventTime: timestamppb.New(t2.Add(time.Second)),
			Signature: []byte("sig-ban-2"),
		})
		if !r.IsPeerBanned(p) {
			t.Fatal("newer BANNED event after unban must apply")
		}
	})
}

// TestLapsedAdmissionCountedAndPeerRouterRevocation covers R3-S06-07,
// R3-S06-11, and R3-C02-16.
func TestLapsedAdmissionCountedAndPeerRouterRevocation(t *testing.T) {
	t.Run("R3-S06-07 lapsed admission increments counter once and leaves active gauge", func(t *testing.T) {
		r := &Router{}
		pExpired := newTestPeerID(t)
		pLive := newTestPeerID(t)
		r.admitPeer(pExpired, time.Now().Add(-time.Second))
		r.admitPeer(pLive, time.Now().Add(time.Hour))

		if got := r.activeAuthenticatedPeerCount(time.Now()); got != 1 {
			t.Fatalf("activeAuthenticatedPeerCount = %d, want 1", got)
		}
		lapsedVal := func() float64 {
			var m dto.Metric
			if err := admissionsLapsedTotal.Write(&m); err != nil {
				t.Fatal(err)
			}
			return m.GetCounter().GetValue()
		}
		before := lapsedVal()
		if r.isPeerAuthenticated(pExpired) {
			t.Fatal("expired peer reported authenticated")
		}
		if r.isPeerAuthenticated(pExpired) {
			t.Fatal("expired peer reported authenticated on second check")
		}
		if got := lapsedVal(); got != before+1 {
			t.Fatalf("admissionsLapsedTotal = %v, want %v", got, before+1)
		}
	})

	t.Run("R3-S06-11 outbound peer router handshake stores credential for revocation eviction", func(t *testing.T) {
		cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		hA, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = hA.Close() })
		hB, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = hB.Close() })

		tokA := mintRouterBiscuit(t, cpPriv, hA.ID(), api.RoleRouter)
		tokB := mintRouterBiscuit(t, cpPriv, hB.ID(), api.RoleRouter)

		rA := &Router{
			Host:              hA,
			config:            Options{RequiredRole: api.RoleRouter, BiscuitTimeout: 2 * time.Second},
			trustedPublicKeys: []ed25519.PublicKey{cpPub},
			credential:        credential{biscuit: tokA, expiration: time.Now().Add(time.Hour)},
		}
		rB := &Router{
			Host:              hB,
			config:            Options{RequiredRole: api.RoleRouter, BiscuitTimeout: 2 * time.Second},
			trustedPublicKeys: []ed25519.PublicKey{cpPub},
			credential:        credential{biscuit: tokB, expiration: time.Now().Add(time.Hour)},
		}
		hB.SetStreamHandler(api.AuthProtocolID, func(s network.Stream) {
			rB.HandleAuthHandshake(s)
		})
		if err := hA.Connect(context.Background(), peer.AddrInfo{ID: hB.ID(), Addrs: hB.Addrs()}); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		s, err := hA.NewStream(context.Background(), hB.ID(), api.AuthProtocolID)
		if err != nil {
			t.Fatalf("NewStream: %v", err)
		}
		if err := rA.performMutualAuth(s); err != nil {
			t.Fatalf("performMutualAuth: %v", err)
		}
		_ = s.Close()

		if !rA.isPeerAuthenticated(hB.ID()) {
			t.Fatal("router B not admitted on router A after performMutualAuth")
		}
		bB, err := biscuit.Unmarshal(tokB)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range bB.RevocationIds() {
			rA.recordRevokedBiscuitID(base64.RawURLEncoding.EncodeToString(id), time.Now().Add(time.Hour))
		}
		rA.evictRevokedCredentials()
		if rA.isPeerAuthenticated(hB.ID()) {
			t.Fatal("router B remained authenticated on router A after its Biscuit was revoked")
		}
	})

	t.Run("R3-C02-16 Router.Close guards nil cancel and closes tracked ingress transports", func(t *testing.T) {
		r := &Router{}
		_ = r.IngressHandler()
		if len(r.ingressTransports) != 1 {
			t.Fatalf("tracked ingressTransports = %d, want 1", len(r.ingressTransports))
		}
		if err := r.Close(); err != nil {
			t.Fatalf("Close on zero-cancel Router: %v", err)
		}
		if len(r.ingressTransports) != 0 {
			t.Fatalf("ingressTransports after Close = %d, want 0", len(r.ingressTransports))
		}
	})
}

// syncPasses reads agentmesh_router_control_plane_sync_passes_total for one
// trigger.
func syncPasses(t *testing.T, trigger string) float64 {
	t.Helper()
	var m dto.Metric
	if err := controlPlaneSyncPassesTotal.WithLabelValues(trigger).Write(&m); err != nil {
		t.Fatalf("read sync passes counter for trigger %q: %v", trigger, err)
	}
	return m.GetCounter().GetValue()
}

// awaitSyncPasses waits until want sync passes started by trigger have
// completed since the counter read before.
func awaitSyncPasses(t *testing.T, trigger string, before, want float64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for syncPasses(t, trigger)-before < want {
		if time.Now().After(deadline) {
			t.Fatalf("%s sync passes completed = %v, want %v", trigger, syncPasses(t, trigger)-before, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRouterSyncRevocationsFailClosedAndReplayProtection(t *testing.T) {
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	routerPriv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	routerPeerID, err := peer.IDFromPrivateKey(routerPriv)
	if err != nil {
		t.Fatal(err)
	}
	routerTok := mintRouterBiscuit(t, cpPriv, routerPeerID, api.RoleRouter)

	victimPeer := newTestPeerID(t)
	victimTokBytes := mintRouterBiscuit(t, cpPriv, victimPeer, api.RoleNode)
	victimBiscuit, err := biscuit.Unmarshal(victimTokBytes)
	if err != nil {
		t.Fatal(err)
	}
	victimRevID := base64.RawURLEncoding.EncodeToString(victimBiscuit.RevocationIds()[0])
	evilPeer := newTestPeerID(t)

	var served *api.RevocationsResponse
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/revocations" {
			http.NotFound(w, r)
			return
		}
		payload, err := proto.Marshal(served)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	newTestRouter := func() *Router {
		r := &Router{
			ctx:               context.Background(),
			privKey:           routerPriv,
			credential:        credential{biscuit: routerTok},
			trustedPublicKeys: []ed25519.PublicKey{cpPub},
			config:            Options{ControlPlaneURL: srv.URL, RequiredRole: api.RoleRouter, BiscuitTimeout: time.Second},
		}
		r.admitPeer(victimPeer, time.Now().Add(time.Hour))
		r.credentials.Store(victimPeer, memberCredential{biscuit: victimBiscuit, key: cpPub})
		return r
	}

	now := time.Now().UTC()

	t.Run("unsigned, untrusted, tampered, and stale responses are rejected fail-closed", func(t *testing.T) {
		r := newTestRouter()

		// Unsigned.
		served = &api.RevocationsResponse{RevocationIds: []string{victimRevID}, SignTime: timestamppb.New(now)}
		if err := r.syncRevocations(); err == nil {
			t.Fatal("syncRevocations accepted unsigned response")
		}

		// Signed by untrusted key.
		untrusted := &api.RevocationsResponse{RevocationIds: []string{victimRevID}}
		if err := api.SignRevocationsResponse(untrusted, 0, attackerPriv, now); err != nil {
			t.Fatal(err)
		}
		served = untrusted
		if err := r.syncRevocations(); err == nil {
			t.Fatal("syncRevocations accepted response signed by untrusted key")
		}

		// Tampered after signing.
		tampered := &api.RevocationsResponse{RevocationIds: []string{victimRevID}}
		if err := api.SignRevocationsResponse(tampered, 0, cpPriv, now); err != nil {
			t.Fatal(err)
		}
		tampered.BannedPeerIds = []string{evilPeer.String()}
		served = tampered
		if err := r.syncRevocations(); err == nil {
			t.Fatal("syncRevocations accepted tampered response")
		}

		// Stale (> 5m old).
		stale := &api.RevocationsResponse{RevocationIds: []string{victimRevID}}
		if err := api.SignRevocationsResponse(stale, 0, cpPriv, now.Add(-api.KeysResponseFreshness-time.Minute)); err != nil {
			t.Fatal(err)
		}
		served = stale
		if err := r.syncRevocations(); err == nil {
			t.Fatal("syncRevocations accepted stale response")
		}

		if !r.isPeerAuthenticated(victimPeer) {
			t.Fatal("victimPeer should still be admitted after rejected responses")
		}
	})

	t.Run("valid sync evicts revoked biscuit and defeats replay-unban", func(t *testing.T) {
		r := newTestRouter()
		priorBannedPeer := newTestPeerID(t)
		// evilPeer banned at T0+10s via gossip before any /revocations poll.
		r.revocations.BanPeer(evilPeer.String(), now.Add(-20*time.Second))

		// R0 signed at T0 (now-30s) before evilPeer's ban, carrying
		// priorBannedPeer so reconcileBannedPeers actually runs, plus revoking victimPeer's biscuit.
		r0 := &api.RevocationsResponse{
			QuorumEpoch:       4,
			RevocationHeadSeq: 1,
			RevocationIds:     []string{victimRevID},
			BannedPeerIds:     []string{priorBannedPeer.String()},
		}
		if err := api.SignRevocationsResponse(r0, 0, cpPriv, now.Add(-30*time.Second)); err != nil {
			t.Fatal(err)
		}
		served = r0
		if err := r.syncRevocations(); err != nil {
			t.Fatalf("syncRevocations(R0): %v", err)
		}
		if r.isPeerAuthenticated(victimPeer) {
			t.Fatal("victimPeer with revoked biscuit was not evicted")
		}
		if !r.IsPeerBanned(evilPeer) {
			t.Fatal("replayed R0 from before ban unbanned evilPeer")
		}

		// Advance to R1 (epoch 4, seq 2, sign_time T1) including evilPeer.
		r1 := &api.RevocationsResponse{
			QuorumEpoch:       4,
			RevocationHeadSeq: 2,
			RevocationIds:     []string{victimRevID},
			BannedPeerIds:     []string{priorBannedPeer.String(), evilPeer.String()},
		}
		if err := api.SignRevocationsResponse(r1, 0, cpPriv, now.Add(-5*time.Second)); err != nil {
			t.Fatal(err)
		}
		served = r1
		if err := r.syncRevocations(); err != nil {
			t.Fatalf("syncRevocations(R1): %v", err)
		}

		// Replaying older R0 must now fail watermark check.
		served = r0
		if err := r.syncRevocations(); err == nil {
			t.Fatal("syncRevocations accepted regressed replay R0 after R1")
		}
		if !r.IsPeerBanned(evilPeer) {
			t.Fatal("evilPeer must remain banned after rejected replay R0")
		}
	})
}

func TestRouterDirectRevocationPushAndStrikeTracker(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	routerHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = routerHost.Close() })
	memberHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = memberHost.Close() })

	received := make(chan *api.MeshEvent, 1)
	memberHost.SetStreamHandler(api.RevocationPushProtocolID, func(s network.Stream) {
		defer func() { _ = s.Close() }()
		rd := msgio.NewVarintReaderSize(s, 64*1024)
		raw, err := rd.ReadMsg()
		if err != nil {
			return
		}
		defer rd.ReleaseMsg(raw)
		var ev api.MeshEvent
		if proto.Unmarshal(raw, &ev) == nil {
			received <- &ev
		}
	})

	if err := routerHost.Connect(ctx, peer.AddrInfo{ID: memberHost.ID(), Addrs: memberHost.Addrs()}); err != nil {
		t.Fatal(err)
	}
	r := &Router{
		ctx:               ctx,
		Host:              routerHost,
		trustedPublicKeys: []ed25519.PublicKey{cpPub},
	}
	r.admitPeer(memberHost.ID(), time.Now().Add(time.Hour))

	aliceDigest, err := api.SubjectRevocationDigest("https://idp.example", "alice")
	if err != nil {
		t.Fatal(err)
	}
	ev := &api.MeshEvent{
		Type:                 api.MeshEvent_SUBJECT_REVOKED,
		QuorumEpoch:          1,
		SeqNo:                1,
		RevocationDigest:     aliceDigest[:],
		RevocationExpireTime: timestamppb.New(time.Now().Add(time.Hour)),
	}
	if err := api.SignMeshEvent(ev, 0, cpPriv, time.Now()); err != nil {
		t.Fatal(err)
	}
	applied, err := r.applyVerifiedRevocationEvent(ev)
	if err != nil || !applied {
		t.Fatalf("applyVerifiedRevocationEvent = (%v, %v), want (true, nil)", applied, err)
	}
	if applied2, err := r.applyVerifiedRevocationEvent(ev); err != nil || applied2 {
		t.Fatalf("duplicate applyVerifiedRevocationEvent = (%v, %v), want (false, nil)", applied2, err)
	}
	if !r.revocations.IsSubjectDigestRevoked(aliceDigest, time.Now()) {
		t.Fatal("router did not record SUBJECT_REVOKED digest")
	}
	r.pushRevocationToPeers(ev)

	select {
	case got := <-received:
		if got.GetType() != api.MeshEvent_SUBJECT_REVOKED || !bytes.Equal(got.GetRevocationDigest(), aliceDigest[:]) {
			t.Fatalf("unexpected pushed revocation event: %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for direct revocation push from router to member")
	}
}

func TestRouterHonestPeerRouterUnknownKeyRotationDoesNotDisconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cpPub1, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, cpPriv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	routerHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = routerHost.Close() })
	peerRouterHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peerRouterHost.Close() })

	if err := peerRouterHost.Connect(ctx, peer.AddrInfo{ID: routerHost.ID(), Addrs: routerHost.Addrs()}); err != nil {
		t.Fatal(err)
	}
	r := &Router{
		ctx:               ctx,
		Host:              routerHost,
		trustedPublicKeys: []ed25519.PublicKey{cpPub1},
		syncTrigger:       make(chan struct{}, 1),
	}
	r.admitPeer(peerRouterHost.ID(), time.Now().Add(time.Hour))
	r.admitPeerRouter(peerRouterHost.ID())
	routerHost.SetStreamHandler(api.RevocationPushProtocolID, r.HandleRevocationPush)

	// Peer router already rotated to cpPriv2 and pushes 3 valid revocations signed by cpPriv2.
	for i := 1; i <= 3; i++ {
		d, _ := api.SubjectRevocationDigest("https://idp.example", fmt.Sprintf("user-%d", i))
		ev := &api.MeshEvent{
			Type:             api.MeshEvent_SUBJECT_REVOKED,
			QuorumEpoch:      1,
			SeqNo:            uint64(i),
			RevocationDigest: d[:],
		}
		if err := api.SignMeshEvent(ev, 0, cpPriv2, time.Now()); err != nil {
			t.Fatal(err)
		}
		raw, _ := proto.Marshal(ev)
		s, err := peerRouterHost.NewStream(ctx, routerHost.ID(), api.RevocationPushProtocolID)
		if err != nil {
			t.Fatalf("iter %d: honest peer router disconnected during rotation: %v", i, err)
		}
		_ = msgio.NewVarintWriter(s).WriteMsg(raw)
		_ = s.Close()
		time.Sleep(30 * time.Millisecond)
	}

	if r.revocationStrikes.IsBlocked(peerRouterHost.ID().String(), time.Now()) {
		t.Fatal("honest peer router must not be blocked on unknown key during rotation")
	}
	if len(routerHost.Network().ConnsToPeer(peerRouterHost.ID())) == 0 {
		t.Fatal("honest peer router must remain connected during key rotation")
	}
	select {
	case <-r.syncTrigger:
	default:
		t.Fatal("expected unknown signing key from peer router to trigger async /keys sync")
	}
}

func TestRouterEvictsAdmittedPeerOnSubjectAndHWKeyRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	routerHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = routerHost.Close() })
	memberHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = memberHost.Close() })
	if err := memberHost.Connect(ctx, peer.AddrInfo{ID: routerHost.ID(), Addrs: routerHost.Addrs()}); err != nil {
		t.Fatal(err)
	}

	r := &Router{
		ctx:               ctx,
		Host:              routerHost,
		trustedPublicKeys: []ed25519.PublicKey{cpPub},
		records:           newRecordStore(time.Minute),
	}
	aliceDigest, err := api.SubjectRevocationDigest("https://idp.example", "alice")
	if err != nil {
		t.Fatal(err)
	}
	r.admitPeer(memberHost.ID(), time.Now().Add(time.Hour))
	r.credentials.Store(memberHost.ID(), memberCredential{
		peerIDs:        []string{memberHost.ID().String()},
		subjectDigests: [][sha256.Size]byte{aliceDigest},
	})

	ev := &api.MeshEvent{
		Type:                 api.MeshEvent_SUBJECT_REVOKED,
		QuorumEpoch:          1,
		SeqNo:                1,
		RevocationDigest:     aliceDigest[:],
		RevocationExpireTime: timestamppb.New(time.Now().Add(time.Hour)),
	}
	if err := api.SignMeshEvent(ev, 0, cpPriv, time.Now()); err != nil {
		t.Fatal(err)
	}
	if applied, err := r.applyVerifiedRevocationEvent(ev); err != nil || !applied {
		t.Fatalf("applyVerifiedRevocationEvent = (%v, %v)", applied, err)
	}
	if r.isPeerAuthenticated(memberHost.ID()) {
		t.Fatal("admitted peer with revoked subject was not evicted from authenticatedPeers")
	}
	if len(routerHost.Network().ConnsToPeer(memberHost.ID())) != 0 {
		t.Fatal("admitted peer with revoked subject was not disconnected")
	}
}
