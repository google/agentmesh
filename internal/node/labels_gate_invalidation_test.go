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

package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/google/agentmesh/api"
)

// A cached label-gate verdict names a (peer, requirement, floor, service)
// tuple, but the publish grants that decide it live in the mesh policy and are
// not part of that key. A policy update that withdraws a grant must therefore
// drop the verdicts rather than let callers keep reaching the provider until
// the TTL expires.
func TestSyncMeshPolicyPurgesLabelGateVerdicts(t *testing.T) {
	tests := []struct {
		name        string
		firstRules  []string
		secondRules []string
		wantPurged  bool
	}{
		{
			name:        "a changed policy drops cached verdicts",
			firstRules:  []string{`publish("node", "mcp://calc") <- true`},
			secondRules: []string{`publish("node", "other://svc") <- true`},
			wantPurged:  true,
		},
		{
			name:        "an unchanged policy keeps them",
			firstRules:  []string{`publish("node", "mcp://calc") <- true`},
			secondRules: []string{`publish("node", "mcp://calc") <- true`},
			wantPurged:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "unused", http.StatusInternalServerError)
			}))
			defer server.Close()

			node, cpPriv := newPolicySyncNode(t, tt.firstRules)
			// First sync establishes the baseline policy.
			syncPolicy(t, node, cpPriv, 1, tt.firstRules)

			key := labelGateKey(peer.ID("provider"), nil, nil) + "=svc=mcp://calc"
			now := time.Now()
			node.peerLabelGate.Add(key, struct{}{}, now.Add(labelGateTTL), tokenCacheTags{}, now)
			if _, ok := node.peerLabelGate.GetWithMargin(key, now, 0, nil); !ok {
				t.Fatal("precondition: the verdict should be cached before the policy changes")
			}

			secondEpoch := uint64(1)
			if tt.wantPurged {
				secondEpoch = 2
			}
			syncPolicy(t, node, cpPriv, secondEpoch, tt.secondRules)

			_, cached := node.peerLabelGate.GetWithMargin(key, now, 0, nil)
			if cached == tt.wantPurged {
				t.Fatalf("verdict cached = %v after a policy sync, want cached = %v", cached, !tt.wantPurged)
			}
		})
	}
}

// SetManagedPolicy changes the egress floor. The floor is part of the verdict
// key, so stale entries would never match again; purging keeps the invariant
// that no verdict outlives the policy it was reached under.
func TestSetManagedPolicyPurgesLabelGateVerdicts(t *testing.T) {
	node, _ := newPolicySyncNode(t, nil)

	key := labelGateKey(peer.ID("provider"), nil, nil) + "=svc=mcp://calc"
	now := time.Now()
	node.peerLabelGate.Add(key, struct{}{}, now.Add(labelGateTTL), tokenCacheTags{}, now)

	node.SetManagedPolicy(&api.ManagedPolicy{})

	if _, cached := node.peerLabelGate.GetWithMargin(key, now, 0, nil); cached {
		t.Fatal("a managed-policy change must drop cached label-gate verdicts")
	}
}

// newPolicySyncNode builds the smallest node syncMeshPolicy needs: a store with
// a control-plane URL, a cached identity, and a trusted control-plane signing key.
func newPolicySyncNode(t *testing.T, rules []string) (*AgentMeshNode, ed25519.PrivateKey) {
	t.Helper()
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cache := newIndexedTokenCache[struct{}](labelGateCacheSize)
	node := &AgentMeshNode{
		Store:         store,
		peerLabelGate: cache,
		trustedKeys:   []TrustedKey{{Key: cpPub}},
	}
	node.SetIdentityCache([]byte("identity"))
	return node, cpPriv
}

// syncPolicy points the node at a control plane answering with a signed policy
// response at epoch and runs one policy sync. The URL is rewritten on each call
// so a test can change the policy between syncs.
func syncPolicy(t *testing.T, node *AgentMeshNode, cpPriv ed25519.PrivateKey, epoch uint64, rules []string) {
	t.Helper()
	resp := &api.PolicyConfigGetResponse{DatalogRules: rules}
	if err := api.SignPolicyResponse(resp, epoch, 0, cpPriv, time.Now()); err != nil {
		t.Fatalf("SignPolicyResponse: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/policies", protoHandler(t, resp))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	if err := node.Store.SaveControlPlaneURL(server.URL); err != nil {
		t.Fatal(err)
	}
	if err := node.syncMeshPolicy(context.Background()); err != nil {
		t.Fatalf("syncMeshPolicy: %v", err)
	}
}

func TestIndexedTokenCachePurgeClearsEntriesAndSecondaryIndices(t *testing.T) {
	now := time.Now()
	c := newIndexedTokenCache[string](8)
	var subj, hw [32]byte
	subj[0] = 1
	hw[0] = 2
	c.Add("k1", "v1", now.Add(time.Hour), tokenCacheTags{
		PeerIDs:        []string{"peer-1"},
		SubjectDigests: [][32]byte{subj},
		BiscuitIDs:     []string{"bid-1"},
		HWKeyHashes:    [][32]byte{hw},
	}, now)
	c.Add("k2", "v2", now.Add(time.Hour), tokenCacheTags{PeerIDs: []string{"peer-2"}}, now)

	c.Purge()

	if got := c.Len(); got != 0 {
		t.Fatalf("Len() after Purge = %d, want 0", got)
	}
	if n := c.PurgeByPeer("peer-1"); n != 0 {
		t.Fatalf("PurgeByPeer after Purge = %d, want 0", n)
	}
	if n := c.PurgeBySubject(subj); n != 0 {
		t.Fatalf("PurgeBySubject after Purge = %d, want 0", n)
	}
	if n := c.PurgeByBiscuitID("bid-1"); n != 0 {
		t.Fatalf("PurgeByBiscuitID after Purge = %d, want 0", n)
	}
	if n := c.PurgeByHWKey(hw); n != 0 {
		t.Fatalf("PurgeByHWKey after Purge = %d, want 0", n)
	}
}
