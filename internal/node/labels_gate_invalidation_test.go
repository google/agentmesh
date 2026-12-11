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
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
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

			node := newPolicySyncNode(t, tt.firstRules)
			// First sync establishes the baseline policy.
			syncPolicy(t, node, tt.firstRules)

			key := labelGateKey(peer.ID("provider"), nil, nil) + "=svc=mcp://calc"
			node.peerLabelGate.Add(key, time.Now().Add(labelGateTTL))
			if _, ok := node.peerLabelGate.Get(key); !ok {
				t.Fatal("precondition: the verdict should be cached before the policy changes")
			}

			syncPolicy(t, node, tt.secondRules)

			_, cached := node.peerLabelGate.Get(key)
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
	node := newPolicySyncNode(t, nil)

	key := labelGateKey(peer.ID("provider"), nil, nil) + "=svc=mcp://calc"
	node.peerLabelGate.Add(key, time.Now().Add(labelGateTTL))

	node.SetManagedPolicy(&api.ManagedPolicy{})

	if _, cached := node.peerLabelGate.Get(key); cached {
		t.Fatal("a managed-policy change must drop cached label-gate verdicts")
	}
}

// newPolicySyncNode builds the smallest node syncMeshPolicy needs: a store with
// a control-plane URL and a cached identity.
func newPolicySyncNode(t *testing.T, rules []string) *AgentMeshNode {
	t.Helper()
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	cache, err := lru.New[string, time.Time](labelGateCacheSize)
	if err != nil {
		t.Fatal(err)
	}
	node := &AgentMeshNode{Store: store, peerLabelGate: cache}
	node.SetIdentityCache([]byte("identity"))
	return node
}

// syncPolicy points the node at a control plane answering with rules and runs
// one policy sync. The URL is rewritten on each call so a test can change the
// policy between syncs.
func syncPolicy(t *testing.T, node *AgentMeshNode, rules []string) {
	t.Helper()
	resp := &api.PolicyConfigGetResponse{DatalogRules: rules}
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
