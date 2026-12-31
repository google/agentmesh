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

package ratelimit

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestPeerRateLimiter(t *testing.T) {
	prl, err := NewPeerRateLimiter(2) // Small size to test eviction
	if err != nil {
		t.Fatal(err)
	}

	peer1 := "peer1"
	peer2 := "peer2"
	peer3 := "peer3"

	// Test new peer
	if !prl.Allow(peer1) {
		t.Error("Expected new peer to be allowed")
	}

	// Test burst
	for i := 0; i < PeerBurst-1; i++ {
		if !prl.Allow(peer1) {
			t.Errorf("Expected burst request %d to be allowed", i)
		}
	}

	// Exceed burst
	count := 0
	for i := 0; i < 20; i++ {
		if prl.Allow(peer1) {
			count++
		}
	}
	t.Logf("Allowed %d more requests after burst loop", count)

	if count > 0 {
		t.Errorf("Expected requests exceeding burst to be rejected, but allowed %d more", count)
	}

	// Test peer2
	if !prl.Allow(peer2) {
		t.Error("Expected peer2 to be allowed")
	}

	// Test eviction
	// Current cache: peer1, peer2
	if !prl.Allow(peer3) {
		t.Error("Expected peer3 to be allowed")
	}
	// Cache should have evicted peer1 or peer2 (LRU).
	// Since we used peer1 and then peer2, peer1 is the oldest!
	// So peer1 should be evicted!

	// Let's verify peer1 was evicted by checking if it gets a new limiter (allowed again!)
	if !prl.Allow(peer1) {
		t.Error("Expected evicted peer1 to be allowed again with new limiter")
	}
}

func TestPeerRateLimiterTryReserve(t *testing.T) {
	tests := []struct {
		name      string
		consume   int
		wantToken bool
	}{
		{name: "unseen key reserves token", consume: 0, wantToken: true},
		{name: "partially consumed burst reserves token", consume: 1, wantToken: true},
		{name: "exhausted burst denies reservation", consume: 2, wantToken: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prl, err := NewPeerRateLimiterWithRate(16, 0.001, 2)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < tc.consume; i++ {
				if !prl.Allow("k") {
					t.Fatalf("Allow call %d failed unexpectedly", i)
				}
			}
			refund, ok := prl.TryReserve("k")
			if ok != tc.wantToken {
				t.Fatalf("TryReserve() ok = %v, want %v", ok, tc.wantToken)
			}
			if !tc.wantToken {
				if refund != nil {
					t.Fatalf("expected nil refund when reservation failed")
				}
				return
			}
			if refund == nil {
				t.Fatal("expected non-nil refund function on successful reservation")
			}
			// Refunding restores the exact token once (idempotent on duplicate calls).
			refund()
			refund()
			refund2, ok2 := prl.TryReserve("k")
			if !ok2 {
				t.Fatal("TryReserve() after refund failed unexpectedly")
			}
			// On consume==1 with burst==2, consuming the single refunded token
			// must leave 0 tokens available (duplicate refund must not credit +2).
			if tc.consume == 1 {
				if extraRefund, extraOK := prl.TryReserve("k"); extraOK {
					extraRefund()
					t.Fatal("duplicate refund() over-credited burst beyond ceiling")
				}
			}
			refund2()
		})
	}

	t.Run("concurrent wave stays within burst", func(t *testing.T) {
		const burst = 3
		const workers = 20
		prl, err := NewPeerRateLimiterWithRate(16, 0.001, burst)
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		var reserved atomic.Int32
		refunds := make(chan func(), workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if refund, ok := prl.TryReserve("wave"); ok {
					reserved.Add(1)
					refunds <- refund
				}
			}()
		}
		close(start)
		wg.Wait()
		close(refunds)
		if got := reserved.Load(); got != burst {
			t.Fatalf("concurrent TryReserve() succeeded %d times, want %d", got, burst)
		}
		for refund := range refunds {
			refund()
		}
		for i := 0; i < burst; i++ {
			refund, ok := prl.TryReserve("wave")
			if !ok {
				t.Fatalf("TryReserve() after refund %d failed", i)
			}
			_ = refund
		}
		if _, ok := prl.TryReserve("wave"); ok {
			t.Fatal("TryReserve() exceeded burst after re-consuming refunded tokens")
		}
	})
}
