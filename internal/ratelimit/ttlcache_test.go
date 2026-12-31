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
	"time"
)

func TestNewTTLCacheValidation(t *testing.T) {
	cases := []struct {
		name    string
		size    int
		ttl     time.Duration
		wantErr bool
	}{
		{"valid", 16, time.Second, false},
		{"zero size", 0, time.Second, true},
		{"negative size", -1, time.Second, true},
		{"zero ttl", 16, 0, true},
		{"negative ttl", 16, -time.Second, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewTTLCache[string, int](tc.size, tc.ttl, nil)
			if (err != nil) != tc.wantErr {
				t.Fatalf("NewTTLCache(%d, %v) err = %v, wantErr = %v", tc.size, tc.ttl, err, tc.wantErr)
			}
			if !tc.wantErr && c == nil {
				t.Fatal("expected non-nil cache")
			}
		})
	}
}

func TestTTLCacheLifecycleAndEviction(t *testing.T) {
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	var evicted []string
	c, err := NewTTLCache[string, int](2, 5*time.Second, func(k string, _ int) {
		evicted = append(evicted, k)
	})
	if err != nil {
		t.Fatalf("NewTTLCache: %v", err)
	}

	c.AddAt("a", 1, base)
	c.AddAt("b", 2, base.Add(time.Second))
	if c.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", c.Len())
	}

	// PeekAt does not change recency ("a" stays oldest).
	if v, ok := c.PeekAt("a", base.Add(2*time.Second)); !ok || v != 1 {
		t.Fatalf("PeekAt(a) = (%d, %v), want (1, true)", v, ok)
	}
	// GetAt refreshes "a", making "b" the oldest entry.
	if v, ok := c.GetAt("a", base.Add(2*time.Second)); !ok || v != 1 {
		t.Fatalf("GetAt(a) = (%d, %v), want (1, true)", v, ok)
	}
	// Inserting "c" must evict "b", firing onEvict("b").
	if !c.AddAt("c", 3, base.Add(2*time.Second)) {
		t.Fatal("expected capacity eviction when adding c")
	}
	if len(evicted) != 1 || evicted[0] != "b" {
		t.Fatalf("evicted = %v, want [b]", evicted)
	}

	// Expiration boundary: "a" expires at base+5s.
	if _, ok := c.PeekAt("a", base.Add(5*time.Second)); ok {
		t.Fatal("PeekAt(a) at exact expiry should miss")
	}
	if _, ok := c.GetAt("a", base.Add(5*time.Second)); ok {
		t.Fatal("GetAt(a) at exact expiry should miss and remove entry")
	}
	if len(evicted) != 2 || evicted[1] != "a" {
		t.Fatalf("evicted after expiry = %v, want [b a]", evicted)
	}

	// Explicit Remove fires onEvict and drops Len to 0.
	if !c.Remove("c") {
		t.Fatal("Remove(c) = false, want true")
	}
	if c.Remove("missing") {
		t.Fatal("Remove(missing) = true, want false")
	}
	if c.Len() != 0 {
		t.Fatalf("Len() = %d, want 0", c.Len())
	}

	// Tail pruning removes expired entries on subsequent AddAt.
	c.AddAt("old", 10, base)
	c.AddAt("fresh", 20, base.Add(6*time.Second))
	if c.Len() != 1 {
		t.Fatalf("Len() after expired tail prune = %d, want 1", c.Len())
	}
}

func TestTTLCacheConcurrentAccess(t *testing.T) {
	c, err := NewTTLCache[int, int](64, time.Minute, nil)
	if err != nil {
		t.Fatalf("NewTTLCache: %v", err)
	}
	now := time.Now()
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 200 {
				k := (id*31 + i) % 128
				c.AddAt(k, i, now)
				_, _ = c.GetAt(k, now)
				_, _ = c.PeekAt(k, now)
				if i%10 == 0 {
					c.Remove(k)
				}
			}
		}(g)
	}
	wg.Wait()
	if c.Len() > 64 {
		t.Fatalf("Len() = %d exceeds capacity 64", c.Len())
	}
}

func TestTTLCacheGetDoesNotPreventExpiryPruning(t *testing.T) {
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	var evicted []string
	c, err := NewTTLCache[string, int](2, 5*time.Second, func(k string, _ int) {
		evicted = append(evicted, k)
	})
	if err != nil {
		t.Fatalf("NewTTLCache: %v", err)
	}

	c.AddAt("a", 1, base)                    // expires at base+5s
	c.AddAt("b", 2, base.Add(4*time.Second)) // expires at base+9s

	// Promoting "a" to MRU via GetAt MUST NOT delay pruning "a" once expired.
	if v, ok := c.GetAt("a", base.Add(4500*time.Millisecond)); !ok || v != 1 {
		t.Fatalf("GetAt(a) = (%d, %v), want (1, true)", v, ok)
	}

	// At base+6s, "a" is expired and "b" is live. Adding "c" must prune "a"
	// and retain live "b" without capacity-evicting "b".
	if capEvicted := c.AddAt("c", 3, base.Add(6*time.Second)); capEvicted {
		t.Fatal("expected expired entry a to be pruned rather than capacity-evicting live b")
	}
	if _, ok := c.PeekAt("b", base.Add(6*time.Second)); !ok {
		t.Fatal("live entry b was prematurely evicted while expired zombie a remained")
	}
	if _, ok := c.PeekAt("a", base.Add(6*time.Second)); ok {
		t.Fatal("expired entry a should have been pruned")
	}
	if len(evicted) != 1 || evicted[0] != "a" {
		t.Fatalf("evicted = %v, want [a]", evicted)
	}
}

func TestTTLCacheAddIfAbsentAt(t *testing.T) {
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	c, err := NewTTLCache[string, int](8, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewTTLCache: %v", err)
	}

	if v, existed := c.AddIfAbsentAt("k", 1, base); existed || v != 0 {
		t.Fatalf("first AddIfAbsentAt = (%d, %v), want (0, false)", v, existed)
	}
	if v, existed := c.AddIfAbsentAt("k", 2, base.Add(time.Second)); !existed || v != 1 {
		t.Fatalf("second AddIfAbsentAt = (%d, %v), want (1, true)", v, existed)
	}
	// After expiration, AddIfAbsentAt inserts the new value atomically.
	if v, existed := c.AddIfAbsentAt("k", 3, base.Add(5*time.Second)); existed || v != 0 {
		t.Fatalf("post-expiry AddIfAbsentAt = (%d, %v), want (0, false)", v, existed)
	}
	if v, ok := c.PeekAt("k", base.Add(6*time.Second)); !ok || v != 3 {
		t.Fatalf("PeekAt after re-insert = (%d, %v), want (3, true)", v, ok)
	}

	// Concurrent callers racing on the same key: exactly one winner observes existed=false.
	var winners atomic.Int32
	var wg sync.WaitGroup
	now := base.Add(10 * time.Second)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, existed := c.AddIfAbsentAt("race-key", 1, now); !existed {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := winners.Load(); got != 1 {
		t.Fatalf("concurrent AddIfAbsentAt winners = %d, want 1", got)
	}
}

func TestTTLCachePruneAt(t *testing.T) {
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	var evicted []string
	c, err := NewTTLCache[string, int](8, 5*time.Second, func(k string, _ int) {
		evicted = append(evicted, k)
	})
	if err != nil {
		t.Fatalf("NewTTLCache: %v", err)
	}

	if got := c.PruneAt(base); got != 0 {
		t.Fatalf("PruneAt on empty cache = %d, want 0", got)
	}

	c.AddAt("a", 1, base)                    // expires base+5s
	c.AddAt("b", 2, base.Add(3*time.Second)) // expires base+8s
	// Promote "a" to MRU via GetAt; PruneAt must still prune it at base+5s.
	if _, ok := c.GetAt("a", base.Add(4*time.Second)); !ok {
		t.Fatal("expected GetAt(a) hit")
	}

	cases := []struct {
		name        string
		at          time.Time
		wantRemoved int
		wantLen     int
	}{
		{"before any expiry", base.Add(4 * time.Second), 0, 2},
		{"exact first expiry prunes a only", base.Add(5 * time.Second), 1, 1},
		{"after second expiry prunes b", base.Add(9 * time.Second), 1, 0},
		{"idempotent when already empty", base.Add(10 * time.Second), 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := c.PruneAt(tc.at); got != tc.wantRemoved {
				t.Fatalf("PruneAt() = %d, want %d", got, tc.wantRemoved)
			}
			if got := c.Len(); got != tc.wantLen {
				t.Fatalf("Len() = %d, want %d", got, tc.wantLen)
			}
		})
	}
	if len(evicted) != 2 || evicted[0] != "a" || evicted[1] != "b" {
		t.Fatalf("evicted = %v, want [a b]", evicted)
	}
}

func TestTTLCacheTakeAt(t *testing.T) {
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	var evictMu sync.Mutex
	var evicted []string
	c, err := NewTTLCache[string, int](8, 5*time.Second, func(k string, _ int) {
		evictMu.Lock()
		evicted = append(evicted, k)
		evictMu.Unlock()
	})
	if err != nil {
		t.Fatalf("NewTTLCache: %v", err)
	}

	// Missing key returns false.
	if v, ok := c.TakeAt("missing", base); ok || v != 0 {
		t.Fatalf("TakeAt(missing) = (%d, %v), want (0, false)", v, ok)
	}

	// Live key is returned once and removed atomically.
	c.AddAt("tok", 42, base)
	if v, ok := c.TakeAt("tok", base.Add(time.Second)); !ok || v != 42 {
		t.Fatalf("TakeAt(tok) = (%d, %v), want (42, true)", v, ok)
	}
	if _, ok := c.TakeAt("tok", base.Add(time.Second)); ok {
		t.Fatal("second TakeAt(tok) should miss after single-use consumption")
	}

	// Expired key is removed and returns miss.
	c.AddAt("old", 99, base)
	if _, ok := c.TakeAt("old", base.Add(5*time.Second)); ok {
		t.Fatal("TakeAt(old) at expiry should miss")
	}
	if c.Len() != 0 {
		t.Fatalf("Len() = %d after expired TakeAt, want 0", c.Len())
	}

	// Concurrent callers racing on a single-use token: exactly one succeeds.
	c.AddAt("race", 7, base)
	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if v, ok := c.TakeAt("race", base.Add(time.Second)); ok && v == 7 {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := winners.Load(); got != 1 {
		t.Fatalf("concurrent TakeAt winners = %d, want 1", got)
	}

	// Expiry list must already be clean after TakeAt, with no double-eviction.
	if pruned := c.PruneAt(base.Add(time.Hour)); pruned != 0 {
		t.Fatalf("PruneAt after TakeAt = %d, want 0", pruned)
	}
	evictMu.Lock()
	gotEvicted := append([]string(nil), evicted...)
	evictMu.Unlock()
	if len(gotEvicted) != 3 || gotEvicted[0] != "tok" || gotEvicted[1] != "old" || gotEvicted[2] != "race" {
		t.Fatalf("onEvict keys = %v, want [tok old race]", gotEvicted)
	}
}
