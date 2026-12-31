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
	"crypto/sha256"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMustNewUICache(t *testing.T) {
	tests := []struct {
		name      string
		ttl       time.Duration
		wantPanic bool
	}{
		{name: "valid positive ttl", ttl: uiHandoffTTL, wantPanic: false},
		{name: "zero ttl panics", ttl: 0, wantPanic: true},
		{name: "negative ttl panics", ttl: -time.Second, wantPanic: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				r := recover()
				if (r != nil) != tc.wantPanic {
					t.Fatalf("mustNewUICache(%v) panic = %v, wantPanic = %v", tc.ttl, r, tc.wantPanic)
				}
			}()
			c := mustNewUICache(tc.ttl)
			if c == nil {
				t.Fatalf("mustNewUICache(%v) returned nil cache", tc.ttl)
			}
		})
	}
}

func TestGatewayUIHandoffAndCookieLifecycle(t *testing.T) {
	tests := []struct {
		name       string
		setup      func(rt *GatewayRuntime) (code string)
		wantOK     bool
		wantReplay bool
	}{
		{
			name:   "empty handoff code rejected",
			setup:  func(*GatewayRuntime) string { return "" },
			wantOK: false,
		},
		{
			name:   "unknown handoff code rejected",
			setup:  func(*GatewayRuntime) string { return "nonexistent-handoff-code" },
			wantOK: false,
		},
		{
			name: "minted handoff succeeds once and replay fails",
			setup: func(rt *GatewayRuntime) string {
				code, _ := rt.MintUISession()
				return code
			},
			wantOK:     true,
			wantReplay: false,
		},
		{
			name: "expired handoff rejected and removed",
			setup: func(rt *GatewayRuntime) string {
				rt.ensureUICaches()
				code := "expired-handoff-code"
				rt.uiHandoffs.AddAt(sha256.Sum256([]byte(code)), struct{}{}, time.Now().UTC().Add(-uiHandoffTTL-time.Second))
				return code
			},
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Zero-value GatewayRuntime must lazily initialize UI caches.
			rt := &GatewayRuntime{}
			code := tc.setup(rt)

			cookie, exp, ok := rt.exchangeUIHandoff(code)
			if ok != tc.wantOK {
				t.Fatalf("exchangeUIHandoff ok = %v, want %v", ok, tc.wantOK)
			}
			if !tc.wantOK {
				if cookie != "" || !exp.IsZero() {
					t.Fatalf("failed exchange returned cookie=%q exp=%v", cookie, exp)
				}
				if rt.uiHandoffs != nil && rt.uiHandoffs.Len() != 0 {
					t.Fatalf("uiHandoffs.Len() = %d, want 0 after rejected/expired exchange", rt.uiHandoffs.Len())
				}
				return
			}

			if cookie == "" || cookie == code {
				t.Fatalf("expected distinct non-empty cookie, got %q", cookie)
			}
			if !rt.validUICookie(cookie) {
				t.Fatal("validUICookie(minted cookie) = false, want true")
			}
			if rt.validUICookie("") || rt.validUICookie("unknown-cookie") {
				t.Fatal("validUICookie accepted empty or unknown cookie")
			}
			if _, _, replayOK := rt.exchangeUIHandoff(code); replayOK != tc.wantReplay {
				t.Fatalf("replay exchangeUIHandoff ok = %v, want %v", replayOK, tc.wantReplay)
			}
		})
	}

	t.Run("expired cookie rejected and evicted", func(t *testing.T) {
		rt := &GatewayRuntime{}
		rt.ensureUICaches()
		raw := "expired-cookie-token"
		rt.uiCookies.AddAt(sha256.Sum256([]byte(raw)), struct{}{}, time.Now().UTC().Add(-uiSessionTTL-time.Second))
		if rt.validUICookie(raw) {
			t.Fatal("validUICookie accepted expired cookie")
		}
		if got := rt.uiCookies.Len(); got != 0 {
			t.Fatalf("uiCookies.Len() = %d after expired lookup, want 0", got)
		}
	})
}

func TestGatewayUIExchangeConcurrentSingleUse(t *testing.T) {
	rt := &GatewayRuntime{}
	code, _ := rt.MintUISession()

	const workers = 32
	var wins atomic.Int32
	var winningCookie atomic.Value
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			<-start
			if cookie, _, ok := rt.exchangeUIHandoff(code); ok {
				wins.Add(1)
				winningCookie.Store(cookie)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := wins.Load(); got != 1 {
		t.Fatalf("concurrent exchange wins = %d, want exactly 1", got)
	}
	if got := rt.uiHandoffs.Len(); got != 0 {
		t.Fatalf("uiHandoffs.Len() = %d, want 0", got)
	}
	cookie, _ := winningCookie.Load().(string)
	if !rt.validUICookie(cookie) {
		t.Fatal("winning cookie should be valid")
	}
}

func TestGatewayUICacheCapacityBounds(t *testing.T) {
	rt := &GatewayRuntime{}
	const total = maxUISessions + 16

	codes := make([]string, total)
	for i := range total {
		codes[i], _ = rt.MintUISession()
	}
	if got := rt.uiHandoffs.Len(); got != maxUISessions {
		t.Fatalf("uiHandoffs.Len() = %d, want %d", got, maxUISessions)
	}
	// Oldest handoff must have been evicted; newest must succeed.
	if _, _, ok := rt.exchangeUIHandoff(codes[0]); ok {
		t.Fatal("oldest handoff beyond maxUISessions should have been evicted")
	}
	if _, _, ok := rt.exchangeUIHandoff(codes[total-1]); !ok {
		t.Fatal("newest handoff within maxUISessions should exchange cleanly")
	}

	cookies := make([]string, 0, total)
	for range total {
		code, _ := rt.MintUISession()
		cookie, _, ok := rt.exchangeUIHandoff(code)
		if !ok {
			t.Fatal("freshly minted handoff should exchange cleanly")
		}
		cookies = append(cookies, cookie)
	}
	if got := rt.uiCookies.Len(); got != maxUISessions {
		t.Fatalf("uiCookies.Len() = %d, want %d", got, maxUISessions)
	}
	if rt.validUICookie(cookies[0]) {
		t.Fatal("oldest cookie beyond maxUISessions should have been evicted")
	}
	if !rt.validUICookie(cookies[len(cookies)-1]) {
		t.Fatal("newest cookie should remain valid")
	}
}

func TestGatewayStateCollectorPrunesExpiredUICookies(t *testing.T) {
	rt := &GatewayRuntime{}
	rt.ensureUICaches()

	now := time.Now().UTC()
	// Insert live entries first, then an already-expired entry at a past
	// timestamp so AddAt does not prune it before Collect runs.
	rt.uiCookies.AddAt(sha256.Sum256([]byte("live-1")), struct{}{}, now)
	rt.uiCookies.AddAt(sha256.Sum256([]byte("live-2")), struct{}{}, now)
	rt.uiCookies.AddAt(sha256.Sum256([]byte("expired-1")), struct{}{}, now.Add(-uiSessionTTL-time.Minute))
	if got := rt.uiCookies.Len(); got != 3 {
		t.Fatalf("uiCookies.Len() before Gather = %d, want 3", got)
	}

	families, err := rt.metricsGatherer().Gather()
	if err != nil {
		t.Fatalf("Gather() error: %v", err)
	}

	var gotGauge float64
	found := false
	for _, mf := range families {
		if mf.GetName() == "agentmesh_gateway_ui_sessions" {
			found = true
			if len(mf.GetMetric()) != 1 {
				t.Fatalf("agentmesh_gateway_ui_sessions metric count = %d, want 1", len(mf.GetMetric()))
			}
			gotGauge = mf.GetMetric()[0].GetGauge().GetValue()
		}
	}
	if !found {
		t.Fatal("agentmesh_gateway_ui_sessions metric not found")
	}
	if gotGauge != 2 {
		t.Fatalf("agentmesh_gateway_ui_sessions = %v, want 2", gotGauge)
	}
	if got := rt.uiCookies.Len(); got != 2 {
		t.Fatalf("uiCookies.Len() = %d after Gather prune, want 2", got)
	}
}
