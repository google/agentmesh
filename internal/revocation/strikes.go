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
	"sync"
	"time"
)

const (
	// DefaultMaxStrikes is the number of invalid revocation signatures from a
	// peer inside DefaultStrikeWindow before the receiver disconnects it.
	DefaultMaxStrikes = 2
	// DefaultStrikeWindow is the rolling window over which strikes accumulate.
	DefaultStrikeWindow = 5 * time.Minute
	// DefaultMaxTrackedStrikePeers bounds StrikeTracker memory against Sybil
	// peer-ID flooding.
	DefaultMaxTrackedStrikePeers = 4096
)

type strikeEntry struct {
	count       int
	windowStart time.Time
	lastSeen    time.Time
}

// StrikeTracker counts invalid or malformed revocation messages per sender
// peer so pre-rate-limiter revocation handlers can disconnect flooders after
// 2 bad signatures without starving valid signed revocations. Zero-value safe.
type StrikeTracker struct {
	mu         sync.Mutex
	maxStrikes int
	window     time.Duration
	maxPeers   int
	entries    map[string]strikeEntry
}

// NewStrikeTracker constructs a StrikeTracker with custom bounds (zero values
// fall back to package defaults).
func NewStrikeTracker(maxStrikes int, window time.Duration, maxPeers int) *StrikeTracker {
	return &StrikeTracker{
		maxStrikes: maxStrikes,
		window:     window,
		maxPeers:   maxPeers,
	}
}

func (st *StrikeTracker) limits() (int, time.Duration, int) {
	maxStrikes := st.maxStrikes
	if maxStrikes <= 0 {
		maxStrikes = DefaultMaxStrikes
	}
	window := st.window
	if window <= 0 {
		window = DefaultStrikeWindow
	}
	maxPeers := st.maxPeers
	if maxPeers <= 0 {
		maxPeers = DefaultMaxTrackedStrikePeers
	}
	return maxStrikes, window, maxPeers
}

// RecordInvalid increments peerID's strike count at now and reports whether
// peerID has reached the disconnect threshold (strikes >= maxStrikes).
func (st *StrikeTracker) RecordInvalid(peerID string, now time.Time) (strikes int, shouldDisconnect bool) {
	if st == nil || peerID == "" {
		return 0, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	maxStrikes, window, maxPeers := st.limits()

	st.mu.Lock()
	defer st.mu.Unlock()
	if st.entries == nil {
		st.entries = make(map[string]strikeEntry)
	}
	ent, ok := st.entries[peerID]
	if ok && now.Sub(ent.windowStart) <= window {
		ent.count++
		ent.lastSeen = now
	} else {
		if !ok && len(st.entries) >= maxPeers {
			st.evictLocked(now, window, maxPeers)
		}
		ent = strikeEntry{count: 1, windowStart: now, lastSeen: now}
	}
	st.entries[peerID] = ent
	return ent.count, ent.count >= maxStrikes
}

// StrikeCount returns peerID's active invalid strike count in the current
// rolling window at now (0 if unseen or expired).
func (st *StrikeTracker) StrikeCount(peerID string, now time.Time) int {
	if st == nil || peerID == "" {
		return 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	_, window, _ := st.limits()

	st.mu.Lock()
	defer st.mu.Unlock()
	ent, ok := st.entries[peerID]
	if !ok {
		return 0
	}
	if now.Sub(ent.windowStart) > window {
		delete(st.entries, peerID)
		return 0
	}
	return ent.count
}

// IsBlocked reports whether peerID is currently at or above the strike
// disconnect threshold inside the active strike window.
func (st *StrikeTracker) IsBlocked(peerID string, now time.Time) bool {
	if st == nil || peerID == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	maxStrikes, window, _ := st.limits()

	st.mu.Lock()
	defer st.mu.Unlock()
	ent, ok := st.entries[peerID]
	if !ok {
		return false
	}
	if now.Sub(ent.windowStart) > window {
		delete(st.entries, peerID)
		return false
	}
	return ent.count >= maxStrikes
}

func (st *StrikeTracker) evictLocked(now time.Time, window time.Duration, maxPeers int) {
	for k, ent := range st.entries {
		if now.Sub(ent.windowStart) > window {
			delete(st.entries, k)
		}
	}
	if len(st.entries) < maxPeers {
		return
	}
	// Evict the oldest inactive entry so memory remains strictly bounded.
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, ent := range st.entries {
		if first || ent.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = ent.lastSeen
			first = false
		}
	}
	if !first {
		delete(st.entries, oldestKey)
	}
}
