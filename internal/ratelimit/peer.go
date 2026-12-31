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

// Package ratelimit bounds how often an individual peer may make a node or
// router do pre-authentication work.
package ratelimit

import (
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	// Rate limiting defaults for peers
	PeerRateLimit = 5
	PeerBurst     = 10
)

type peerBucket struct {
	tokens float64
	last   time.Time
}

func (b *peerBucket) refill(now time.Time, limit, burst float64) {
	if now.After(b.last) {
		b.tokens += now.Sub(b.last).Seconds() * limit
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
	}
}

// PeerRateLimiter tracks rate limits per peer using an LRU cache.
type PeerRateLimiter struct {
	cache *lru.Cache[string, *peerBucket]
	limit float64
	burst int
	mu    sync.Mutex
}

// NewPeerRateLimiter creates a new PeerRateLimiter with specified cache size
// and the default pre-authentication peer rate limit and burst.
func NewPeerRateLimiter(size int) (*PeerRateLimiter, error) {
	return NewPeerRateLimiterWithRate(size, PeerRateLimit, PeerBurst)
}

// NewPeerRateLimiterWithRate creates a new PeerRateLimiter with specified cache
// size, rate limit (requests/sec), and burst size.
func NewPeerRateLimiterWithRate(size int, limit float64, burst int) (*PeerRateLimiter, error) {
	cache, err := lru.New[string, *peerBucket](size)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = PeerRateLimit
	}
	if burst <= 0 {
		burst = PeerBurst
	}
	return &PeerRateLimiter{
		cache: cache,
		limit: limit,
		burst: burst,
	}, nil
}

func (prl *PeerRateLimiter) getOrCreateLocked(peerID string, now time.Time) *peerBucket {
	bucket, ok := prl.cache.Get(peerID)
	if !ok {
		bucket = &peerBucket{
			tokens: float64(prl.burst),
			last:   now,
		}
		prl.cache.Add(peerID, bucket)
		return bucket
	}
	bucket.refill(now, prl.limit, float64(prl.burst))
	return bucket
}

// Allow checks if the peer is allowed to perform an action.
func (prl *PeerRateLimiter) Allow(peerID string) bool {
	prl.mu.Lock()
	defer prl.mu.Unlock()

	bucket := prl.getOrCreateLocked(peerID, time.Now())
	if bucket.tokens < 1 {
		return false
	}
	bucket.tokens--
	return true
}

// TryReserve atomically reserves one token for peerID if one is immediately
// available. The returned refund function restores the token if the caller
// later assigns the request to a different rate-limit bucket (for example, a
// verified Biscuit bucket for shared-NAT traffic). Returns (nil, false) when
// peerID has no immediate token available.
func (prl *PeerRateLimiter) TryReserve(peerID string) (refund func(), ok bool) {
	prl.mu.Lock()
	defer prl.mu.Unlock()

	bucket := prl.getOrCreateLocked(peerID, time.Now())
	if bucket.tokens < 1 {
		return nil, false
	}
	bucket.tokens--
	var once sync.Once
	return func() {
		once.Do(func() {
			prl.mu.Lock()
			defer prl.mu.Unlock()
			if cur, exists := prl.cache.Get(peerID); !exists || cur != bucket {
				return
			}
			burst := float64(prl.burst)
			bucket.refill(time.Now(), prl.limit, burst)
			bucket.tokens++
			if bucket.tokens > burst {
				bucket.tokens = burst
			}
		})
	}, true
}
