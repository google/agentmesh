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
	"container/list"
	"errors"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

type ttlExpNode[K comparable] struct {
	key       K
	expiresAt time.Time
}

type ttlEntry[V any] struct {
	value     V
	expiresAt time.Time
	expElem   *list.Element
}

// TTLCache is a concurrency-safe, capacity-bounded LRU cache with lazy
// per-entry TTL expiration and zero background goroutines.
//
// Expiration order is tracked in a dedicated doubly-linked list decoupled from
// LRU recency so promoting an entry via GetAt never blocks O(1) amortized
// pruning of expired entries.
//
// Unlike hashicorp/golang-lru/v2/expirable.NewLRU (which starts a ticker
// goroutine with no Close method), TTLCache checks expiration lazily against a
// caller-supplied clock so tests stay deterministic and short-lived instances
// never leak goroutines.
type TTLCache[K comparable, V any] struct {
	mu         sync.Mutex
	lru        *simplelru.LRU[K, ttlEntry[V]]
	expiryList *list.List // front = latest expiresAt, back = earliest expiresAt
	ttl        time.Duration
}

// NewTTLCache creates a bounded TTLCache holding at most size entries, each
// valid for ttl. If onEvict is non-nil, it is invoked whenever an entry is
// removed due to capacity eviction, expiration pruning, Remove, or TakeAt.
func NewTTLCache[K comparable, V any](size int, ttl time.Duration, onEvict func(K, V)) (*TTLCache[K, V], error) {
	if size <= 0 {
		return nil, errors.New("ttlcache size must be positive")
	}
	if ttl <= 0 {
		return nil, errors.New("ttlcache ttl must be positive")
	}
	c := &TTLCache[K, V]{
		expiryList: list.New(),
		ttl:        ttl,
	}
	evictCb := func(k K, ent ttlEntry[V]) {
		if ent.expElem != nil {
			c.expiryList.Remove(ent.expElem)
		}
		if onEvict != nil {
			onEvict(k, ent.value)
		}
	}
	l, err := simplelru.NewLRU[K, ttlEntry[V]](size, evictCb)
	if err != nil {
		return nil, err
	}
	c.lru = l
	return c, nil
}

func (c *TTLCache[K, V]) pruneExpiredLocked(now time.Time) {
	for {
		elem := c.expiryList.Back()
		if elem == nil {
			break
		}
		node := elem.Value.(ttlExpNode[K])
		if now.Before(node.expiresAt) {
			break
		}
		if !c.lru.Remove(node.key) {
			c.expiryList.Remove(elem)
		}
	}
}

func (c *TTLCache[K, V]) insertExpLocked(key K, expiresAt time.Time) *list.Element {
	node := ttlExpNode[K]{key: key, expiresAt: expiresAt}
	for e := c.expiryList.Front(); e != nil; e = e.Next() {
		if !expiresAt.Before(e.Value.(ttlExpNode[K]).expiresAt) {
			return c.expiryList.InsertBefore(node, e)
		}
	}
	return c.expiryList.PushBack(node)
}

func (c *TTLCache[K, V]) addLocked(key K, value V, now time.Time) bool {
	if old, ok := c.lru.Peek(key); ok && old.expElem != nil {
		// simplelru.Add updates existing keys in place without firing evictCb.
		c.expiryList.Remove(old.expElem)
	}
	exp := now.Add(c.ttl)
	elem := c.insertExpLocked(key, exp)
	return c.lru.Add(key, ttlEntry[V]{
		value:     value,
		expiresAt: exp,
		expElem:   elem,
	})
}

// AddAt inserts or updates key with value expiring at now+ttl, pruning expired
// entries in O(1) amortized time and evicting the least-recently-used live
// entry in O(1) when full. Reports whether a capacity eviction occurred.
func (c *TTLCache[K, V]) AddAt(key K, value V, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked(now)
	return c.addLocked(key, value, now)
}

// AddIfAbsentAt atomically checks whether key is currently present and
// unexpired at now; if so, it refreshes LRU recency and returns (existing, true).
// Otherwise it inserts value expiring at now+ttl and returns (zero, false).
func (c *TTLCache[K, V]) AddIfAbsentAt(key K, value V, now time.Time) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked(now)
	if ent, ok := c.lru.Get(key); ok {
		if now.Before(ent.expiresAt) {
			return ent.value, true
		}
		c.lru.Remove(key)
	}
	c.addLocked(key, value, now)
	var zero V
	return zero, false
}

// GetAt looks up key at now, refreshing its LRU recency if present and
// unexpired without extending its expiration time. Expired entries are removed
// immediately and treated as a miss.
func (c *TTLCache[K, V]) GetAt(key K, now time.Time) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.lru.Get(key)
	if !ok {
		var zero V
		return zero, false
	}
	if !now.Before(ent.expiresAt) {
		c.lru.Remove(key)
		var zero V
		return zero, false
	}
	return ent.value, true
}

// PeekAt checks key at now without updating LRU recency or removing expired
// entries.
func (c *TTLCache[K, V]) PeekAt(key K, now time.Time) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.lru.Peek(key)
	if !ok || !now.Before(ent.expiresAt) {
		var zero V
		return zero, false
	}
	return ent.value, true
}

// Remove deletes key from the cache, returning whether it was present.
func (c *TTLCache[K, V]) Remove(key K) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Remove(key)
}

// TakeAt atomically removes and returns key if it is present and unexpired at
// now (useful for single-use handoff tokens). Expired entries are removed and
// treated as a miss. If onEvict was configured, it is invoked for both live
// consumptions and expired removals.
func (c *TTLCache[K, V]) TakeAt(key K, now time.Time) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.lru.Peek(key)
	if !ok {
		var zero V
		return zero, false
	}
	c.lru.Remove(key)
	if !now.Before(ent.expiresAt) {
		var zero V
		return zero, false
	}
	return ent.value, true
}

// PruneAt removes all entries expired at or before now in O(k) time (where k
// is the number of expired entries) and returns how many were removed.
func (c *TTLCache[K, V]) PruneAt(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	before := c.lru.Len()
	c.pruneExpiredLocked(now)
	return before - c.lru.Len()
}

// Len returns the current number of entries stored in the cache (including
// entries that have not yet been lazily expired).
func (c *TTLCache[K, V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}
