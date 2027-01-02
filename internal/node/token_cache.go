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
	"slices"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

type tokenCacheTags struct {
	PeerIDs        []string
	SubjectDigests [][sha256.Size]byte
	BiscuitIDs     []string
	HWKeyHashes    [][sha256.Size]byte
	RootKeyIDs     []uint32
}

func cloneTokenCacheTags(in tokenCacheTags) tokenCacheTags {
	return tokenCacheTags{
		PeerIDs:        slices.Clone(in.PeerIDs),
		SubjectDigests: slices.Clone(in.SubjectDigests),
		BiscuitIDs:     slices.Clone(in.BiscuitIDs),
		HWKeyHashes:    slices.Clone(in.HWKeyHashes),
		RootKeyIDs:     slices.Clone(in.RootKeyIDs),
	}
}

type cachedTokenEntry[V any] struct {
	value    V
	expiry   time.Time
	cachedAt time.Time
	tags     tokenCacheTags
}

// indexedTokenCache wraps a bounded LRU token cache with O(k) secondary
// indices across peer IDs, targeted subject digests, Biscuit revocation IDs,
// and hardware key hashes so revocations and hardware-tier downgrades purge
// ONLY matching entries synchronously without affecting co-located tenants.
type indexedTokenCache[V any] struct {
	mu        sync.Mutex
	lru       *lru.Cache[string, *cachedTokenEntry[V]]
	byPeer    map[string]map[string]struct{}
	bySubject map[[sha256.Size]byte]map[string]struct{}
	byBiscuit map[string]map[string]struct{}
	byHWKey   map[[sha256.Size]byte]map[string]struct{}
	byRootKey map[uint32]map[string]struct{}
}

func newIndexedTokenCache[V any](capacity int) *indexedTokenCache[V] {
	if capacity <= 0 {
		capacity = 1024
	}
	c := &indexedTokenCache[V]{
		byPeer:    make(map[string]map[string]struct{}),
		bySubject: make(map[[sha256.Size]byte]map[string]struct{}),
		byBiscuit: make(map[string]map[string]struct{}),
		byHWKey:   make(map[[sha256.Size]byte]map[string]struct{}),
		byRootKey: make(map[uint32]map[string]struct{}),
	}
	// onEvict is called while c.mu is held by Add/Remove/Purge; it must not lock c.mu.
	cache, _ := lru.NewWithEvict[string, *cachedTokenEntry[V]](capacity, func(key string, ent *cachedTokenEntry[V]) {
		if ent != nil {
			c.unindexLocked(key, ent.tags)
		}
	})
	c.lru = cache
	return c
}

func (c *indexedTokenCache[V]) indexLocked(key string, tags tokenCacheTags) {
	for _, pid := range tags.PeerIDs {
		if pid == "" {
			continue
		}
		set := c.byPeer[pid]
		if set == nil {
			set = make(map[string]struct{})
			c.byPeer[pid] = set
		}
		set[key] = struct{}{}
	}
	for _, d := range tags.SubjectDigests {
		set := c.bySubject[d]
		if set == nil {
			set = make(map[string]struct{})
			c.bySubject[d] = set
		}
		set[key] = struct{}{}
	}
	for _, bid := range tags.BiscuitIDs {
		if bid == "" {
			continue
		}
		set := c.byBiscuit[bid]
		if set == nil {
			set = make(map[string]struct{})
			c.byBiscuit[bid] = set
		}
		set[key] = struct{}{}
	}
	for _, h := range tags.HWKeyHashes {
		set := c.byHWKey[h]
		if set == nil {
			set = make(map[string]struct{})
			c.byHWKey[h] = set
		}
		set[key] = struct{}{}
	}
	for _, kid := range tags.RootKeyIDs {
		set := c.byRootKey[kid]
		if set == nil {
			set = make(map[string]struct{})
			c.byRootKey[kid] = set
		}
		set[key] = struct{}{}
	}
}

func (c *indexedTokenCache[V]) unindexLocked(key string, tags tokenCacheTags) {
	for _, pid := range tags.PeerIDs {
		if set := c.byPeer[pid]; set != nil {
			delete(set, key)
			if len(set) == 0 {
				delete(c.byPeer, pid)
			}
		}
	}
	for _, d := range tags.SubjectDigests {
		if set := c.bySubject[d]; set != nil {
			delete(set, key)
			if len(set) == 0 {
				delete(c.bySubject, d)
			}
		}
	}
	for _, bid := range tags.BiscuitIDs {
		if set := c.byBiscuit[bid]; set != nil {
			delete(set, key)
			if len(set) == 0 {
				delete(c.byBiscuit, bid)
			}
		}
	}
	for _, h := range tags.HWKeyHashes {
		if set := c.byHWKey[h]; set != nil {
			delete(set, key)
			if len(set) == 0 {
				delete(c.byHWKey, h)
			}
		}
	}
	for _, kid := range tags.RootKeyIDs {
		if set := c.byRootKey[kid]; set != nil {
			delete(set, key)
			if len(set) == 0 {
				delete(c.byRootKey, kid)
			}
		}
	}
}

// Get returns a cached entry only if it has >10s remaining before expiry AND
// isRevoked reports false. Expired or revoked entries are synchronously
// removed from both the LRU and all secondary indices.
func (c *indexedTokenCache[V]) Get(key string, now time.Time, isRevoked func(tags tokenCacheTags, cachedAt time.Time) bool) (V, bool) {
	return c.GetWithMargin(key, now, 10*time.Second, isRevoked)
}

// GetWithMargin returns a cached entry only if ent.expiry is strictly after
// now.Add(minRemaining) AND isRevoked reports false.
func (c *indexedTokenCache[V]) GetWithMargin(key string, now time.Time, minRemaining time.Duration, isRevoked func(tags tokenCacheTags, cachedAt time.Time) bool) (V, bool) {
	var zero V
	if c == nil || c.lru == nil {
		return zero, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.lru.Get(key)
	if !ok || ent == nil {
		return zero, false
	}
	if !ent.expiry.After(now.Add(minRemaining)) || (isRevoked != nil && isRevoked(ent.tags, ent.cachedAt)) {
		c.lru.Remove(key)
		return zero, false
	}
	return ent.value, true
}

func (c *indexedTokenCache[V]) Add(key string, val V, expiry time.Time, tags tokenCacheTags, now time.Time) {
	if c == nil || c.lru == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	cloned := cloneTokenCacheTags(tags)
	c.mu.Lock()
	defer c.mu.Unlock()
	if prev, ok := c.lru.Peek(key); ok && prev != nil {
		c.unindexLocked(key, prev.tags)
	}
	c.lru.Add(key, &cachedTokenEntry[V]{
		value:    val,
		expiry:   expiry,
		cachedAt: now,
		tags:     cloned,
	})
	c.indexLocked(key, cloned)
}

// AddIfNotRevoked atomically checks isRevoked under the cache mutex before
// inserting val with cachedAt, closing the in-flight RPC TOCTOU window between
// concurrent PurgeBy* calls and cache insertion. Returns false without caching
// if isRevoked reports true.
func (c *indexedTokenCache[V]) AddIfNotRevoked(key string, val V, expiry time.Time, tags tokenCacheTags, cachedAt time.Time, isRevoked func(tags tokenCacheTags, cachedAt time.Time) bool) bool {
	if cachedAt.IsZero() {
		cachedAt = time.Now()
	}
	cloned := cloneTokenCacheTags(tags)
	if c == nil || c.lru == nil {
		return isRevoked == nil || !isRevoked(cloned, cachedAt)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if isRevoked != nil && isRevoked(cloned, cachedAt) {
		c.lru.Remove(key)
		return false
	}
	if prev, ok := c.lru.Peek(key); ok && prev != nil {
		c.unindexLocked(key, prev.tags)
	}
	c.lru.Add(key, &cachedTokenEntry[V]{
		value:    val,
		expiry:   expiry,
		cachedAt: cachedAt,
		tags:     cloned,
	})
	c.indexLocked(key, cloned)
	return true
}

func (c *indexedTokenCache[V]) Remove(key string) {
	if c == nil || c.lru == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lru.Remove(key)
}

// Purge clears every cached entry and all secondary indices.
func (c *indexedTokenCache[V]) Purge() {
	if c == nil || c.lru == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lru.Purge()
	clear(c.byPeer)
	clear(c.bySubject)
	clear(c.byBiscuit)
	clear(c.byHWKey)
	clear(c.byRootKey)
}

func (c *indexedTokenCache[V]) purgeKeySetLocked(keys map[string]struct{}) int {
	if len(keys) == 0 {
		return 0
	}
	// Copy keys before removing because lru.Remove triggers onEvict -> unindexLocked.
	list := make([]string, 0, len(keys))
	for k := range keys {
		list = append(list, k)
	}
	for _, k := range list {
		c.lru.Remove(k)
	}
	return len(list)
}

func (c *indexedTokenCache[V]) PurgeByPeer(peerID string) int {
	if c == nil || peerID == "" {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.purgeKeySetLocked(c.byPeer[peerID])
}

func (c *indexedTokenCache[V]) PurgeBySubject(digest [sha256.Size]byte) int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.purgeKeySetLocked(c.bySubject[digest])
}

func (c *indexedTokenCache[V]) PurgeByBiscuitID(rawID string) int {
	if c == nil || rawID == "" {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.purgeKeySetLocked(c.byBiscuit[rawID])
}

func (c *indexedTokenCache[V]) PurgeByHWKey(hwKeyHash [sha256.Size]byte) int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.purgeKeySetLocked(c.byHWKey[hwKeyHash])
}

func (c *indexedTokenCache[V]) PurgeByIntermediateKey(keyID uint32) int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.purgeKeySetLocked(c.byRootKey[keyID])
}

func (c *indexedTokenCache[V]) Len() int {
	if c == nil || c.lru == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}
