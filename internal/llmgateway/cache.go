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

package llmgateway

import (
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	defaultCorrelationCacheSize = 1000
	defaultCorrelationTTL       = 1 * time.Hour
)

type cacheKey struct {
	sessionID string
	trustZone string
	id        string
}

type historyEntry struct {
	messages []Message
	expires  time.Time
}

type thoughtSigEntry struct {
	sig     []byte
	expires time.Time
}

// CorrelationCache is a bounded, strictly in-memory LRU cache keyed by
// (session_id, trust_zone, id). It never writes prompts or signatures to disk
// and prevents cross-session IDOR and cross-zone replay when switching modes.
//
// It serves two cross-protocol needs:
//  1. Reconstructing OpenAI Responses `previous_response_id` turns when calling
//     stateless upstream providers (Anthropic, Gemini, OpenAI Chat, Mesh).
//  2. Preserving Gemini 3+ `thoughtSignature` bytes keyed by tool_call_id so
//     Claude Code and Codex CLI multi-turn tool loops do not hit HTTP 400.
type CorrelationCache struct {
	mu          sync.Mutex
	ttl         time.Duration
	responses   *lru.Cache[cacheKey, historyEntry]
	thoughtSigs *lru.Cache[cacheKey, thoughtSigEntry]
}

// NewCorrelationCache allocates a bounded in-memory CorrelationCache.
func NewCorrelationCache(maxEntries int, ttl time.Duration) *CorrelationCache {
	if maxEntries <= 0 {
		maxEntries = defaultCorrelationCacheSize
	}
	if ttl <= 0 {
		ttl = defaultCorrelationTTL
	}
	respCache, _ := lru.New[cacheKey, historyEntry](maxEntries)
	sigCache, _ := lru.New[cacheKey, thoughtSigEntry](maxEntries * 4)
	return &CorrelationCache{
		ttl:         ttl,
		responses:   respCache,
		thoughtSigs: sigCache,
	}
}

// PutResponseHistory stores the conversation messages up to responseID under
// (sessionID, trustZone).
func (c *CorrelationCache) PutResponseHistory(sessionID, trustZone, responseID string, msgs []Message) {
	if c == nil || responseID == "" || len(msgs) == 0 {
		return
	}
	cloned := cloneMessages(msgs)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.responses.Add(cacheKey{sessionID: sessionID, trustZone: trustZone, id: responseID}, historyEntry{
		messages: cloned,
		expires:  time.Now().Add(c.ttl),
	})
}

// GetResponseHistory returns the stored messages for (sessionID, trustZone, responseID).
func (c *CorrelationCache) GetResponseHistory(sessionID, trustZone, responseID string) ([]Message, bool) {
	if c == nil || responseID == "" {
		return nil, false
	}
	key := cacheKey{sessionID: sessionID, trustZone: trustZone, id: responseID}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.responses.Get(key)
	if !ok {
		return nil, false
	}
	if time.Now().After(entry.expires) {
		c.responses.Remove(key)
		return nil, false
	}
	return cloneMessages(entry.messages), true
}

// PutThoughtSignature records a Gemini thoughtSignature for a tool call ID.
func (c *CorrelationCache) PutThoughtSignature(sessionID, trustZone, toolCallID string, sig []byte) {
	if c == nil || toolCallID == "" || len(sig) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.thoughtSigs.Add(cacheKey{sessionID: sessionID, trustZone: trustZone, id: toolCallID}, thoughtSigEntry{
		sig:     append([]byte(nil), sig...),
		expires: time.Now().Add(c.ttl),
	})
}

// GetThoughtSignature returns a cached Gemini thoughtSignature for toolCallID.
func (c *CorrelationCache) GetThoughtSignature(sessionID, trustZone, toolCallID string) ([]byte, bool) {
	if c == nil || toolCallID == "" {
		return nil, false
	}
	key := cacheKey{sessionID: sessionID, trustZone: trustZone, id: toolCallID}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.thoughtSigs.Get(key)
	if !ok {
		return nil, false
	}
	if time.Now().After(entry.expires) {
		c.thoughtSigs.Remove(key)
		return nil, false
	}
	return append([]byte(nil), entry.sig...), true
}

// EvictSession removes every cached response history and thoughtSignature
// belonging to sessionID (invoked on wrap session termination).
func (c *CorrelationCache) EvictSession(sessionID string) {
	if c == nil || sessionID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range c.responses.Keys() {
		if k.sessionID == sessionID {
			c.responses.Remove(k)
		}
	}
	for _, k := range c.thoughtSigs.Keys() {
		if k.sessionID == sessionID {
			c.thoughtSigs.Remove(k)
		}
	}
}

func cloneMessages(in []Message) []Message {
	out := make([]Message, len(in))
	for i, m := range in {
		blocks := make([]ContentBlock, len(m.Content))
		for j, b := range m.Content {
			cp := b
			if len(b.ImageData) > 0 {
				cp.ImageData = append([]byte(nil), b.ImageData...)
			}
			if len(b.ThoughtSignature) > 0 {
				cp.ThoughtSignature = append([]byte(nil), b.ThoughtSignature...)
			}
			if len(b.ToolInput) > 0 {
				cp.ToolInput = append([]byte(nil), b.ToolInput...)
			}
			if len(b.Parts) > 0 {
				cp.Parts = append([]ContentBlock(nil), b.Parts...)
			}
			blocks[j] = cp
		}
		out[i] = Message{Role: m.Role, Content: blocks}
	}
	return out
}
