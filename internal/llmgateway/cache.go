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
	maxCorrelationCacheBytes    = 64 << 20 // 64 MiB total history byte cap
	maxCachedEntryBytes         = 4 << 20  // 4 MiB per response history entry
	maxCachedImageBytes         = 256 << 10
)

type cacheKey struct {
	sessionID string
	trustZone string
	id        string
}

type historyEntry struct {
	messages []Message
	size     int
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
	mu           sync.Mutex
	ttl          time.Duration
	maxBytes     int
	curRespBytes int
	responses    *lru.Cache[cacheKey, historyEntry]
	thoughtSigs  *lru.Cache[cacheKey, thoughtSigEntry]
}

// NewCorrelationCache allocates a bounded in-memory CorrelationCache.
func NewCorrelationCache(maxEntries int, ttl time.Duration) *CorrelationCache {
	if maxEntries <= 0 {
		maxEntries = defaultCorrelationCacheSize
	}
	if maxEntries > 100_000 {
		maxEntries = 100_000
	}
	if ttl <= 0 {
		ttl = defaultCorrelationTTL
	}
	c := &CorrelationCache{
		ttl:      ttl,
		maxBytes: maxCorrelationCacheBytes,
	}
	respCache, err := lru.NewWithEvict[cacheKey, historyEntry](maxEntries, func(_ cacheKey, v historyEntry) {
		c.curRespBytes -= v.size
		if c.curRespBytes < 0 {
			c.curRespBytes = 0
		}
	})
	if err != nil {
		panic("creating response correlation cache: " + err.Error())
	}
	sigCache, err := lru.New[cacheKey, thoughtSigEntry](maxEntries * 4)
	if err != nil {
		panic("creating thought-signature correlation cache: " + err.Error())
	}
	c.responses = respCache
	c.thoughtSigs = sigCache
	return c
}

// PutResponseHistory stores the conversation messages up to responseID under
// (sessionID, trustZone), enforcing per-entry and total byte budgets.
func (c *CorrelationCache) PutResponseHistory(sessionID, trustZone, responseID string, msgs []Message) {
	if c == nil || responseID == "" || len(msgs) == 0 {
		return
	}
	cloned, size := cloneMessagesForCache(msgs)
	if size > maxCachedEntryBytes {
		logger.Debugw("Skipping oversized response history cache entry", "session_id", sessionID, "response_id", responseID, "bytes", size)
		return
	}
	key := cacheKey{sessionID: sessionID, trustZone: trustZone, id: responseID}
	c.mu.Lock()
	defer c.mu.Unlock()
	if prev, ok := c.responses.Peek(key); ok {
		c.curRespBytes -= prev.size
	}
	for c.curRespBytes+size > c.maxBytes && c.responses.Len() > 0 {
		c.responses.RemoveOldest()
	}
	c.curRespBytes += size
	c.responses.Add(key, historyEntry{
		messages: cloned,
		size:     size,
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
	if len(sig) > maxCachedImageBytes {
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

const maxCachedBlockDepth = 16

func cloneContentBlockForCache(b ContentBlock, depth int) (ContentBlock, int) {
	if depth >= maxCachedBlockDepth {
		cp := ContentBlock{Type: ContentText, Text: "[nested content omitted from cached history]"}
		return cp, len(cp.Text) + 64
	}
	if b.Type == ContentImage && len(b.ImageData) > maxCachedImageBytes {
		// Replace huge historical images with a lightweight placeholder so
		// multi-turn Responses caches do not grow quadratically in memory.
		cp := ContentBlock{Type: ContentText, Text: "[image omitted from cached history]"}
		return cp, len(cp.Text) + 64
	}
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
	total := len(cp.Text) + len(cp.Thinking) + len(cp.Signature) + len(cp.ImageData) + len(cp.ThoughtSignature) + len(cp.ToolInput) + len(cp.ToolID) + len(cp.ToolName) + 64
	if len(b.Parts) > 0 {
		cp.Parts = make([]ContentBlock, 0, len(b.Parts))
		for _, p := range b.Parts {
			clonedPart, partBytes := cloneContentBlockForCache(p, depth+1)
			cp.Parts = append(cp.Parts, clonedPart)
			total += partBytes
		}
	}
	return cp, total
}

func cloneContentBlock(b ContentBlock, depth int) ContentBlock {
	if depth >= maxCachedBlockDepth {
		cp := b
		cp.Parts = nil
		return cp
	}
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
		cp.Parts = make([]ContentBlock, len(b.Parts))
		for i, p := range b.Parts {
			cp.Parts[i] = cloneContentBlock(p, depth+1)
		}
	}
	return cp
}

func cloneMessagesForCache(in []Message) ([]Message, int) {
	out := make([]Message, len(in))
	total := 0
	for i, m := range in {
		blocks := make([]ContentBlock, 0, len(m.Content))
		for _, b := range m.Content {
			cp, blockBytes := cloneContentBlockForCache(b, 0)
			total += blockBytes
			blocks = append(blocks, cp)
		}
		out[i] = Message{Role: m.Role, Content: blocks}
	}
	return out, total
}

func cloneMessages(in []Message) []Message {
	out := make([]Message, len(in))
	for i, m := range in {
		blocks := make([]ContentBlock, len(m.Content))
		for j, b := range m.Content {
			blocks[j] = cloneContentBlock(b, 0)
		}
		out[i] = Message{Role: m.Role, Content: blocks}
	}
	return out
}
