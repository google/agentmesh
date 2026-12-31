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
	"net"
	"slices"
	"sync"

	"github.com/google/agentmesh/api"
)

type activeStreamEntry struct {
	id            uint64
	tags          tokenCacheTags
	taintDomainID uint64
	flowRoles     []api.FlowRole
	closeFn       func()
}

// activeStreamTracker tracks live streams (MCP pass-through sessions, egress
// tunnels, HTTP/2 & WebSocket proxies) indexed by peer ID, targeted subject
// digest, Biscuit revocation ID, hardware key hash, and OS/enclave
// TaintDomainID + FlowRoles so revocation and pre-delivery taint barriers
// terminate ONLY matching streams synchronously without disturbing unrelated
// tenants or control flows. Zero-value safe.
type activeStreamTracker struct {
	mu            sync.Mutex
	nextID        uint64
	entries       map[uint64]*activeStreamEntry
	byPeer        map[string]map[uint64]struct{}
	bySubject     map[[sha256.Size]byte]map[uint64]struct{}
	byBiscuit     map[string]map[uint64]struct{}
	byHWKey       map[[sha256.Size]byte]map[uint64]struct{}
	byRootKey     map[uint32]map[uint64]struct{}
	byTaintDomain map[uint64]map[uint64]struct{}
}

// Register tracks an active stream and returns an idempotent unregister hook.
func (t *activeStreamTracker) Register(tags tokenCacheTags, closeFn func()) func() {
	return t.RegisterFlow(tags, 0, nil, closeFn)
}

// RegisterFlow tracks an active stream together with its TaintDomainID and
// destination FlowRoles so a synchronous pre-delivery taint barrier can hard-RST
// all pre-opened EXTERNAL_EGRESS / UNTRUSTED_INPUT / PRIVILEGED_WRITE streams
// for that domain before byte 0 of PRIVATE_DATA or UNTRUSTED_INPUT is delivered.
func (t *activeStreamTracker) RegisterFlow(tags tokenCacheTags, taintDomainID uint64, flowRoles []api.FlowRole, closeFn func()) func() {
	if t == nil || closeFn == nil {
		return func() {}
	}
	var closeOnce sync.Once
	safeClose := func() {
		closeOnce.Do(closeFn)
	}
	cloned := cloneTokenCacheTags(tags)
	clonedRoles := slices.Clone(flowRoles)

	t.mu.Lock()
	t.nextID++
	id := t.nextID
	if t.entries == nil {
		t.entries = make(map[uint64]*activeStreamEntry)
		t.byPeer = make(map[string]map[uint64]struct{})
		t.bySubject = make(map[[sha256.Size]byte]map[uint64]struct{})
		t.byBiscuit = make(map[string]map[uint64]struct{})
		t.byHWKey = make(map[[sha256.Size]byte]map[uint64]struct{})
		t.byRootKey = make(map[uint32]map[uint64]struct{})
		t.byTaintDomain = make(map[uint64]map[uint64]struct{})
	}
	ent := &activeStreamEntry{
		id:            id,
		tags:          cloned,
		taintDomainID: taintDomainID,
		flowRoles:     clonedRoles,
		closeFn:       safeClose,
	}
	t.entries[id] = ent
	for _, pid := range cloned.PeerIDs {
		if pid == "" {
			continue
		}
		set := t.byPeer[pid]
		if set == nil {
			set = make(map[uint64]struct{})
			t.byPeer[pid] = set
		}
		set[id] = struct{}{}
	}
	for _, d := range cloned.SubjectDigests {
		set := t.bySubject[d]
		if set == nil {
			set = make(map[uint64]struct{})
			t.bySubject[d] = set
		}
		set[id] = struct{}{}
	}
	for _, bid := range cloned.BiscuitIDs {
		if bid == "" {
			continue
		}
		set := t.byBiscuit[bid]
		if set == nil {
			set = make(map[uint64]struct{})
			t.byBiscuit[bid] = set
		}
		set[id] = struct{}{}
	}
	for _, h := range cloned.HWKeyHashes {
		set := t.byHWKey[h]
		if set == nil {
			set = make(map[uint64]struct{})
			t.byHWKey[h] = set
		}
		set[id] = struct{}{}
	}
	for _, kid := range cloned.RootKeyIDs {
		set := t.byRootKey[kid]
		if set == nil {
			set = make(map[uint64]struct{})
			t.byRootKey[kid] = set
		}
		set[id] = struct{}{}
	}
	if len(clonedRoles) > 0 {
		set := t.byTaintDomain[taintDomainID]
		if set == nil {
			set = make(map[uint64]struct{})
			t.byTaintDomain[taintDomainID] = set
		}
		set[id] = struct{}{}
	}
	t.mu.Unlock()

	var unregOnce sync.Once
	return func() {
		unregOnce.Do(func() {
			t.mu.Lock()
			t.removeLocked(id)
			t.mu.Unlock()
		})
	}
}

func (t *activeStreamTracker) removeLocked(id uint64) *activeStreamEntry {
	ent, ok := t.entries[id]
	if !ok {
		return nil
	}
	delete(t.entries, id)
	for _, pid := range ent.tags.PeerIDs {
		if set := t.byPeer[pid]; set != nil {
			delete(set, id)
			if len(set) == 0 {
				delete(t.byPeer, pid)
			}
		}
	}
	for _, d := range ent.tags.SubjectDigests {
		if set := t.bySubject[d]; set != nil {
			delete(set, id)
			if len(set) == 0 {
				delete(t.bySubject, d)
			}
		}
	}
	for _, bid := range ent.tags.BiscuitIDs {
		if set := t.byBiscuit[bid]; set != nil {
			delete(set, id)
			if len(set) == 0 {
				delete(t.byBiscuit, bid)
			}
		}
	}
	for _, h := range ent.tags.HWKeyHashes {
		if set := t.byHWKey[h]; set != nil {
			delete(set, id)
			if len(set) == 0 {
				delete(t.byHWKey, h)
			}
		}
	}
	for _, kid := range ent.tags.RootKeyIDs {
		if set := t.byRootKey[kid]; set != nil {
			delete(set, id)
			if len(set) == 0 {
				delete(t.byRootKey, kid)
			}
		}
	}
	if len(ent.flowRoles) > 0 {
		if set := t.byTaintDomain[ent.taintDomainID]; set != nil {
			delete(set, id)
			if len(set) == 0 {
				delete(t.byTaintDomain, ent.taintDomainID)
			}
		}
	}
	return ent
}

func (t *activeStreamTracker) collectAndRemove(selectSet func() map[uint64]struct{}) []func() {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	idsMap := selectSet()
	if len(idsMap) == 0 {
		t.mu.Unlock()
		return nil
	}
	ids := make([]uint64, 0, len(idsMap))
	for id := range idsMap {
		ids = append(ids, id)
	}
	callbacks := make([]func(), 0, len(ids))
	for _, id := range ids {
		if ent := t.removeLocked(id); ent != nil && ent.closeFn != nil {
			callbacks = append(callbacks, ent.closeFn)
		}
	}
	t.mu.Unlock()
	return callbacks
}

func invokeCloseCallbacks(callbacks []func()) int {
	for _, fn := range callbacks {
		fn()
	}
	return len(callbacks)
}

func (t *activeStreamTracker) TerminateByPeer(peerID string) int {
	if t == nil || peerID == "" {
		return 0
	}
	return invokeCloseCallbacks(t.collectAndRemove(func() map[uint64]struct{} {
		return t.byPeer[peerID]
	}))
}

func (t *activeStreamTracker) TerminateBySubject(digest [sha256.Size]byte) int {
	if t == nil {
		return 0
	}
	return invokeCloseCallbacks(t.collectAndRemove(func() map[uint64]struct{} {
		return t.bySubject[digest]
	}))
}

func (t *activeStreamTracker) TerminateByBiscuitID(rawID string) int {
	if t == nil || rawID == "" {
		return 0
	}
	return invokeCloseCallbacks(t.collectAndRemove(func() map[uint64]struct{} {
		return t.byBiscuit[rawID]
	}))
}

func (t *activeStreamTracker) TerminateByHWKey(hwKeyHash [sha256.Size]byte) int {
	if t == nil {
		return 0
	}
	return invokeCloseCallbacks(t.collectAndRemove(func() map[uint64]struct{} {
		return t.byHWKey[hwKeyHash]
	}))
}

func (t *activeStreamTracker) TerminateByIntermediateKey(keyID uint32) int {
	if t == nil {
		return 0
	}
	return invokeCloseCallbacks(t.collectAndRemove(func() map[uint64]struct{} {
		return t.byRootKey[keyID]
	}))
}

// CollectByTaintDomainAndRoles atomically removes every active stream
// belonging to domainID whose FlowRoles intersect deniedRoles and returns
// their closeFn callbacks WITHOUT invoking them while holding t.mu (allowing
// the 3-phase pre-delivery taint barrier to run HardRSTConn lock-free).
func (t *activeStreamTracker) CollectByTaintDomainAndRoles(domainID uint64, deniedRoles []api.FlowRole) []func() {
	if t == nil || len(deniedRoles) == 0 {
		return nil
	}
	deniedSet := make(map[api.FlowRole]bool, len(deniedRoles))
	for _, r := range deniedRoles {
		if r != api.FlowRole_FLOW_ROLE_UNSPECIFIED {
			deniedSet[r] = true
		}
	}
	if len(deniedSet) == 0 {
		return nil
	}
	t.mu.Lock()
	idsMap := t.byTaintDomain[domainID]
	if len(idsMap) == 0 {
		t.mu.Unlock()
		return nil
	}
	var matchingIDs []uint64
	for id := range idsMap {
		ent := t.entries[id]
		if ent == nil {
			continue
		}
		for _, r := range ent.flowRoles {
			if deniedSet[r] {
				matchingIDs = append(matchingIDs, id)
				break
			}
		}
	}
	callbacks := make([]func(), 0, len(matchingIDs))
	for _, id := range matchingIDs {
		if ent := t.removeLocked(id); ent != nil && ent.closeFn != nil {
			callbacks = append(callbacks, ent.closeFn)
		}
	}
	t.mu.Unlock()
	return callbacks
}

// TerminateByTaintDomainAndRoles synchronously removes and hard-closes every
// active stream belonging to domainID whose FlowRoles intersect deniedRoles.
// Returns only after all matching closeFn callbacks have completed.
func (t *activeStreamTracker) TerminateByTaintDomainAndRoles(domainID uint64, deniedRoles []api.FlowRole) int {
	return invokeCloseCallbacks(t.CollectByTaintDomainAndRoles(domainID, deniedRoles))
}

// TerminateAll synchronously removes and hard-closes every currently tracked
// active stream (used by Stage 0 of the post-restore entropy gate to sever all
// pre-snapshot sessions before leaving the enclave frozen for reseed).
func (t *activeStreamTracker) TerminateAll() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	if len(t.entries) == 0 {
		t.mu.Unlock()
		return 0
	}
	ids := make([]uint64, 0, len(t.entries))
	for id := range t.entries {
		ids = append(ids, id)
	}
	callbacks := make([]func(), 0, len(ids))
	for _, id := range ids {
		if ent := t.removeLocked(id); ent != nil && ent.closeFn != nil {
			callbacks = append(callbacks, ent.closeFn)
		}
	}
	t.mu.Unlock()
	return invokeCloseCallbacks(callbacks)
}

// HardRSTConn forces an immediate TCP RST (SO_LINGER=0) when c wraps a
// *net.TCPConn so kernel send buffers are discarded rather than drained via
// graceful FIN, then closes c.
func HardRSTConn(c net.Conn) {
	if c == nil {
		return
	}
	curr := c
	for curr != nil {
		if tc, ok := curr.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
			break
		}
		if u, ok := curr.(interface{ Unwrap() net.Conn }); ok {
			curr = u.Unwrap()
			continue
		}
		break
	}
	_ = c.Close()
}

func (t *activeStreamTracker) ActiveCount() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

// biscuitIDKeys converts raw Biscuit revocation ID byte slices to canonical
// string keys matching internal/revocation.Store.
func biscuitIDKeys(ids [][]byte) []string {
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if len(id) == 0 {
			continue
		}
		k := string(id)
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}
