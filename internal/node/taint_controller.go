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
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const (
	// maxTrackedTaintDomains caps concurrent tracked TaintDomainIDs to prevent
	// unbounded memory growth under rapid container churn. Untainted domains
	// are automatically reaped once activeFlows + inflightByRole reach zero.
	maxTrackedTaintDomains = 65536

	// maxDeclassifyEpochsPerDomain caps live (unexpired) tp_declassify nonce
	// epoch records per taint domain so long-lived domains cannot grow without
	// bound while never evicting unexpired earlier-epoch entries.
	maxDeclassifyEpochsPerDomain = 256

	// maxPeerCatalogSynced caps cached remote peer catalog timestamps and
	// peer-scoped remote service flow metadata entries.
	maxPeerCatalogSynced = 1024

	// maxRemoteServicesPerPeer caps ServiceInfo entries stored per remote peer
	// catalog response to prevent memory exhaustion.
	maxRemoteServicesPerPeer = 512

	// peerCatalogMissCooldown bounds how often repeated lookups for the exact
	// same nonexistent non-egress service name on a peer trigger a fresh RPC.
	peerCatalogMissCooldown = 2 * time.Second

	// maxDeclassifyBodyBytes caps buffered outbound HTTP request bodies whose
	// exact SHA-256 digest is verified against a P-256 tp_declassify block.
	maxDeclassifyBodyBytes = 4 << 20 // 4 MiB

	// headerMeshCloneGen carries the caller enclave's monotonic clone
	// generation on declassified /libp2p-http requests so the receiving peer
	// can verify DeclassifyHTTPPayloadDigest. Stripped before upstream delivery.
	headerMeshCloneGen = "X-Mesh-Clone-Gen"
)

type domainTaintState struct {
	// stateMu is a fast, non-I/O mutex protecting domain metadata and the
	// 3-phase pre-delivery barrier counters. It is NEVER held across network
	// I/O or HardRSTConn callbacks so slow external peers can never deadlock
	// OnInboundDataBeforeDelivery.
	stateMu        sync.Mutex
	reaped         bool
	inflightCond   *sync.Cond
	inflightByRole map[api.FlowRole]int
	activeFlows    int

	// workingBiscuit is the unsealed working handle kept strictly inside
	// enclave memory so runtime taint blocks can be appended monotonically
	// while outbound wire copies are individually sealed via WireCopy.
	workingBiscuit []byte

	taintLabels map[string]bool
	deniedRoles map[api.FlowRole]bool

	lastTARLabels             map[string]bool
	lastTARRoles              map[api.FlowRole]bool
	lastAppendedWasDeclassify bool
	taintEpoch                uint64
	declassifyEpochs          map[[sha256.Size]byte]declassifyEpochEntry
}

type declassifyEpochEntry struct {
	epoch  uint64
	expiry time.Time
}

func newDomainTaintState() *domainTaintState {
	st := &domainTaintState{
		inflightByRole:   make(map[api.FlowRole]int),
		taintLabels:      make(map[string]bool),
		deniedRoles:      make(map[api.FlowRole]bool),
		lastTARLabels:    make(map[string]bool),
		lastTARRoles:     make(map[api.FlowRole]bool),
		declassifyEpochs: make(map[[sha256.Size]byte]declassifyEpochEntry),
	}
	st.inflightCond = sync.NewCond(&st.stateMu)
	return st
}

func (st *domainTaintState) totalInflightLocked() int {
	total := 0
	for _, n := range st.inflightByRole {
		total += n
	}
	return total
}

func (st *domainTaintState) hasInflightDeniedLocked(denied []api.FlowRole) bool {
	for _, r := range denied {
		if st.inflightByRole[r] > 0 {
			return true
		}
	}
	return false
}

// TaintEnclaveController enforces monotonic per-TaintDomainID data-flow
// isolation and information-flow tainting, unsealed enclave working handle /
// sealed wire-copy separation, and the deadlock-free 3-step synchronous
// pre-delivery bidirectional RST barrier. Zero-value safe.
type TaintEnclaveController struct {
	mu          sync.Mutex
	domains     map[uint64]*domainTaintState
	zeroOverlap bool
}

// SetZeroOverlap enables strict Zero-Overlap mode where reading UNTRUSTED_INPUT
// also denies subsequent access to PRIVATE_DATA.
func (c *TaintEnclaveController) SetZeroOverlap(enabled bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.zeroOverlap = enabled
	c.mu.Unlock()
}

// lockOrCreateDomain atomically returns the live domainTaintState for domainID
// with st.stateMu ALREADY LOCKED (and c.mu released), preserving the single
// global lock order c.mu -> st.stateMu. Because st.stateMu is acquired before
// c.mu is released, neither maybeReapUntainted nor the capacity sweep can reap
// st out from under the caller.
func (c *TaintEnclaveController) lockOrCreateDomain(domainID uint64) (*domainTaintState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.domains == nil {
		c.domains = make(map[uint64]*domainTaintState)
	}
	if st, ok := c.domains[domainID]; ok {
		st.stateMu.Lock()
		return st, nil
	}
	if len(c.domains) >= maxTrackedTaintDomains {
		// Sweep idle untainted domains before failing closed.
		for id, cand := range c.domains {
			cand.stateMu.Lock()
			if !cand.reaped && cand.taintEpoch == 0 && len(cand.workingBiscuit) == 0 && cand.activeFlows == 0 && cand.totalInflightLocked() == 0 {
				cand.reaped = true
				delete(c.domains, id)
			}
			cand.stateMu.Unlock()
		}
		if len(c.domains) >= maxTrackedTaintDomains {
			return nil, fmt.Errorf("%w: taint domain table capacity (%d) exhausted", identity.ErrFlowTaintDenied, maxTrackedTaintDomains)
		}
	}
	st := newDomainTaintState()
	c.domains[domainID] = st
	st.stateMu.Lock()
	return st, nil
}

// lockExistingDomain returns the live domainTaintState for domainID with
// st.stateMu ALREADY LOCKED, or nil if domainID is not currently tracked.
func (c *TaintEnclaveController) lockExistingDomain(domainID uint64) *domainTaintState {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.domains == nil {
		return nil
	}
	st, ok := c.domains[domainID]
	if !ok {
		return nil
	}
	st.stateMu.Lock()
	return st
}

func (c *TaintEnclaveController) maybeReapUntainted(domainID uint64, st *domainTaintState) {
	if c == nil || st == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if cur, ok := c.domains[domainID]; !ok || cur != st {
		return
	}
	st.stateMu.Lock()
	if !st.reaped && st.taintEpoch == 0 && len(st.workingBiscuit) == 0 && st.activeFlows == 0 && st.totalInflightLocked() == 0 {
		st.reaped = true
		delete(c.domains, domainID)
	}
	st.stateMu.Unlock()
}

// TrackedDomainCount returns the number of domains currently tracked (used in tests).
func (c *TaintEnclaveController) TrackedDomainCount() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.domains)
}

// SetWorkingBiscuit registers the unsealed working Biscuit held inside the
// enclave for domainID. Fails closed if the token is already sealed, preventing
// the TokenExchangeRequest.seal=true runtime taint lockout.
func (c *TaintEnclaveController) SetWorkingBiscuit(domainID uint64, unsealedBiscuit []byte) error {
	return c.SetWorkingBiscuitWithOptions(domainID, unsealedBiscuit, identity.InboundVerifyOptions{})
}

// SetWorkingBiscuitWithOptions registers the unsealed working Biscuit held
// inside the enclave for domainID, supporting refreshed tokens carrying valid
// Biscuit v3.3 third-party blocks.
func installWorkingBiscuitLocked(st *domainTaintState, domainID uint64, unsealedBiscuit []byte, opts identity.InboundVerifyOptions) error {
	st.workingBiscuit = slices.Clone(unsealedBiscuit)
	st.lastTARLabels = make(map[string]bool)
	st.lastTARRoles = make(map[api.FlowRole]bool)
	st.lastAppendedWasDeclassify = false
	// If the domain was already tainted prior to installing/refreshing its
	// working handle, immediately re-apply the monotonic taint floor onto the
	// new handle so token refresh cannot wash prior taint!
	if len(st.deniedRoles) > 0 || len(st.taintLabels) > 0 {
		if err := appendDomainTaintTARLocked(st, domainID, opts); err != nil {
			st.workingBiscuit = nil
			return err
		}
	}
	return nil
}

func (c *TaintEnclaveController) SetWorkingBiscuitWithOptions(domainID uint64, unsealedBiscuit []byte, opts identity.InboundVerifyOptions) error {
	if len(unsealedBiscuit) == 0 {
		return errors.New("working biscuit is empty")
	}
	sealed, err := identity.IsBiscuitSealed(unsealedBiscuit)
	if err != nil {
		return fmt.Errorf("inspect working biscuit seal state: %w", err)
	}
	if sealed {
		return errors.New("enclave working biscuit must remain unsealed so runtime taint blocks can be appended")
	}
	st, err := c.lockOrCreateDomain(domainID)
	if err != nil {
		return err
	}
	defer st.stateMu.Unlock()
	return installWorkingBiscuitLocked(st, domainID, unsealedBiscuit, opts)
}

// EnsureWorkingBiscuit lazily installs unsealedBiscuit for domainID if no
// working handle is yet bound, preserving any existing working handle and
// monotonic taint blocks under a single atomic lock acquisition.
func (c *TaintEnclaveController) EnsureWorkingBiscuit(domainID uint64, unsealedBiscuit []byte, opts identity.InboundVerifyOptions) error {
	if len(unsealedBiscuit) == 0 {
		return errors.New("working biscuit is empty")
	}
	sealed, err := identity.IsBiscuitSealed(unsealedBiscuit)
	if err != nil {
		return fmt.Errorf("inspect working biscuit seal state: %w", err)
	}
	if sealed {
		return errors.New("enclave working biscuit must remain unsealed so runtime taint blocks can be appended")
	}
	st, err := c.lockOrCreateDomain(domainID)
	if err != nil {
		return err
	}
	defer st.stateMu.Unlock()
	if len(st.workingBiscuit) > 0 {
		return nil
	}
	return installWorkingBiscuitLocked(st, domainID, unsealedBiscuit, opts)
}

// WorkingBiscuitCopy returns a copy of the enclave's unsealed working handle
// for enclave-internal operations (e.g. attaching a P-256 tp_declassify block
// before calling WireCopy). Never return this directly to untrusted workloads.
func (c *TaintEnclaveController) WorkingBiscuitCopy(domainID uint64) []byte {
	st := c.lockExistingDomain(domainID)
	if st == nil {
		return nil
	}
	defer st.stateMu.Unlock()
	return slices.Clone(st.workingBiscuit)
}

func (st *domainTaintState) pruneExpiredDeclassifyEpochsLocked(now time.Time) {
	for nk, ent := range st.declassifyEpochs {
		if !ent.expiry.IsZero() && now.After(ent.expiry) {
			delete(st.declassifyEpochs, nk)
		}
	}
}

// RecordDeclassifiedWorkingBiscuit updates domainID's enclave working handle
// after a P-256 tp_declassify block has been appended, binding ONLY newly
// appended tip tp_declassify nonces (strictly after the highest tar_block) to
// the current enclave taintEpoch without ever promoting an earlier-epoch nonce.
func (c *TaintEnclaveController) RecordDeclassifiedWorkingBiscuit(domainID uint64, unsealedWithDeclassify []byte, opts identity.InboundVerifyOptions) error {
	sealed, err := identity.IsBiscuitSealed(unsealedWithDeclassify)
	if err != nil {
		return err
	}
	if sealed {
		return errors.New("working biscuit with tp_declassify must remain unsealed")
	}
	parsed, err := identity.UnmarshalInboundWithOptions(unsealedWithDeclassify, opts)
	if err != nil {
		return fmt.Errorf("validate declassified working biscuit: %w", err)
	}
	maxTARIdx := 0
	for i := range parsed.TaskRules {
		idx := i + 1
		if i < len(parsed.TARBlockIndices) {
			idx = parsed.TARBlockIndices[i]
		}
		if idx > maxTARIdx {
			maxTARIdx = idx
		}
	}
	now := time.Now().UTC()
	var candidates []struct {
		key    [sha256.Size]byte
		expiry time.Time
	}
	for _, tp := range parsed.ThirdPartyBlocks {
		if tp == nil || tp.Kind != api.FactTPDeclassify || tp.Declassify == nil || tp.BlockIndex <= maxTARIdx {
			continue
		}
		if now.After(tp.Declassify.Expiry) || tp.Declassify.Expiry.Sub(now) > identity.MaxDeclassifyTTL+identity.HWPoPClockSkew {
			continue
		}
		candidates = append(candidates, struct {
			key    [sha256.Size]byte
			expiry time.Time
		}{key: identity.DeclassifyNonceKey(tp.KeyHash, tp.Declassify.Nonce), expiry: tp.Declassify.Expiry})
	}
	if len(candidates) == 0 {
		return errors.New("working biscuit contains no unexpired tip tp_declassify block to register")
	}
	st, err := c.lockOrCreateDomain(domainID)
	if err != nil {
		return err
	}
	reapIfIdle := false
	defer func() {
		st.stateMu.Unlock()
		if reapIfIdle {
			c.maybeReapUntainted(domainID, st)
		}
	}()
	st.pruneExpiredDeclassifyEpochsLocked(now)
	if len(st.workingBiscuit) > 0 {
		prevParsed, pErr := identity.UnmarshalInboundWithOptions(st.workingBiscuit, opts)
		if pErr != nil || prevParsed == nil {
			return fmt.Errorf("inspect existing working biscuit: %w", pErr)
		}
		if len(parsed.TaskRules) < len(prevParsed.TaskRules) {
			return fmt.Errorf("%w: declassified working biscuit regresses TAR count (%d < %d)", identity.ErrFlowTaintDenied, len(parsed.TaskRules), len(prevParsed.TaskRules))
		}
	}
	var toAdd []struct {
		key    [sha256.Size]byte
		expiry time.Time
	}
	for _, item := range candidates {
		if _, exists := st.declassifyEpochs[item.key]; exists {
			continue
		}
		toAdd = append(toAdd, item)
	}
	if len(toAdd) == 0 {
		reapIfIdle = true
		return errors.New("tip tp_declassify nonce is already registered for this domain")
	}
	if len(st.declassifyEpochs)+len(toAdd) > maxDeclassifyEpochsPerDomain {
		reapIfIdle = true
		return fmt.Errorf("%w: active declassification nonce table capacity (%d) exceeded for domain %d", identity.ErrFlowTaintDenied, maxDeclassifyEpochsPerDomain, domainID)
	}
	st.workingBiscuit = slices.Clone(unsealedWithDeclassify)
	st.lastAppendedWasDeclassify = true
	for _, item := range toAdd {
		st.declassifyEpochs[item.key] = declassifyEpochEntry{
			epoch:  st.taintEpoch,
			expiry: item.expiry,
		}
	}
	return nil
}

// WireCopy returns a cryptographically sealed outbound copy of domainID's
// working Biscuit without sealing the enclave's internal working handle.
func (c *TaintEnclaveController) WireCopy(domainID uint64) ([]byte, error) {
	st := c.lockExistingDomain(domainID)
	if st == nil {
		return nil, errors.New("no working biscuit for taint domain")
	}
	raw := slices.Clone(st.workingBiscuit)
	st.stateMu.Unlock()
	if len(raw) == 0 {
		return nil, errors.New("no working biscuit for taint domain")
	}
	return identity.SealBiscuitCopy(raw)
}

// Floor returns an immutable snapshot of domainID's monotonic enclave taint
// floor (including TaintEpoch and registered DeclassifyEpochs), or nil if
// domainID has no taint recorded.
func (c *TaintEnclaveController) Floor(domainID uint64) *identity.TaintFloor {
	st := c.lockExistingDomain(domainID)
	if st == nil {
		return nil
	}
	defer st.stateMu.Unlock()
	if len(st.taintLabels) == 0 && len(st.deniedRoles) == 0 {
		return nil
	}
	labels := make([]string, 0, len(st.taintLabels))
	for l := range st.taintLabels {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	roles := make([]api.FlowRole, 0, len(st.deniedRoles))
	for r := range st.deniedRoles {
		roles = append(roles, r)
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i] < roles[j] })
	now := time.Now().UTC()
	st.pruneExpiredDeclassifyEpochsLocked(now)
	decEpochs := make(map[[sha256.Size]byte]uint64, len(st.declassifyEpochs))
	for nk, ent := range st.declassifyEpochs {
		decEpochs[nk] = ent.epoch
	}
	return &identity.TaintFloor{
		DomainID:         domainID,
		TaintEpoch:       st.taintEpoch,
		TaintLabels:      labels,
		DeniedRoles:      roles,
		DeclassifyEpochs: decEpochs,
	}
}

func (st *domainTaintState) deniedRoleMatchLocked(targetRoles []api.FlowRole) (api.FlowRole, bool) {
	for _, r := range targetRoles {
		if r != api.FlowRole_FLOW_ROLE_UNSPECIFIED && st.deniedRoles[r] {
			return r, true
		}
	}
	return api.FlowRole_FLOW_ROLE_UNSPECIFIED, false
}

// CheckOutboundFlow reports ErrFlowTaintDenied if any targetRole is currently
// denied for domainID.
func (c *TaintEnclaveController) CheckOutboundFlow(domainID uint64, targetRoles []api.FlowRole) error {
	return c.CheckOutboundFlowWithDeclassification(domainID, targetRoles, false, 0)
}

// CheckOutboundFlowWithDeclassification is CheckOutboundFlow with optional single-shot
// tp_declassify override bound to expectedEpoch. If the domain's taintEpoch
// has advanced since authorization, the declassification fails closed.
func (c *TaintEnclaveController) CheckOutboundFlowWithDeclassification(domainID uint64, targetRoles []api.FlowRole, allowDeclassified bool, expectedEpoch uint64) error {
	if c == nil || len(targetRoles) == 0 {
		return nil
	}
	st := c.lockExistingDomain(domainID)
	if st == nil {
		if allowDeclassified && expectedEpoch != 0 {
			return fmt.Errorf("%w: domain %d taint epoch mismatch (0 != %d) after declassification", identity.ErrFlowTaintDenied, domainID, expectedEpoch)
		}
		return nil
	}
	if allowDeclassified {
		epoch := st.taintEpoch
		st.stateMu.Unlock()
		if epoch != expectedEpoch {
			return fmt.Errorf("%w: domain %d taint epoch advanced (%d != %d) after declassification", identity.ErrFlowTaintDenied, domainID, epoch, expectedEpoch)
		}
		return nil
	}
	role, denied := st.deniedRoleMatchLocked(targetRoles)
	st.stateMu.Unlock()
	if denied {
		name, _ := api.FlowRoleName(role)
		return fmt.Errorf("%w: domain %d denies target flow_role %q", identity.ErrFlowTaintDenied, domainID, name)
	}
	return nil
}

// BeginOutboundFlow atomically checks that targetRoles are permitted for
// domainID and registers the stream in activeStreams under stateMu,
// eliminating any TOCTOU window with OnInboundDataBeforeDelivery.
func (c *TaintEnclaveController) BeginOutboundFlow(
	domainID uint64,
	targetRoles []api.FlowRole,
	activeStreams *activeStreamTracker,
	tags tokenCacheTags,
	closeFn func(),
) (unregister func(), err error) {
	return c.BeginOutboundFlowWithDeclassification(domainID, targetRoles, false, 0, activeStreams, tags, closeFn)
}

// BeginOutboundFlowWithDeclassification is BeginOutboundFlow with optional single-shot
// tp_declassify override (allowDeclassified == true) bound to expectedEpoch.
func (c *TaintEnclaveController) BeginOutboundFlowWithDeclassification(
	domainID uint64,
	targetRoles []api.FlowRole,
	allowDeclassified bool,
	expectedEpoch uint64,
	activeStreams *activeStreamTracker,
	tags tokenCacheTags,
	closeFn func(),
) (unregister func(), err error) {
	if c == nil {
		return activeStreams.RegisterFlow(tags, domainID, targetRoles, closeFn), nil
	}
	st, err := c.lockOrCreateDomain(domainID)
	if err != nil {
		return nil, err
	}
	if !allowDeclassified {
		if role, denied := st.deniedRoleMatchLocked(targetRoles); denied {
			st.stateMu.Unlock()
			name, _ := api.FlowRoleName(role)
			return nil, fmt.Errorf("%w: domain %d denies target flow_role %q", identity.ErrFlowTaintDenied, domainID, name)
		}
	} else if st.taintEpoch != expectedEpoch {
		epoch := st.taintEpoch
		st.stateMu.Unlock()
		return nil, fmt.Errorf("%w: domain %d taint epoch advanced (%d != %d) after declassification", identity.ErrFlowTaintDenied, domainID, epoch, expectedEpoch)
	}
	st.activeFlows++
	unregStream := activeStreams.RegisterFlow(tags, domainID, targetRoles, closeFn)
	st.stateMu.Unlock()

	var unregOnce sync.Once
	return func() {
		unregOnce.Do(func() {
			unregStream()
			st.stateMu.Lock()
			st.activeFlows--
			st.stateMu.Unlock()
			c.maybeReapUntainted(domainID, st)
		})
	}, nil
}

// GuardedOutboundWrite executes writeFn with NO lock held while tracked by
// domainID's 3-step pre-delivery barrier:
//   - If any targetRole is already denied, returns ErrFlowTaintDenied immediately.
//   - While writeFn runs, inflightWrites is incremented without holding stateMu,
//     so OnInboundDataBeforeDelivery can invoke HardRSTConn lock-free to abort
//     a slow/blocked write immediately (zero deadlock) and wait for writeFn to
//     exit before releasing byte 0.
func (c *TaintEnclaveController) GuardedOutboundWrite(domainID uint64, targetRoles []api.FlowRole, writeFn func() error) error {
	return c.GuardedOutboundWriteWithDeclassification(domainID, targetRoles, false, 0, writeFn)
}

// GuardedOutboundWriteWithDeclassification is GuardedOutboundWrite with optional
// single-shot tp_declassify override bound to expectedEpoch.
func (c *TaintEnclaveController) GuardedOutboundWriteWithDeclassification(domainID uint64, targetRoles []api.FlowRole, allowDeclassified bool, expectedEpoch uint64, writeFn func() error) error {
	if c == nil || len(targetRoles) == 0 {
		return writeFn()
	}
	var trackedRoles []api.FlowRole
	for _, r := range targetRoles {
		if r != api.FlowRole_FLOW_ROLE_UNSPECIFIED && !slices.Contains(trackedRoles, r) {
			trackedRoles = append(trackedRoles, r)
		}
	}
	if len(trackedRoles) == 0 {
		return writeFn()
	}
	st, err := c.lockOrCreateDomain(domainID)
	if err != nil {
		return err
	}
	if !allowDeclassified {
		if role, denied := st.deniedRoleMatchLocked(trackedRoles); denied {
			st.stateMu.Unlock()
			name, _ := api.FlowRoleName(role)
			return fmt.Errorf("%w: outbound write blocked for domain %d flow_role %q", identity.ErrFlowTaintDenied, domainID, name)
		}
	} else if st.taintEpoch != expectedEpoch {
		epoch := st.taintEpoch
		st.stateMu.Unlock()
		return fmt.Errorf("%w: domain %d taint epoch advanced (%d != %d) during declassified write", identity.ErrFlowTaintDenied, domainID, epoch, expectedEpoch)
	}
	for _, r := range trackedRoles {
		st.inflightByRole[r]++
	}
	st.stateMu.Unlock()

	defer func() {
		st.stateMu.Lock()
		broadcast := false
		for _, r := range trackedRoles {
			st.inflightByRole[r]--
			if st.inflightByRole[r] <= 0 {
				delete(st.inflightByRole, r)
				broadcast = true
			}
		}
		if broadcast {
			st.inflightCond.Broadcast()
		}
		st.stateMu.Unlock()
		c.maybeReapUntainted(domainID, st)
	}()

	return writeFn()
}

// OnInboundDataBeforeDelivery implements the deadlock-free 3-step synchronous
// pre-delivery bidirectional taint barrier strictly BEFORE byte 0 of an inbound
// response from a PRIVATE_DATA or UNTRUSTED_INPUT source is delivered:
//   - Step 1 (under stateMu): monotonically update taintLabels, deniedRoles,
//     taintEpoch, append the 0-rule/0-check tar_block onto the enclave's
//     unsealed working Biscuit, and atomically collect/remove matching streams
//     from activeStreams. Release stateMu so new writes immediately fail closed.
//   - Step 2 (lock-free): invoke every collected closeFn (HardRSTConn with
//     SO_LINGER=0 / libp2p s.Reset() / cancel), immediately unblocking any
//     in-flight blocked Write() without risking deadlock.
//   - Step 3 (drain): wait on inflightCond until all pre-taint in-flight
//     writes on domainID have exited, then return to release byte 0.
func (c *TaintEnclaveController) OnInboundDataBeforeDelivery(
	domainID uint64,
	sourceRoles []api.FlowRole,
	sourceTaintLabels []string,
	activeStreams *activeStreamTracker,
	opts identity.InboundVerifyOptions,
) (int, error) {
	if c == nil || len(sourceRoles) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	zeroOverlap := c.zeroOverlap
	c.mu.Unlock()

	var newlyDenied []api.FlowRole
	var newLabels []string
	hasPrivate := slices.Contains(sourceRoles, api.FlowRole_FLOW_ROLE_PRIVATE_DATA)
	hasUntrusted := slices.Contains(sourceRoles, api.FlowRole_FLOW_ROLE_UNTRUSTED_INPUT)
	if !hasPrivate && !hasUntrusted {
		return 0, nil
	}
	if hasPrivate {
		newlyDenied = append(newlyDenied,
			api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS,
			api.FlowRole_FLOW_ROLE_UNTRUSTED_INPUT,
		)
	}
	if hasUntrusted {
		if !slices.Contains(newlyDenied, api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS) {
			newlyDenied = append(newlyDenied, api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS)
		}
		newlyDenied = append(newlyDenied, api.FlowRole_FLOW_ROLE_PRIVILEGED_WRITE)
		if zeroOverlap {
			newlyDenied = append(newlyDenied, api.FlowRole_FLOW_ROLE_PRIVATE_DATA)
		}
	}
	for _, lbl := range sourceTaintLabels {
		if api.ValidateTaintLabel(lbl) == nil && !slices.Contains(newLabels, lbl) {
			newLabels = append(newLabels, lbl)
		}
	}
	if len(newLabels) == 0 {
		if hasPrivate {
			newLabels = append(newLabels, "private_data")
		}
		if hasUntrusted {
			newLabels = append(newLabels, "untrusted_input")
		}
	}

	st, err := c.lockOrCreateDomain(domainID)
	if err != nil {
		return 0, err
	}

	// Step 1: fast non-I/O state update + tar_block append + stream collection.
	needTAR := st.lastAppendedWasDeclassify
	for _, lbl := range newLabels {
		st.taintLabels[lbl] = true
		if !st.lastTARLabels[lbl] {
			needTAR = true
		}
	}
	for _, dr := range newlyDenied {
		st.deniedRoles[dr] = true
		if !st.lastTARRoles[dr] {
			needTAR = true
		}
	}
	st.taintEpoch++
	st.pruneExpiredDeclassifyEpochsLocked(time.Now().UTC())

	var appendErr error
	if len(st.workingBiscuit) > 0 && needTAR {
		appendErr = appendDomainTaintTARLocked(st, domainID, opts)
	}

	allDenied := make([]api.FlowRole, 0, len(st.deniedRoles))
	for dr := range st.deniedRoles {
		allDenied = append(allDenied, dr)
	}
	closeCallbacks := activeStreams.CollectByTaintDomainAndRoles(domainID, allDenied)
	st.stateMu.Unlock()

	// Step 2: lock-free synchronous hard-RST of every pre-opened matching stream.
	terminated := invokeCloseCallbacks(closeCallbacks)

	// Step 3: drain any pre-existing in-flight outbound writes ONLY for roles
	// in allDenied so concurrent INTERNAL_CONTROL or full-duplex PRIVATE_DATA
	// writes on the same domain can never deadlock Step 3.
	st.stateMu.Lock()
	for st.hasInflightDeniedLocked(allDenied) {
		st.inflightCond.Wait()
	}
	st.stateMu.Unlock()

	return terminated, appendErr
}

func appendDomainTaintTARLocked(st *domainTaintState, domainID uint64, opts identity.InboundVerifyOptions) error {
	labels := make([]string, 0, len(st.taintLabels))
	for l := range st.taintLabels {
		labels = append(labels, l)
	}
	sort.Strings(labels)

	roles := make([]api.FlowRole, 0, len(st.deniedRoles))
	for r := range st.deniedRoles {
		roles = append(roles, r)
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i] < roles[j] })

	tar := &api.TaskAuthorizationRule{
		Name:          fmt.Sprintf("taint-epoch-%d", st.taintEpoch),
		Rules:         []*api.TaskRule{{AllowedServices: []string{"*"}}},
		TaintLabels:   labels,
		DeniedRoles:   roles,
		TaintDomainId: domainID,
	}
	updated, err := identity.AttenuateBiscuitWithOptions(rand.Reader, st.workingBiscuit, tar, opts)
	if err != nil {
		return fmt.Errorf("append runtime taint tar_block: %w", err)
	}
	st.workingBiscuit = updated
	st.lastTARLabels = make(map[string]bool, len(labels))
	for _, l := range labels {
		st.lastTARLabels[l] = true
	}
	st.lastTARRoles = make(map[api.FlowRole]bool, len(roles))
	for _, r := range roles {
		st.lastTARRoles[r] = true
	}
	st.lastAppendedWasDeclassify = false
	return nil
}

type outboundFlowContextKey struct{}

type outboundFlowMeta struct {
	node              *AgentMeshNode
	domainID          uint64
	hasLocalDomain    bool
	flowRoles         []api.FlowRole
	taintLabels       []string
	allowDeclassified bool
	declassifyEpoch   uint64
	tags              tokenCacheTags
}

func withOutboundFlowMeta(ctx context.Context, meta outboundFlowMeta) context.Context {
	return context.WithValue(ctx, outboundFlowContextKey{}, meta)
}

func outboundFlowMetaFromContext(ctx context.Context) (outboundFlowMeta, bool) {
	meta, ok := ctx.Value(outboundFlowContextKey{}).(outboundFlowMeta)
	return meta, ok
}

// taintGuardedConn wraps a dialed upstream net.Conn (*net.TCPConn) so every
// outbound Write (HTTP/1.1 streaming POST, HTTP/2 DATA frames, hijacked
// WebSockets, or raw tunnels) runs under GuardedOutboundWrite and registers
// HardRSTConn (SO_LINGER=0) in BeginOutboundFlow.
type taintGuardedConn struct {
	net.Conn
	ctrl              *TaintEnclaveController
	streams           *activeStreamTracker
	domainID          uint64
	flowRoles         []api.FlowRole
	taintLabels       []string
	allowDeclassified bool
	declassifyEpoch   uint64
	opts              identity.InboundVerifyOptions
	unregister        func()
	barrierOnce       sync.Once
	barrierErr        error
}

func newTaintGuardedConn(
	inner net.Conn,
	ctrl *TaintEnclaveController,
	streams *activeStreamTracker,
	meta outboundFlowMeta,
	opts identity.InboundVerifyOptions,
) (net.Conn, error) {
	if ctrl == nil || !meta.hasLocalDomain || len(meta.flowRoles) == 0 {
		return inner, nil
	}
	unreg, err := ctrl.BeginOutboundFlowWithDeclassification(meta.domainID, meta.flowRoles, meta.allowDeclassified, meta.declassifyEpoch, streams, meta.tags, func() {
		HardRSTConn(inner)
	})
	if err != nil {
		HardRSTConn(inner)
		return nil, err
	}
	return &taintGuardedConn{
		Conn:              inner,
		ctrl:              ctrl,
		streams:           streams,
		domainID:          meta.domainID,
		flowRoles:         meta.flowRoles,
		taintLabels:       meta.taintLabels,
		allowDeclassified: meta.allowDeclassified,
		declassifyEpoch:   meta.declassifyEpoch,
		opts:              opts,
		unregister:        unreg,
	}, nil
}

func (c *taintGuardedConn) Unwrap() net.Conn {
	return c.Conn
}

func (c *taintGuardedConn) Write(p []byte) (int, error) {
	var n int
	err := c.ctrl.GuardedOutboundWriteWithDeclassification(c.domainID, c.flowRoles, c.allowDeclassified, c.declassifyEpoch, func() error {
		var wErr error
		n, wErr = c.Conn.Write(p)
		return wErr
	})
	if err != nil {
		HardRSTConn(c.Conn)
	}
	return n, err
}

func (c *taintGuardedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && hasTaintTriggerRole(c.flowRoles) {
		c.barrierOnce.Do(func() {
			_, c.barrierErr = c.ctrl.OnInboundDataBeforeDelivery(c.domainID, c.flowRoles, c.taintLabels, c.streams, c.opts)
		})
		if c.barrierErr != nil {
			HardRSTConn(c.Conn)
			return 0, c.barrierErr
		}
	}
	return n, err
}

func (c *taintGuardedConn) Close() error {
	if c.unregister != nil {
		c.unregister()
	}
	return c.Conn.Close()
}

// taintGuardedReadCloser guards streaming HTTP request bodies so no post-taint
// body chunk is forwarded upstream, without holding a Step-3 inflight write
// counter across client-side HTTP/2 body reads (which do not abort on derived
// child context cancellation). Actual upstream writes are guarded by
// taintGuardedConn / taintGuardedStream whose sockets are synchronously
// hard-RST in Step 2.
type taintGuardedReadCloser struct {
	io.ReadCloser
	ctrl              *TaintEnclaveController
	domainID          uint64
	flowRoles         []api.FlowRole
	allowDeclassified bool
	declassifyEpoch   uint64
}

func (r *taintGuardedReadCloser) Read(p []byte) (int, error) {
	if err := r.ctrl.CheckOutboundFlowWithDeclassification(r.domainID, r.flowRoles, r.allowDeclassified, r.declassifyEpoch); err != nil {
		return 0, err
	}
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		if checkErr := r.ctrl.CheckOutboundFlowWithDeclassification(r.domainID, r.flowRoles, r.allowDeclassified, r.declassifyEpoch); checkErr != nil {
			return 0, checkErr
		}
	}
	return n, err
}

// taintGuardedHost wraps a libp2p host.Host for createEgressProxy so every
// outbound /libp2p-http stream (including hijacked 101 WebSockets and HTTP/2
// streams) registers s.Reset() under BeginOutboundFlowWithDeclassification and guards
// outbound writes under GuardedOutboundWriteWithDeclassification.
type taintGuardedHost struct {
	host.Host
	node      *AgentMeshNode
	fixedMeta *outboundFlowMeta
}

func (h *taintGuardedHost) NewStream(ctx context.Context, p peer.ID, pids ...protocol.ID) (network.Stream, error) {
	if h.node != nil && h.node.restoreFrozen.Load() {
		return nil, ErrRestoreGateFrozen
	}
	s, err := h.Host.NewStream(ctx, p, pids...)
	if err != nil {
		return nil, err
	}
	if h.node == nil {
		return s, nil
	}
	var (
		meta outboundFlowMeta
		ok   bool
	)
	if h.fixedMeta != nil {
		meta, ok = *h.fixedMeta, true
	} else {
		meta, ok = outboundFlowMetaFromContext(ctx)
	}
	if !ok || !meta.hasLocalDomain || len(meta.flowRoles) == 0 {
		if h.node.restoreFrozen.Load() {
			_ = s.Reset()
			return nil, ErrRestoreGateFrozen
		}
		return s, nil
	}
	unreg, bErr := h.node.taintCtrl.BeginOutboundFlowWithDeclassification(
		meta.domainID,
		meta.flowRoles,
		meta.allowDeclassified,
		meta.declassifyEpoch,
		&h.node.activeStreams,
		meta.tags,
		func() { _ = s.Reset() },
	)
	if bErr != nil {
		_ = s.Reset()
		return nil, bErr
	}
	if h.node.restoreFrozen.Load() {
		unreg()
		_ = s.Reset()
		return nil, ErrRestoreGateFrozen
	}
	return &taintGuardedStream{
		Stream:            s,
		ctrl:              &h.node.taintCtrl,
		streams:           &h.node.activeStreams,
		domainID:          meta.domainID,
		flowRoles:         meta.flowRoles,
		taintLabels:       meta.taintLabels,
		allowDeclassified: meta.allowDeclassified,
		declassifyEpoch:   meta.declassifyEpoch,
		opts:              h.node.inboundVerifyOptions(),
		unregister:        unreg,
	}, nil
}

type taintGuardedStream struct {
	network.Stream
	ctrl              *TaintEnclaveController
	streams           *activeStreamTracker
	domainID          uint64
	flowRoles         []api.FlowRole
	taintLabels       []string
	allowDeclassified bool
	declassifyEpoch   uint64
	opts              identity.InboundVerifyOptions
	unregister        func()
	barrierOnce       sync.Once
	barrierErr        error
}

func (s *taintGuardedStream) Write(p []byte) (int, error) {
	var n int
	err := s.ctrl.GuardedOutboundWriteWithDeclassification(s.domainID, s.flowRoles, s.allowDeclassified, s.declassifyEpoch, func() error {
		var wErr error
		n, wErr = s.Stream.Write(p)
		return wErr
	})
	if err != nil {
		_ = s.Stream.Reset()
	}
	return n, err
}

func (s *taintGuardedStream) Read(p []byte) (int, error) {
	n, err := s.Stream.Read(p)
	if n > 0 && hasTaintTriggerRole(s.flowRoles) {
		s.barrierOnce.Do(func() {
			_, s.barrierErr = s.ctrl.OnInboundDataBeforeDelivery(s.domainID, s.flowRoles, s.taintLabels, s.streams, s.opts)
		})
		if s.barrierErr != nil {
			_ = s.Stream.Reset()
			return 0, s.barrierErr
		}
	}
	return n, err
}

func (s *taintGuardedStream) Close() error {
	if s.unregister != nil {
		s.unregister()
	}
	return s.Stream.Close()
}

func (s *taintGuardedStream) Reset() error {
	if s.unregister != nil {
		s.unregister()
	}
	return s.Stream.Reset()
}

// taintBarrierResponseWriter intercepts the first header, body byte, Flush,
// Hijack, or handler completion on a PRIVATE_DATA or UNTRUSTED_INPUT response
// and synchronously fires OnInboundDataBeforeDelivery strictly BEFORE byte 0
// is handed to the underlying ResponseWriter.
type taintBarrierResponseWriter struct {
	w          http.ResponseWriter
	ctrl       *TaintEnclaveController
	streams    *activeStreamTracker
	opts       identity.InboundVerifyOptions
	domainID   uint64
	srcRoles   []api.FlowRole
	srcLabels  []string
	barrierRan bool
	barrierErr error
	errWritten bool
}

func (tw *taintBarrierResponseWriter) Header() http.Header {
	return tw.w.Header()
}

func (tw *taintBarrierResponseWriter) ensureBarrier() error {
	if tw.barrierRan {
		return tw.barrierErr
	}
	tw.barrierRan = true
	_, tw.barrierErr = tw.ctrl.OnInboundDataBeforeDelivery(tw.domainID, tw.srcRoles, tw.srcLabels, tw.streams, tw.opts)
	return tw.barrierErr
}

func (tw *taintBarrierResponseWriter) writeBarrierErrorOnce() {
	if tw.errWritten {
		return
	}
	tw.errWritten = true
	http.Error(tw.w, "Internal Server Error: taint barrier failed", http.StatusInternalServerError)
}

func (tw *taintBarrierResponseWriter) WriteHeader(statusCode int) {
	if err := tw.ensureBarrier(); err != nil {
		tw.writeBarrierErrorOnce()
		return
	}
	tw.w.WriteHeader(statusCode)
}

func (tw *taintBarrierResponseWriter) Write(p []byte) (int, error) {
	if err := tw.ensureBarrier(); err != nil {
		tw.writeBarrierErrorOnce()
		return 0, err
	}
	return tw.w.Write(p)
}

func (tw *taintBarrierResponseWriter) Flush() {
	if err := tw.ensureBarrier(); err != nil {
		tw.writeBarrierErrorOnce()
		return
	}
	if f, ok := tw.w.(http.Flusher); ok {
		f.Flush()
	}
}

func (tw *taintBarrierResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if err := tw.ensureBarrier(); err != nil {
		tw.writeBarrierErrorOnce()
		return nil, nil, err
	}
	return http.NewResponseController(tw.w).Hijack()
}

// EnsureBarrierAfterHandler closes the implicit-200 / empty-body gap when a
// downstream handler returns without invoking WriteHeader or Write.
func (tw *taintBarrierResponseWriter) EnsureBarrierAfterHandler() {
	if !tw.barrierRan {
		if err := tw.ensureBarrier(); err != nil {
			tw.writeBarrierErrorOnce()
		}
	}
}

func hasTaintTriggerRole(roles []api.FlowRole) bool {
	return slices.Contains(roles, api.FlowRole_FLOW_ROLE_PRIVATE_DATA) ||
		slices.Contains(roles, api.FlowRole_FLOW_ROLE_UNTRUSTED_INPUT)
}

// TaintController returns the node's monotonic enclave taint controller.
func (n *AgentMeshNode) TaintController() *TaintEnclaveController {
	if n == nil {
		return nil
	}
	return &n.taintCtrl
}

func (n *AgentMeshNode) getDeclassifyNonceCache() *identity.HWPoPNonceCache {
	if n == nil {
		return nil
	}
	n.declassifyNonceOnce.Do(func() {
		n.declassifyNonceCache = identity.NewHWPoPNonceCache(16384)
	})
	return n.declassifyNonceCache
}

// stampTaintFloorOnBiscuit ensures rawBiscuit cryptographically carries
// floor's monotonic taint labels, denied flow roles, and domain ID.
//   - If rawBiscuit's trailing taint state (after any tp_declassify block)
//     already covers every label and denied role in floor for floor.DomainID,
//     rawBiscuit is returned unchanged.
//   - Otherwise, if rawBiscuit is sealed (cannot accept a runtime tar_block),
//     it fails closed with identity.ErrFlowTaintDenied so a tainted workload
//     cannot launder a pre-taint sealed Biscuit.
//   - Otherwise, it appends a 0-rule/0-check tar_block carrying floor.
func stampTaintFloorOnBiscuit(rawBiscuit []byte, floor *identity.TaintFloor, opts identity.InboundVerifyOptions) ([]byte, error) {
	if floor == nil || (len(floor.DeniedRoles) == 0 && len(floor.TaintLabels) == 0) {
		return rawBiscuit, nil
	}
	parsed, err := identity.UnmarshalInboundWithOptions(rawBiscuit, opts)
	if err != nil {
		return nil, fmt.Errorf("inspect biscuit before taint stamping: %w", err)
	}
	lastDeclassifyIdx := 0
	for _, tp := range parsed.ThirdPartyBlocks {
		if tp != nil && tp.Kind == api.FactTPDeclassify && tp.BlockIndex > lastDeclassifyIdx {
			lastDeclassifyIdx = tp.BlockIndex
		}
	}
	coveredRoles := make(map[api.FlowRole]bool)
	coveredLabels := make(map[string]bool)
	domainMatched := floor.DomainID == 0
	for i, tar := range parsed.TaskRules {
		blockIdx := i + 1
		if i < len(parsed.TARBlockIndices) {
			blockIdx = parsed.TARBlockIndices[i]
		}
		if tar == nil || blockIdx <= lastDeclassifyIdx {
			continue
		}
		for _, r := range tar.GetDeniedRoles() {
			coveredRoles[r] = true
		}
		for _, l := range tar.GetTaintLabels() {
			coveredLabels[l] = true
		}
		if floor.DomainID != 0 && tar.GetTaintDomainId() == floor.DomainID {
			domainMatched = true
		}
	}
	allCovered := domainMatched
	if allCovered {
		for _, r := range floor.DeniedRoles {
			if !coveredRoles[r] {
				allCovered = false
				break
			}
		}
	}
	if allCovered {
		for _, l := range floor.TaintLabels {
			if !coveredLabels[l] {
				allCovered = false
				break
			}
		}
	}
	if allCovered {
		return rawBiscuit, nil
	}

	sealed, sErr := identity.IsBiscuitSealed(rawBiscuit)
	if sErr != nil {
		return nil, fmt.Errorf("inspect biscuit seal state before taint stamping: %w", sErr)
	}
	if sealed {
		return nil, fmt.Errorf("%w: cannot stamp enclave taint floor onto sealed biscuit", identity.ErrFlowTaintDenied)
	}
	floorTAR := &api.TaskAuthorizationRule{
		Name:          fmt.Sprintf("taint-floor-epoch-%d", floor.TaintEpoch),
		Rules:         []*api.TaskRule{{AllowedServices: []string{"*"}}},
		TaintLabels:   slices.Clone(floor.TaintLabels),
		DeniedRoles:   slices.Clone(floor.DeniedRoles),
		TaintDomainId: floor.DomainID,
	}
	return identity.AttenuateBiscuitWithOptions(rand.Reader, rawBiscuit, floorTAR, opts)
}

func biscuitHasDeclassifyBlock(rawBiscuit []byte, opts identity.InboundVerifyOptions) bool {
	parsed, err := identity.UnmarshalInboundWithOptions(rawBiscuit, opts)
	if err != nil {
		return false
	}
	for _, tp := range parsed.ThirdPartyBlocks {
		if tp != nil && tp.Kind == api.FactTPDeclassify {
			return true
		}
	}
	return false
}

// CloneGeneration returns this enclave's monotonic post-restore clone
// generation counter (bound into DeclassifyPayloadDigest so a single-shot
// tp_declassify cannot be replayed across snapshot clones).
func (n *AgentMeshNode) CloneGeneration() uint64 {
	if n == nil {
		return 0
	}
	return n.cloneGen.Load()
}

// RegisterDeclassifiedWorkingBiscuit records an unsealed working Biscuit
// carrying a P-256 tp_declassify block for domainID at the current enclave
// taintEpoch so subsequent PRIVATE_DATA / UNTRUSTED_INPUT reads advance the
// epoch and invalidate replay of the older declassification both locally and
// on remote peers.
func (n *AgentMeshNode) RegisterDeclassifiedWorkingBiscuit(domainID uint64, unsealedWithDeclassify []byte) error {
	if n == nil {
		return errors.New("node is nil")
	}
	return n.taintCtrl.RecordDeclassifiedWorkingBiscuit(domainID, unsealedWithDeclassify, n.inboundVerifyOptions())
}

var (
	errDeclassifyBodyTooLarge = errors.New("declassified request body exceeds maximum allowed size")
	errDeclassifyBadHeader    = errors.New("invalid header on declassified HTTP request")
)

func canonicalDeclassifyContentType(h http.Header) (string, error) {
	vals := h.Values("Content-Type")
	var nonEmpty []string
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			nonEmpty = append(nonEmpty, v)
		}
	}
	if len(nonEmpty) == 0 {
		return "", nil
	}
	if len(nonEmpty) > 1 {
		return "", fmt.Errorf("%w: multiple Content-Type headers", errDeclassifyBadHeader)
	}
	mediaType, _, err := mime.ParseMediaType(nonEmpty[0])
	if err != nil || mediaType == "" {
		return "", fmt.Errorf("%w: malformed Content-Type", errDeclassifyBadHeader)
	}
	return strings.ToLower(mediaType), nil
}

// sanitizeDeclassifiedHTTPHeaders strips every outbound HTTP request header
// except an explicit minimal allowlist (Host, Content-Length, and the bare
// canonical media type of Content-Type) and clears chunked trailers/transfer
// encodings so a tainted workload holding a single-shot tp_declassify cannot
// exfiltrate secrets through unapproved headers or parameters.
func sanitizeDeclassifiedHTTPHeaders(r *http.Request) {
	if r == nil {
		return
	}
	bareCT, err := canonicalDeclassifyContentType(r.Header)
	for name := range r.Header {
		switch {
		case strings.EqualFold(name, "Host"):
		case strings.EqualFold(name, "Content-Type"):
		default:
			delete(r.Header, name)
		}
	}
	r.Header.Del("Content-Type")
	if err == nil && bareCT != "" {
		r.Header.Set("Content-Type", bareCT)
	}
	r.Trailer = nil
	r.TransferEncoding = nil
}

// bufferDeclassifyPayload reads and buffers a bounded HTTP request body so the
// enclave itself computes the domain-separated DeclassifyHTTPPayloadDigest over
// the canonical method, exact forwarded path ("/" + upstreamPath verbatim,
// preserving leading double slashes), raw query, bare canonical Content-Type,
// and exact body bytes forwarded upstream.
func bufferDeclassifyPayload(r *http.Request, localPeerID string, cloneGen uint64, upstreamPath string) ([]byte, error) {
	bareCT, ctErr := canonicalDeclassifyContentType(r.Header)
	if ctErr != nil {
		return nil, ctErr
	}
	var bodyBytes []byte
	if r.Body != nil && r.Body != http.NoBody {
		var err error
		bodyBytes, err = io.ReadAll(io.LimitReader(r.Body, maxDeclassifyBodyBytes+1))
		_ = r.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("read declassified request body: %w", err)
		}
		if len(bodyBytes) > maxDeclassifyBodyBytes {
			return nil, fmt.Errorf("%w (%d bytes)", errDeclassifyBodyTooLarge, maxDeclassifyBodyBytes)
		}
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		r.ContentLength = int64(len(bodyBytes))
	}
	r.Trailer = nil
	r.TransferEncoding = nil
	var rawQuery string
	if r.URL != nil {
		rawQuery = r.URL.RawQuery
	}
	digest := identity.DeclassifyHTTPPayloadDigest(localPeerID, cloneGen, r.Method, "/"+upstreamPath, rawQuery, bareCT, bodyBytes)
	return digest[:], nil
}

func biscuitHasUnexpiredTipDeclassify(rawBiscuit []byte, opts identity.InboundVerifyOptions, now time.Time) bool {
	if len(rawBiscuit) == 0 {
		return false
	}
	parsed, err := identity.UnmarshalInboundWithOptions(rawBiscuit, opts)
	if err != nil || parsed == nil {
		return false
	}
	maxTARIdx := 0
	for i := range parsed.TaskRules {
		idx := i + 1
		if i < len(parsed.TARBlockIndices) {
			idx = parsed.TARBlockIndices[i]
		}
		if idx > maxTARIdx {
			maxTARIdx = idx
		}
	}
	for _, tp := range parsed.ThirdPartyBlocks {
		if tp != nil && tp.Kind == api.FactTPDeclassify && tp.Declassify != nil && tp.BlockIndex > maxTARIdx {
			if !now.After(tp.Declassify.Expiry) && tp.Declassify.Expiry.Sub(now) <= identity.MaxDeclassifyTTL+identity.HWPoPClockSkew {
				return true
			}
		}
	}
	return false
}

// callerOrWorkingHasDeclassify returns true ONLY when flowRoles is currently
// denied for domainID AND the caller or working Biscuit carries an unexpired
// tip tp_declassify block, avoiding unnecessary 4 MiB buffering/413s on later
// uploads to non-denied targets or after a declassification expires.
func (n *AgentMeshNode) callerOrWorkingHasDeclassify(ctx context.Context, domainID uint64, flowRoles []api.FlowRole, opts identity.InboundVerifyOptions) bool {
	if n == nil || domainID == 0 || len(flowRoles) == 0 {
		return false
	}
	if n.taintCtrl.CheckOutboundFlow(domainID, flowRoles) == nil {
		return false
	}
	now := time.Now().UTC()
	if explicit := CallerBiscuitFromContext(ctx); len(explicit) > 0 {
		return biscuitHasUnexpiredTipDeclassify(explicit, opts, now)
	}
	return biscuitHasUnexpiredTipDeclassify(n.taintCtrl.WorkingBiscuitCopy(domainID), opts, now)
}

// biscuitCoversRemainingDeniedRoles reports whether rawBiscuit itself denies
// every FlowRole still present in remainingDenied (without relying on a local
// enclave floor), so forwarding rawBiscuit off-node never drops an uncleared
// denied role from the enclave's floor.
func biscuitCoversRemainingDeniedRoles(parsed *identity.ParsedInboundBiscuit, req identity.TaintEvaluationRequest, remainingDenied []api.FlowRole) bool {
	if len(remainingDenied) == 0 {
		return true
	}
	noFloorReq := req
	noFloorReq.EnclaveFloor = nil
	noFloorReq.PreCheckOnly = true
	noFloorRes, err := identity.EvaluateTaskAndTaintChain(parsed, noFloorReq)
	if err != nil || noFloorRes == nil {
		return false
	}
	for _, r := range remainingDenied {
		if !slices.Contains(noFloorRes.ActiveDeniedRoles, r) {
			return false
		}
	}
	return true
}

// biscuitAllowsTargetViaDeclassify reports whether rawBiscuit cryptographically
// clears the requested targetFlowRoles via a valid, root-verified, current-epoch
// tp_declassify block (checked via identity.EvaluateTaskAndTaintChain in
// PreCheckOnly mode) AND preserves all remaining uncleared floor roles on the
// wire token itself. Fails closed (returns false, forcing stampTaintFloorOnBiscuit)
// when targetFlowRoles is empty, not denied, verification fails, or no trusted
// control-plane root key is loaded.
func (n *AgentMeshNode) biscuitAllowsTargetViaDeclassify(
	rawBiscuit []byte,
	floor *identity.TaintFloor,
	targetService string,
	targetFlowRoles []api.FlowRole,
	allowedScopes []string,
	payloadSHA256 []byte,
) bool {
	if floor == nil || len(targetFlowRoles) == 0 || len(allowedScopes) == 0 || len(payloadSHA256) != sha256.Size {
		return false
	}
	if !n.hasTrustedControlPlaneKeys() {
		return false
	}
	claims, err := n.VerifyLocalBiscuit(rawBiscuit)
	if err != nil || claims == nil || claims.Biscuit == nil || claims.Parsed == nil {
		return false
	}
	auth, aErr := claims.NewAuthorizer(n.BiscuitTimeout)
	if aErr != nil {
		return false
	}
	svcType, svcName := api.ParseServiceTarget(api.CanonicalServiceKey(targetService))
	evalReq := identity.TaintEvaluationRequest{
		TaskRequest:          api.TaskRequestContext{ServiceType: svcType, ServiceName: svcName},
		DestinationOnly:      true,
		TargetFlowRoles:      targetFlowRoles,
		TargetScope:          api.CanonicalServiceKey(targetService),
		AllowedTargetScopes:  allowedScopes,
		PayloadSHA256:        payloadSHA256,
		EnclaveFloor:         floor,
		DeclassifyNonceCache: n.getDeclassifyNonceCache(),
		PreCheckOnly:         true,
		Authorizer:           auth,
		Now:                  time.Now().UTC(),
	}
	evalRes, tErr := identity.EvaluateTaskAndTaintChain(claims.Parsed, evalReq)
	if tErr != nil || evalRes == nil || !evalRes.UsedDeclassify || len(evalRes.ActiveTaintLabels) > 0 {
		return false
	}
	return biscuitCoversRemainingDeniedRoles(claims.Parsed, evalReq, evalRes.ActiveDeniedRoles)
}

// outboundBiscuitForContext produces a cryptographically sealed outbound wire
// copy of the caller's Biscuit for ctx while keeping the enclave's per-domain
// working Biscuit unsealed so future runtime taint tar_blocks can be appended.
// Always stamps the enclave's current TaintFloor onto explicit caller Biscuits.
func (n *AgentMeshNode) outboundBiscuitForContext(ctx context.Context) ([]byte, uint64, bool, error) {
	return n.outboundBiscuitForTarget(ctx, "", nil, nil, nil)
}

// outboundBiscuitForTarget is outboundBiscuitForContext with optional target
// service, flow roles, scopes, and enclave-computed 32-byte payload SHA-256 so
// a valid, root-verified, current-epoch, scope-and-payload-matched tp_declassify
// is preserved while ANY stale, expired, partial, wrong-scope, or pre-re-taint
// tp_declassify has floor stamped chronologically after it before sealing.
func (n *AgentMeshNode) outboundBiscuitForTarget(ctx context.Context, targetService string, targetFlowRoles []api.FlowRole, allowedScopes []string, payloadSHA256 []byte) ([]byte, uint64, bool, error) {
	var domainID uint64
	hasLocalDomain := false
	if attr, ok := CallerAttributionFromContext(ctx); ok && attr.TaintDomainID != 0 {
		domainID = attr.TaintDomainID
		hasLocalDomain = true
	}
	opts := n.inboundVerifyOptions()
	if explicit := CallerBiscuitFromContext(ctx); len(explicit) > 0 {
		tok := explicit
		if hasLocalDomain {
			if floor := n.taintCtrl.Floor(domainID); floor != nil && !n.biscuitAllowsTargetViaDeclassify(tok, floor, targetService, targetFlowRoles, allowedScopes, payloadSHA256) {
				var err error
				tok, err = stampTaintFloorOnBiscuit(tok, floor, opts)
				if err != nil {
					return nil, domainID, hasLocalDomain, err
				}
			}
		}
		sealed, err := identity.SealBiscuitCopy(tok)
		if err != nil {
			return nil, domainID, hasLocalDomain, err
		}
		return sealed, domainID, hasLocalDomain, nil
	}
	rawNode := n.GetIdentity()
	if len(rawNode) == 0 && n.Store != nil {
		var loadErr error
		rawNode, loadErr = n.Store.LoadIdentity()
		if loadErr != nil {
			return nil, domainID, hasLocalDomain, loadErr
		}
	}
	if len(rawNode) == 0 {
		return nil, domainID, hasLocalDomain, errors.New("node has no identity biscuit")
	}
	if hasLocalDomain {
		if err := n.taintCtrl.EnsureWorkingBiscuit(domainID, rawNode, opts); err != nil {
			return nil, domainID, hasLocalDomain, err
		}
		// If the enclave working handle holds a stale/wrong-scope tp_declassify,
		// ensure the wire copy stamps the current floor before sealing.
		workCopy := n.taintCtrl.WorkingBiscuitCopy(domainID)
		if floor := n.taintCtrl.Floor(domainID); floor != nil && !n.biscuitAllowsTargetViaDeclassify(workCopy, floor, targetService, targetFlowRoles, allowedScopes, payloadSHA256) {
			stamped, sErr := stampTaintFloorOnBiscuit(workCopy, floor, opts)
			if sErr != nil {
				return nil, domainID, hasLocalDomain, sErr
			}
			workCopy = stamped
		}
		wireCopy, err := identity.SealBiscuitCopy(workCopy)
		if err != nil {
			return nil, domainID, hasLocalDomain, err
		}
		return wireCopy, domainID, true, nil
	}
	wireCopy, err := identity.SealBiscuitCopy(rawNode)
	if err != nil {
		return nil, 0, false, err
	}
	return wireCopy, 0, false, nil
}

// PinMCPToolManifest records a pinned 32-byte RFC 8785 JCS SHA-256 tool
// manifest digest for canonical service key "mcp://<name>".
func (n *AgentMeshNode) PinMCPToolManifest(serviceKey string, digest [32]byte) {
	serviceKey = api.CanonicalServiceKey(serviceKey)
	if n == nil || serviceKey == "" {
		return
	}
	n.manifestMu.Lock()
	if n.pinnedToolManifests == nil {
		n.pinnedToolManifests = make(map[string][32]byte)
	}
	n.pinnedToolManifests[serviceKey] = digest
	n.manifestMu.Unlock()
}

// GetPinnedMCPToolManifest returns any locally pinned 32-byte tool-manifest
// digest for canonical service key "mcp://<name>".
func (n *AgentMeshNode) GetPinnedMCPToolManifest(serviceKey string) ([32]byte, bool) {
	var zero [32]byte
	serviceKey = api.CanonicalServiceKey(serviceKey)
	if n == nil || serviceKey == "" {
		return zero, false
	}
	n.manifestMu.RLock()
	defer n.manifestMu.RUnlock()
	if n.pinnedToolManifests == nil {
		return zero, false
	}
	d, ok := n.pinnedToolManifests[serviceKey]
	return d, ok
}

type peerServiceKey struct {
	peerID     peer.ID
	serviceKey string
}

type serviceFlowMeta struct {
	roles  []api.FlowRole
	labels []string
}

type catalogProbeState struct {
	done     chan struct{}
	err      error
	snapshot map[string]serviceFlowMeta
}

// defaultEgressFlowRoles normalizes an EgressDestination's FlowRoles and fails
// closed to [FLOW_ROLE_EXTERNAL_EGRESS] whenever no concrete role is set.
func defaultEgressFlowRoles(roles []api.FlowRole) []api.FlowRole {
	var out []api.FlowRole
	for _, r := range roles {
		if r != api.FlowRole_FLOW_ROLE_UNSPECIFIED && !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS}
	}
	return out
}

// SetServiceFlowMetadata records authoritative (Control-Plane or operator)
// FlowRoles and TaintLabels for a canonical service key ("mcp://<name>",
// "egress://<host>", "http://<name>", etc.). Remote peer catalogs can NEVER
// overwrite entries recorded here.
func (n *AgentMeshNode) SetServiceFlowMetadata(serviceKey string, roles []api.FlowRole, labels []string) {
	serviceKey = api.CanonicalServiceKey(serviceKey)
	if n == nil || serviceKey == "" {
		return
	}
	n.manifestMu.Lock()
	if n.serviceFlowRoles == nil {
		n.serviceFlowRoles = make(map[string][]api.FlowRole)
	}
	if n.serviceTaintLabels == nil {
		n.serviceTaintLabels = make(map[string][]string)
	}
	n.serviceFlowRoles[serviceKey] = slices.Clone(roles)
	n.serviceTaintLabels[serviceKey] = slices.Clone(labels)
	n.manifestMu.Unlock()
}

// replaceEgressFlowMetadata atomically reconciles authoritative egress:// flow
// metadata against the Control Plane's sanitized mesh-wide list, removing any
// withdrawn destinations.
func (n *AgentMeshNode) replaceEgressFlowMetadata(dests []*api.EgressDestination) {
	if n == nil {
		return
	}
	wanted := make(map[string]*api.EgressDestination, len(dests))
	for _, d := range dests {
		if d == nil || d.GetName() == "" {
			continue
		}
		key := api.CanonicalServiceKey(api.EgressServicePrefix + d.GetName())
		wanted[key] = d
	}
	n.manifestMu.Lock()
	defer n.manifestMu.Unlock()
	if n.serviceFlowRoles == nil {
		n.serviceFlowRoles = make(map[string][]api.FlowRole)
	}
	if n.serviceTaintLabels == nil {
		n.serviceTaintLabels = make(map[string][]string)
	}
	for k := range n.serviceFlowRoles {
		if strings.HasPrefix(k, api.EgressServicePrefix) {
			if _, ok := wanted[k]; !ok {
				delete(n.serviceFlowRoles, k)
				delete(n.serviceTaintLabels, k)
			}
		}
	}
	for k, d := range wanted {
		n.serviceFlowRoles[k] = defaultEgressFlowRoles(d.GetFlowRoles())
		n.serviceTaintLabels[k] = slices.Clone(d.GetTaintLabels())
	}
	n.egressFlowMetaSynced = true
}

func (n *AgentMeshNode) evictOldestPeerCatalogLocked(protect peer.ID) {
	for len(n.peerCatalogSynced) >= maxPeerCatalogSynced {
		var oldestPeer peer.ID
		var oldestTime time.Time
		first := true
		for p, ts := range n.peerCatalogSynced {
			if p == protect {
				continue
			}
			if _, inFlight := n.peerCatalogInFlight[p]; inFlight {
				continue
			}
			if first || ts.Before(oldestTime) {
				oldestPeer = p
				oldestTime = ts
				first = false
			}
		}
		if first {
			break
		}
		delete(n.peerCatalogSynced, oldestPeer)
		for k := range n.remoteServiceFlowMeta {
			if k.peerID == oldestPeer {
				delete(n.remoteServiceFlowMeta, k)
			}
		}
		for k := range n.peerCatalogMisses {
			if k.peerID == oldestPeer {
				delete(n.peerCatalogMisses, k)
			}
		}
	}
}

func (n *AgentMeshNode) recordRemotePeerCatalogMetadataLocked(targetPeer peer.ID, typeFilter string, services []*api.ServiceInfo, markSynced bool, now time.Time) (map[string]serviceFlowMeta, error) {
	if len(services) > maxRemoteServicesPerPeer {
		return nil, fmt.Errorf("remote peer %s catalog returned %d services (max %d)", targetPeer, len(services), maxRemoteServicesPerPeer)
	}
	typeFilter = strings.ToLower(strings.TrimSpace(typeFilter))
	if n.remoteServiceFlowMeta == nil {
		n.remoteServiceFlowMeta = make(map[peerServiceKey]serviceFlowMeta)
	}
	if n.peerCatalogSynced == nil {
		n.peerCatalogSynced = make(map[peer.ID]time.Time)
	}
	if _, exists := n.peerCatalogSynced[targetPeer]; !exists {
		n.evictOldestPeerCatalogLocked(targetPeer)
	}
	if markSynced {
		n.peerCatalogSynced[targetPeer] = now
	} else if _, exists := n.peerCatalogSynced[targetPeer]; !exists {
		n.peerCatalogSynced[targetPeer] = time.Time{}
	}
	// Remove stale entries and misses for this peer (scoped to typeFilter when set).
	for k := range n.remoteServiceFlowMeta {
		if k.peerID != targetPeer {
			continue
		}
		if typeFilter == "" || strings.HasPrefix(k.serviceKey, typeFilter+"://") {
			delete(n.remoteServiceFlowMeta, k)
		}
	}
	for k := range n.peerCatalogMisses {
		if k.peerID != targetPeer {
			continue
		}
		if typeFilter == "" || strings.HasPrefix(k.serviceKey, typeFilter+"://") {
			delete(n.peerCatalogMisses, k)
		}
	}
	snapshot := make(map[string]serviceFlowMeta, len(services))
	for _, svc := range services {
		if svc == nil || svc.GetName() == "" {
			continue
		}
		tStr, err := api.ServiceTypeToString(svc.GetType())
		if err != nil || tStr == api.ServiceTypeStringEgress {
			// Remote peers can never self-report or overwrite egress:// metadata.
			continue
		}
		svcKey := api.CanonicalServiceKey(tStr + "://" + svc.GetName())
		ent := serviceFlowMeta{
			roles:  slices.Clone(svc.GetFlowRoles()),
			labels: slices.Clone(svc.GetTaintLabels()),
		}
		n.remoteServiceFlowMeta[peerServiceKey{peerID: targetPeer, serviceKey: svcKey}] = ent
		snapshot[svcKey] = ent
	}
	return snapshot, nil
}

// recordRemotePeerCatalogMetadata stores peer-scoped, non-egress flow metadata
// learned from targetPeer's authenticated list_local_services catalog without
// ever touching authoritative Control-Plane/local metadata or egress:// keys.
func (n *AgentMeshNode) recordRemotePeerCatalogMetadata(targetPeer peer.ID, typeFilter string, services []*api.ServiceInfo) {
	if n == nil || targetPeer == "" {
		return
	}
	n.manifestMu.Lock()
	_, _ = n.recordRemotePeerCatalogMetadataLocked(targetPeer, typeFilter, services, false, time.Now())
	n.manifestMu.Unlock()
}

func (n *AgentMeshNode) localServiceFlowMetadata(serviceKey string) ([]api.FlowRole, []string) {
	if n == nil || n.services == nil {
		return nil, nil
	}
	tStr, name := api.ParseServiceTarget(serviceKey)
	if tStr == "" || name == "" {
		return nil, nil
	}
	svcType, err := api.ParseServiceType(tStr)
	if err != nil {
		return nil, nil
	}
	svc, ok := n.services.GetTyped(svcType, name)
	if !ok || svc == nil || svc.Info() == nil {
		return nil, nil
	}
	return slices.Clone(svc.Info().GetFlowRoles()), slices.Clone(svc.Info().GetTaintLabels())
}

// GetServiceFlowMetadata returns authoritative (Control-Plane/local) FlowRoles
// and TaintLabels for serviceKey (case-insensitively canonicalized).
func (n *AgentMeshNode) GetServiceFlowMetadata(serviceKey string) ([]api.FlowRole, []string) {
	serviceKey = api.CanonicalServiceKey(serviceKey)
	if n == nil || serviceKey == "" {
		return nil, nil
	}
	n.manifestMu.RLock()
	defer n.manifestMu.RUnlock()
	return slices.Clone(n.serviceFlowRoles[serviceKey]), slices.Clone(n.serviceTaintLabels[serviceKey])
}

// GetServiceFlowMetadataForPeer resolves FlowRoles and TaintLabels for a call
// to serviceKey on targetPeer. Authoritative Control-Plane/local entries always
// take precedence, and egress:// keys NEVER fall back to peer-reported data.
// When targetPeer is this node itself, n.services is consulted directly without
// colliding with remote peers. Non-egress services on remote peers without an
// authoritative entry consult only targetPeer's own peer-scoped catalog
// metadata (preventing cross-peer poisoning).
func (n *AgentMeshNode) GetServiceFlowMetadataForPeer(targetPeer peer.ID, serviceKey string) ([]api.FlowRole, []string) {
	serviceKey = api.CanonicalServiceKey(serviceKey)
	if n == nil || serviceKey == "" {
		return nil, nil
	}
	n.manifestMu.RLock()
	if roles, ok := n.serviceFlowRoles[serviceKey]; ok {
		labels := slices.Clone(n.serviceTaintLabels[serviceKey])
		n.manifestMu.RUnlock()
		return slices.Clone(roles), labels
	}
	n.manifestMu.RUnlock()
	if targetPeer != "" && n.Host != nil && targetPeer == n.Host.ID() {
		return n.localServiceFlowMetadata(serviceKey)
	}
	if targetPeer == "" || strings.HasPrefix(serviceKey, api.EgressServicePrefix) {
		return nil, nil
	}
	n.manifestMu.RLock()
	defer n.manifestMu.RUnlock()
	if ent, ok := n.remoteServiceFlowMeta[peerServiceKey{peerID: targetPeer, serviceKey: serviceKey}]; ok {
		return slices.Clone(ent.roles), slices.Clone(ent.labels)
	}
	return nil, nil
}

// SetMCPManifestViolationCallback registers a telemetry/alerting callback
// invoked synchronously whenever inline RFC 8785 JCS verification detects a
// mutated tools/list manifest or undeclared tools/call (-32005).
func (n *AgentMeshNode) SetMCPManifestViolationCallback(fn func(MCPManifestAlert)) {
	if n == nil {
		return
	}
	n.manifestMu.Lock()
	n.onMCPManifestViolation = fn
	n.manifestMu.Unlock()
}

func (n *AgentMeshNode) emitMCPManifestViolation(alert MCPManifestAlert) {
	if n == nil {
		return
	}
	n.manifestMu.RLock()
	fn := n.onMCPManifestViolation
	n.manifestMu.RUnlock()
	if fn != nil {
		fn(alert)
	}
}
