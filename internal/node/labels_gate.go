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
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/proto"
)

// parseRequiredLabels splits the X-Mesh-Required-Labels header value
// (comma-separated "key=value" pairs) into a label map; any malformed entry
// rejects the whole request.
//
// Only a blank specification means "no requirement". A specification that
// carries content but names no label — ",," or a lone separator — is rejected
// instead of being read as unconstrained: an empty requirement set switches
// the label gate off entirely (see VerifyPeerLabels and rankProviders), so
// silently deriving one from a caller's non-blank input would turn a
// fail-closed control into a fail-open one. Empty entries *alongside* real
// ones stay tolerated, so a trailing comma is still harmless.
func parseRequiredLabels(h string) (map[string]string, error) {
	if strings.TrimSpace(h) == "" {
		return nil, nil
	}
	var out map[string]string
	for _, part := range strings.Split(h, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("invalid label %q: expected key=value", part)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if err := api.ValidateLabelKey(k); err != nil {
			return nil, err
		}
		if err := api.ValidateLabelValue(v); err != nil {
			return nil, err
		}
		if out == nil {
			out = make(map[string]string)
		}
		if _, exists := out[k]; exists {
			return nil, fmt.Errorf("duplicate label key %q", k)
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("invalid required labels %q: expected at least one key=value pair", h)
	}
	return out, nil
}

// The label gate is the consumer-side enforcement point for label
// requirements: gossip labels only rank providers, this gate verifies the
// provider's control-plane-attested label() facts (api.FactLabel) before
// any request data leaves this node. Fail-closed: a provider that returns no
// biscuit or lacks a matching fact is rejected.
const (
	labelGateCacheSize = 1024
	// labelGateTTL bounds how long a positive verification verdict is
	// reused before the provider's biscuit is fetched and checked again.
	labelGateTTL = 5 * time.Minute
	// labelGateDialTimeout bounds the biscuit-fetch handshake.
	labelGateDialTimeout = 10 * time.Second
)

// ErrProviderUnreachable marks a label-gate failure in which the provider
// could not be reached or did not answer, as against one in which it
// answered and its credential did not satisfy the requirement. The first
// is the mesh's state and a caller may retry it; the second is a verdict.
var ErrProviderUnreachable = errors.New("provider unreachable")

// ErrProviderNotGranted marks a provider whose credential does not grant
// serving the service the call names: it is enrolled and reachable, and
// not who the policy says serves that name.
var ErrProviderNotGranted = errors.New("provider not granted the service")

// ErrLabelsNotSatisfied marks a provider whose credential does not attest
// every label the caller requires or the egress floor sets: it is enrolled
// and reachable, and its attested labels are not the ones asked for.
var ErrLabelsNotSatisfied = errors.New("provider labels not satisfied")

// ErrHandshakeRateLimited marks a provider that refused the credential
// handshake at its per-peer handshake rate limit: it is up, and answered
// by resetting the stream with network.StreamRateLimited. A caller that
// sees this sent more handshakes than the provider's budget, which the
// in-flight sharing in fetchPeerBiscuit is there to prevent.
var ErrHandshakeRateLimited = errors.New("provider refused the handshake at its rate limit")

// How reaching a provider for its credential went; the label values of
// providerReachTotal. The caller sees one 502 for all of the failures, so
// the counter tells them apart: the relay refusing the circuit, the dial
// timing out (a relay's connection to the provider at its stream limit,
// or a provider gone), no address to dial, the provider closing the
// stream before answering, the provider refusing the handshake at its
// rate limit. A call that found a handshake already in flight to the
// provider and waited for its verdict instead of opening its own is
// counted as shared.
const (
	reachOK            = "ok"
	reachShared        = "shared"
	reachRelayRefused  = "relay_refused"
	reachDialTimeout   = "dial_timeout"
	reachNoAddress     = "no_address"
	reachDialFailed    = "dial_failed"
	reachNoAnswer      = "no_answer"
	reachRateLimited   = "rate_limited"
	reachAuthRejected  = "auth_rejected"
	reachOtherFailure  = "other"
	relayRefusedMarker = "error opening relay circuit"
)

// reachFailure classifies why a provider was not reached.
func reachFailure(err error) string {
	var dialErr *swarm.DialError
	switch {
	case errors.Is(err, ErrHandshakeRateLimited):
		return reachRateLimited
	case errors.As(err, &dialErr):
		switch {
		case dialErr.Timeout(), errors.Is(err, context.DeadlineExceeded):
			return reachDialTimeout
		case errors.Is(err, swarm.ErrNoAddresses), errors.Is(err, swarm.ErrNoGoodAddresses):
			return reachNoAddress
		case strings.Contains(err.Error(), relayRefusedMarker):
			return reachRelayRefused
		}
		return reachDialFailed
	case errors.Is(err, context.DeadlineExceeded):
		return reachDialTimeout
	case strings.Contains(err.Error(), "read auth response"):
		return reachNoAnswer
	case strings.Contains(err.Error(), "auth rejected"):
		return reachAuthRejected
	}
	return reachOtherFailure
}

// labelGateStatus is the HTTP answer for a label-gate failure, in the
// order http.Error takes it: 502 when the provider was never heard from, so
// a caller does not read a dead or busy destination as a denial of its
// request, 504 or 500 when the authorizer stopped at a run limit before it
// reached a verdict on the provider's credential, 403 with the given text
// for a verdict.
func labelGateStatus(err error, denied string) (string, int) {
	if errors.Is(err, ErrProviderUnreachable) {
		return "Bad Gateway: destination did not answer", http.StatusBadGateway
	}
	if stopped, transient := authorizerLimit(err); stopped {
		if transient {
			return "Gateway Timeout: the provider's credential was not checked in time", http.StatusGatewayTimeout
		}
		return "Internal Server Error: the provider's credential exceeds the authorizer's limits", http.StatusInternalServerError
	}
	return denied, http.StatusForbidden
}

// labelGateDenial is the text of a 403 from the label gate. It names the
// check the provider's credential failed, read from err, rather than what
// the caller sent: a caller that asked for labels and reached a peer whose
// credential does not verify is told the peer is not enrolled. A label
// failure names the caller's requirement when there was one, since the
// requirement and the floor are checked together.
func labelGateDenial(err error, required, floor map[string]string, service string) string {
	switch {
	case errors.Is(err, ErrProviderNotGranted):
		return "Forbidden: provider is not granted " + service
	case errors.Is(err, ErrLabelsNotSatisfied) && len(required) > 0:
		return "Required labels not attested by provider"
	case errors.Is(err, ErrLabelsNotSatisfied):
		return "Forbidden: provider does not attest the egress floor"
	}
	return "Forbidden: destination is not an enrolled peer"
}

// authorizerLimit reports whether err is an authorizer that stopped at one
// of its run limits before it reached a verdict, and whether that limit is
// time, the only one that depends on load: the facts and iterations limits
// are reached again with the same credential and policy.
func authorizerLimit(err error) (stopped, transient bool) {
	switch {
	case errors.Is(err, datalog.ErrWorldRunLimitTimeout):
		return true, true
	case errors.Is(err, datalog.ErrWorldRunLimitMaxFacts), errors.Is(err, datalog.ErrWorldRunLimitMaxIterations):
		return true, false
	}
	return false, false
}

// labelGateKey builds a deterministic cache key from a required label set and
// the floor in force. The floor is part of the key because a verdict reached
// under one floor says nothing about another: keying on the caller's
// requirement alone would let a cached pass survive a configuration change.
//
// The encoding is unambiguous, and it is worth saying why, because the
// separators are ordinary printable characters that a label value is allowed
// to contain. What rules a collision out is that "=" is not: every entry is
// "|<key>=<value>", ValidateLabelKey admits only [a-zA-Z0-9_.-] so a key
// cannot hold a separator, and ValidateLabelValue rejects "=" so a value
// cannot forge the "|<key>=" that starts an entry. A value may therefore
// contain "|" or "#floor" freely without shifting where any boundary falls,
// and no pair of distinct (required, floor) inputs can render the same string.
func labelGateKey(peerID peer.ID, required, floor map[string]string) string {
	render := func(sb *strings.Builder, m map[string]string) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			sb.WriteByte('|')
			sb.WriteString(k)
			sb.WriteByte('=')
			sb.WriteString(m[k])
		}
	}
	var sb strings.Builder
	sb.WriteString(peerID.String())
	render(&sb, required)
	sb.WriteString("#floor")
	render(&sb, floor)
	return sb.String()
}

// effectiveEgressFloor merges the operator's local egress floor
// (api.Egress.RequireLabels) with mandatory_egress_floor from both the synced
// control-plane GatewayPolicy and the OS/MDM ManagedPolicy. Conflicting values
// for the same key fail closed with ErrLabelsNotSatisfied.
func (n *AgentMeshNode) effectiveEgressFloor() (map[string]string, error) {
	if n == nil {
		return nil, nil
	}
	var localFloor map[string]string
	if n.nodeConfig != nil {
		localFloor = n.nodeConfig.EgressRequireLabels
	}
	n.MeshPolicyMu.RLock()
	var cpFloor, mdmFloor map[string]string
	if n.gatewayPolicy != nil {
		cpFloor = n.gatewayPolicy.GetMandatoryEgressFloor()
	}
	if n.managedPolicy != nil {
		mdmFloor = n.managedPolicy.MandatoryEgressFloor
	}
	n.MeshPolicyMu.RUnlock()

	merged, err := api.MergeLabelRequirements(localFloor, cpFloor, mdmFloor)
	if err != nil {
		logger.Warnw("[EgressFloor] Conflicting mandatory egress label requirements; failing closed", "error", err.Error())
		return nil, fmt.Errorf("%w: %w", ErrLabelsNotSatisfied, err)
	}
	return merged, nil
}

// egressFloor returns the effective merged egress floor, or nil when none is
// configured or when floors conflict (callers making fail-closed decisions
// should prefer effectiveEgressFloor).
func (n *AgentMeshNode) egressFloor() map[string]string {
	floor, err := n.effectiveEgressFloor()
	if err != nil {
		return nil
	}
	return floor
}

// VerifyPeerLabels is VerifyProvider for a peer reached for no named
// service: its catalog, or a call that names the peer alone.
func (n *AgentMeshNode) VerifyPeerLabels(ctx context.Context, peerID peer.ID, required map[string]string) error {
	return n.VerifyProvider(ctx, peerID, required, "")
}

// purgeLabelGateVerdicts drops every cached label-gate verdict.
//
// A cached verdict is a statement about a (peer, requirement, floor, service)
// tuple, but what makes it true also depends on state the key does not carry:
// the publish grants in the mesh policy. When the policy changes, a verdict
// reached under the old rules says nothing about the new ones, and leaving it
// cached lets a caller keep reaching a provider the operator has just
// withdrawn until labelGateTTL expires.
//
// peerLabelGate is assigned once during construction and only read afterwards,
// so it needs no lock here; lru.Cache is safe for concurrent use.
func (n *AgentMeshNode) purgeLabelGateVerdicts() {
	if n == nil || n.peerLabelGate == nil {
		return
	}
	n.peerLabelGate.Purge()
}

// VerifyProvider ensures the peer is a provider this node may send a request
// to: it holds a control-plane-attested credential bound to it, with labels
// satisfying every pair of the caller's requirement and every pair of the
// operator's egress floor, and, when the call names a service
// ("<type>://<name>"), one that grants serving it: a member that announced a
// name it may not serve is refused here whatever the directory says.
// Positive verdicts are cached.
//
// The gate runs whenever either exists. A caller that requires nothing is
// still held to the floor — the whole point of a floor is that the party being
// constrained does not get to opt out of it by saying nothing.
func (n *AgentMeshNode) VerifyProvider(ctx context.Context, peerID peer.ID, required map[string]string, service string) error {
	if n.IsRestoreFrozen() {
		return ErrRestoreGateFrozen
	}
	if n.revocations.IsPeerIDBanned(peerID) {
		return fmt.Errorf("provider %s is banned", peerID)
	}
	floor, err := n.effectiveEgressFloor()
	if err != nil {
		return err
	}
	// No early return for an empty requirement: with nothing to attest this
	// still verifies that the peer holds a control-plane-signed biscuit bound
	// to it, which is what makes a discovered peer a provider at all.
	key := labelGateKey(peerID, required, floor) + "=svc=" + service
	now := time.Now()
	if n.peerLabelGate != nil {
		if _, ok := n.peerLabelGate.GetWithMargin(key, now, 0, func(tags tokenCacheTags, cachedAt time.Time) bool {
			return n.isTokenCacheTagsRevoked(tags, cachedAt, now)
		}); ok {
			return nil
		}
	}

	checkStartedAt := time.Now()
	providerBiscuit, err := n.fetchPeerBiscuit(ctx, peerID)
	if err != nil {
		return fmt.Errorf("provider %s labels unverifiable: %w: %w", peerID, ErrProviderUnreachable, err)
	}
	tags, err := n.checkProviderWithTags(providerBiscuit, peerID, required, service)
	if err != nil {
		return err
	}
	if n.peerLabelGate != nil {
		if !n.peerLabelGate.AddIfNotRevoked(key, struct{}{}, time.Now().Add(labelGateTTL), tags, checkStartedAt, func(t tokenCacheTags, at time.Time) bool {
			return n.isTokenCacheTagsRevoked(t, at, time.Now())
		}) {
			return fmt.Errorf("provider %s credential revoked", peerID)
		}
	} else if n.isTokenCacheTagsRevoked(tags, checkStartedAt, time.Now()) {
		return fmt.Errorf("provider %s credential revoked", peerID)
	}
	return nil
}

// checkPeerLabels is checkProvider for no named service.
func (n *AgentMeshNode) checkPeerLabels(providerBiscuit []byte, peerID peer.ID, required map[string]string) error {
	return n.checkProvider(providerBiscuit, peerID, required, "")
}

// checkProvider verifies the provider's biscuit (control-plane signature,
// expiry, binding to peerID, revocation state) and evaluates the caller's
// requirement, the operator's egress floor and, for a named service, the
// publish grant against its attested facts.
func (n *AgentMeshNode) checkProvider(providerBiscuit []byte, peerID peer.ID, required map[string]string, service string) error {
	_, err := n.checkProviderWithTags(providerBiscuit, peerID, required, service)
	return err
}

func (n *AgentMeshNode) checkProviderWithTags(providerBiscuit []byte, peerID peer.ID, required map[string]string, service string) (tokenCacheTags, error) {
	if n.revocations.IsPeerIDBanned(peerID) {
		return tokenCacheTags{}, fmt.Errorf("provider %s is banned", peerID)
	}
	floor, err := n.effectiveEgressFloor()
	if err != nil {
		return tokenCacheTags{}, err
	}
	if len(providerBiscuit) == 0 {
		return tokenCacheTags{}, fmt.Errorf("provider %s returned no identity biscuit; not an enrolled peer (required labels %v, egress floor %v)", peerID, required, floor)
	}

	opts := n.scopedVerifyOptions(time.Now())
	if len(opts.TrustedTier0) == 0 && len(opts.TrustedLegacy) == 0 {
		return tokenCacheTags{}, fmt.Errorf("no trusted control plane keys loaded")
	}

	parsed, _, key, _, _, tier1Cert, err := identity.VerifyBiscuitWithScopeAuthorizer(providerBiscuit, peerID, n.BiscuitTimeout, opts)
	if err != nil {
		return tokenCacheTags{}, fmt.Errorf("provider %s biscuit verification failed: %w", peerID, err)
	}
	b := parsed.Biscuit
	if n.IsBiscuitRevoked(b) {
		logger.Warnw("Rejecting provider with revoked biscuit", "peer_id", peerID.String())
		return tokenCacheTags{}, fmt.Errorf("provider %s biscuit is revoked", peerID)
	}
	// Only nodes host services. A router's or an admin's biscuit is a valid
	// mesh identity but not a provider, and must not be dialled as one.
	if err := identity.RequireRoleWithKey(b, key, api.RoleNode, n.BiscuitTimeout); err != nil {
		return tokenCacheTags{}, fmt.Errorf("provider %s is not enrolled as a node: %w", peerID, err)
	}

	var tier1Scope *api.IssuerScopeConstraints
	if tier1Cert != nil {
		tier1Scope = tier1Cert.GetScope()
	}
	authorizer, err := identity.NewScopedAuthorizer(b, key, tier1Scope, n.BiscuitTimeout)
	if err != nil {
		return tokenCacheTags{}, fmt.Errorf("provider %s authorizer instantiation failed: %w", peerID, err)
	}
	// Two checks, not one merged set: the floor is the operator's and no
	// caller input reaches it. Both are conjunctions, and the authorizer ANDs
	// them, so the peer has to attest every pair of each.
	if len(required) > 0 {
		check, err := api.LabelCheck(required)
		if err != nil {
			return tokenCacheTags{}, err
		}
		authorizer.AddCheck(check)
	}
	if len(floor) > 0 {
		check, err := api.LabelCheck(floor)
		if err != nil {
			return tokenCacheTags{}, err
		}
		authorizer.AddCheck(check)
	}
	authorizer.AddPolicy(api.AllowIfTruePolicy)
	if err := authorizer.Authorize(); err != nil {
		if stopped, _ := authorizerLimit(err); !stopped {
			err = fmt.Errorf("%w: %w", ErrLabelsNotSatisfied, err)
		}
		if len(floor) > 0 {
			return tokenCacheTags{}, fmt.Errorf("provider %s does not attest every label of the caller requirement %v and the egress floor %v: %w", peerID, required, floor, err)
		}
		return tokenCacheTags{}, fmt.Errorf("provider %s does not attest every label of %v: %w", peerID, required, err)
	}
	tags, err := n.checkAuthorizerRevocations(parsed, authorizer, peerID, time.Now())
	if err != nil {
		return tokenCacheTags{}, fmt.Errorf("provider %s credential revoked: %w", peerID, err)
	}
	if !slices.Contains(tags.PeerIDs, peerID.String()) {
		tags.PeerIDs = append(tags.PeerIDs, peerID.String())
	}
	if service != "" && service != "system://"+api.CatalogTarget {
		// The catalog is every node's own and names no published service.
		svcType, svcName := api.ParseServiceTarget(service)
		if svcType == "" || svcName == "" {
			return tokenCacheTags{}, fmt.Errorf("service %q must be <type>://<name>", service)
		}
		n.MeshPolicyMu.RLock()
		meshRules := n.MeshPolicyRules
		n.MeshPolicyMu.RUnlock()
		auditorFloorRank := n.auditorTierFloorForPeers(tags.PeerIDs, time.Now())
		if err := identity.RequirePublishWithKey(b, key, svcType, svcName, meshRules, auditorFloorRank, n.BiscuitTimeout, tier1Scope); err != nil {
			if stopped, _ := authorizerLimit(err); stopped {
				return tokenCacheTags{}, fmt.Errorf("provider %s grant for %s undecided: %w", peerID, service, err)
			}
			return tokenCacheTags{}, fmt.Errorf("%w: %w", ErrProviderNotGranted, err)
		}
	}
	return tags, nil
}

// peerBiscuitFetch is one credential handshake in flight to a peer. Every
// call that needs that peer's credential while it runs waits on done and
// reads the same outcome.
type peerBiscuitFetch struct {
	done    chan struct{}
	biscuit []byte
	err     error
}

// fetchPeerBiscuit obtains the peer's control-plane-minted identity via the
// mutual auth handshake on AuthProtocolID, authenticating with our own.
//
// Concurrent calls for one peer share one handshake. The gate caches only a
// positive verdict, so until the first verdict is in every call would
// otherwise open its own /mesh/auth stream, and a burst of first calls to a
// provider would exceed the provider's per-peer handshake budget
// (ratelimit.PeerBurst) and be refused by it. The shared handshake runs on
// its own goroutine, detached from the context of the call that started it
// and bounded by labelGateDialTimeout, so that one caller leaving does not
// fail the others; each waiter still answers to its own context.
func (n *AgentMeshNode) fetchPeerBiscuit(ctx context.Context, peerID peer.ID) ([]byte, error) {
	n.peerBiscuitMu.Lock()
	if n.peerBiscuitInFlight == nil {
		n.peerBiscuitInFlight = make(map[peer.ID]*peerBiscuitFetch)
	}
	fetch, shared := n.peerBiscuitInFlight[peerID]
	if !shared {
		fetch = &peerBiscuitFetch{done: make(chan struct{})}
		n.peerBiscuitInFlight[peerID] = fetch
	}
	n.peerBiscuitMu.Unlock()

	if shared {
		providerReachTotal.WithLabelValues(reachShared).Inc()
		logger.Debugw("[Egress] Waiting for the credential handshake already in flight", "peer_id", peerID)
	} else {
		go func() {
			observation, err := n.fetchPeerBiscuitEvidence(context.WithoutCancel(ctx), peerID)
			if err != nil {
				providerReachTotal.WithLabelValues(reachFailure(err)).Inc()
			} else {
				providerReachTotal.WithLabelValues(reachOK).Inc()
			}
			fetch.biscuit, fetch.err = observation.Biscuit, err
			n.peerBiscuitMu.Lock()
			delete(n.peerBiscuitInFlight, peerID)
			n.peerBiscuitMu.Unlock()
			close(fetch.done)
		}()
	}

	select {
	case <-fetch.done:
		return fetch.biscuit, fetch.err
	case <-ctx.Done():
		return nil, fmt.Errorf("waiting for the credential handshake to %s: %w", peerID, ctx.Err())
	}
}

type peerBiscuitObservation struct {
	Biscuit        []byte
	ConnectionPeer peer.ID
}

// labelGateDialContext allows the auth stream to open over a relayed
// (limited) connection. Without it libp2p insists on a direct dial, which
// peers behind a relay have no addresses for.
func labelGateDialContext(ctx context.Context) context.Context {
	return network.WithAllowLimitedConn(ctx, "label-gate")
}

// fetchPeerBiscuitEvidence is the uncached form used by the local evidence API.
// It preserves the PeerID authenticated by the libp2p stream separately from
// the requested target so callers can fail closed on any binding mismatch.
func (n *AgentMeshNode) fetchPeerBiscuitEvidence(ctx context.Context, peerID peer.ID) (peerBiscuitObservation, error) {
	ourBiscuit := n.GetSealedIdentity()
	if ourBiscuit == nil {
		return peerBiscuitObservation{}, fmt.Errorf("missing node identity")
	}

	// Reach the peer the way the call this gate guards would: the egress
	// proxy resolves addresses lazily and rides relayed connections, so the
	// check runs before either has happened and must do both itself.
	n.preparePeerAddrs(ctx, peerID)
	dialCtx, cancel := context.WithTimeout(labelGateDialContext(ctx), labelGateDialTimeout)
	defer cancel()
	if n.restoreFrozen.Load() {
		return peerBiscuitObservation{}, ErrRestoreGateFrozen
	}
	s, err := n.Host.NewStream(dialCtx, peerID, api.AuthProtocolID)
	if err != nil {
		return peerBiscuitObservation{}, fmt.Errorf("failed to open auth stream: %w", err)
	}
	defer func() { _ = s.Close() }()
	_ = s.SetDeadline(time.Now().Add(labelGateDialTimeout))
	connectionPeer := s.Conn().RemotePeer()
	if connectionPeer != peerID {
		return peerBiscuitObservation{}, fmt.Errorf("authenticated connection peer %s does not match requested peer %s", connectionPeer, peerID)
	}

	if n.restoreFrozen.Load() {
		return peerBiscuitObservation{}, ErrRestoreGateFrozen
	}
	authBytes, err := proto.Marshal(&api.AuthFrame{Biscuit: ourBiscuit, QuorumMinEpoch: n.quorumMinEpoch.Load()})
	if err != nil {
		return peerBiscuitObservation{}, fmt.Errorf("marshal auth frame: %w", err)
	}
	writer := msgio.NewVarintWriter(s)
	if err := writer.WriteMsg(authBytes); err != nil {
		return peerBiscuitObservation{}, fmt.Errorf("write auth frame: %w", err)
	}

	reader := msgio.NewVarintReaderSize(s, 1024*64)
	msg, err := reader.ReadMsg()
	if err != nil {
		return peerBiscuitObservation{}, authResponseError(err)
	}
	defer reader.ReleaseMsg(msg)

	var resp api.AuthResponse
	if err := proto.Unmarshal(msg, &resp); err != nil {
		return peerBiscuitObservation{}, fmt.Errorf("invalid auth response: %w", err)
	}
	if !resp.Success {
		return peerBiscuitObservation{}, fmt.Errorf("auth rejected: %s", resp.Error)
	}
	if err := n.checkPeerQuorumMinEpoch(resp.GetQuorumMinEpoch()); err != nil {
		return peerBiscuitObservation{}, err
	}
	return peerBiscuitObservation{
		Biscuit:        resp.Biscuit,
		ConnectionPeer: connectionPeer,
	}, nil
}

// authResponseError names what a failed read of the handshake answer says
// about the peer. A remote reset with network.StreamRateLimited is the
// peer refusing at its per-peer handshake budget (HandleAuthHandshake); any
// other remote reset is the peer cutting the stream without a reason; a
// clean close before an answer is the peer declining our credential, or a
// peer that predates the mutual handshake.
func authResponseError(err error) error {
	var reset *network.StreamError
	if errors.As(err, &reset) && reset.Remote {
		if reset.ErrorCode == network.StreamRateLimited {
			return fmt.Errorf("%w: %w", ErrHandshakeRateLimited, err)
		}
		return fmt.Errorf("read auth response (peer reset the stream): %w", err)
	}
	return fmt.Errorf("read auth response (peer closed without answering: it declined our credential, or predates mutual auth): %w", err)
}
