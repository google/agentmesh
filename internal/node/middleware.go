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
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/proto"
)

// RequestContext carries the security metadata for a specific stream request
type RequestContext struct {
	PeerID   peer.ID
	User     string
	Email    string
	Group    string
	Roles    []string
	Claims   map[string][]string
	Protocol string
	Target   string

	// HTTP is set when the node handles the request as HTTP: the method as
	// received and the path as the backend sees it. Injected as method() and
	// path() facts, taken from the wire and never from the caller's token. A
	// tunnel the node opens without terminating HTTP carries Method "CONNECT"
	// and an empty Path. Nil on a stream that carries no HTTP request.
	HTTP *HTTPRequestFacts

	// Egress is set on a request for an egress destination: the hostname and
	// port the node connects to, injected as host() and port() facts.
	Egress *EgressFacts

	// Local marks a request this node makes for one of its own clients over the
	// local API, for a destination it serves itself. The caller is then this
	// node, evaluated on its own credential, and the target check is satisfied
	// because a node is always allowed to reach itself. Never set from the wire.
	Local bool

	// MCPTool is set when evaluating a specific MCP tools/call invocation.
	MCPTool string

	// AllowMCPStreamInit is set when an MCP request is a session handshake or
	// discovery method (initialize, ping, tools/list).
	AllowMCPStreamInit bool

	// TaskRules holds the verified TaskAuthorizationRule chain extracted from
	// the caller's Biscuit during stream authentication so downstream stream
	// handlers (such as MCP pass-through) can enforce tool-level constraints.
	TaskRules []*api.TaskAuthorizationRule

	// EffectiveExp is the earliest expiration among the caller's Biscuit
	// authority expiration and any appended tar_block rules.
	EffectiveExp time.Time
	// ActorNode is the verified actor_node peer ID claim, when present.
	ActorNode string
	// RevocationIDs holds the base64url-encoded revocation IDs of every block
	// in the verified caller Biscuit so long-lived streams can detect mid-stream
	// token revocation.
	RevocationIDs []string

	// StreamTags binds the active stream to its verified peer IDs, targeted
	// subject digests (SHA-256(iss || 0x00 || sub)), Biscuit revocation IDs,
	// and hardware key hashes for synchronous revocation teardown.
	StreamTags tokenCacheTags

	// AuthStartedAt records the wall-clock timestamp captured immediately
	// before authorization verification so downstream activeStreamTracker
	// TOCTOU barriers also catch HW_TIER_DOWNGRADED events landing during auth.
	AuthStartedAt time.Time

	// TaintDomainID binds local/enclave requests to their OS/enclave taint
	// domain (SO_PEERPIDFD -> cgroup v2 inode) for monotonic taint floor checks.
	TaintDomainID uint64

	// TargetFlowRoles overrides or augments the target service's FlowRoles for
	// chronological taint evaluation.
	TargetFlowRoles     []api.FlowRole
	AllowedTargetScopes []string

	// TargetScope and PayloadSHA256 carry single-shot P-256 tp_declassify
	// binding inputs when evaluating a declassified outbound request.
	TargetScope   string
	PayloadSHA256 []byte

	// PreCheckOnly checks tp_declassify / tp_hw_pop nonces without consuming
	// them on multi-pass verifiers (such as pre-body HTTP MCP authorization).
	PreCheckOnly bool

	// PinnedToolManifest holds the merged 32-byte RFC 8785 JCS SHA-256 MCP
	// tool-manifest digest extracted from Block-0 mcp_tool_manifest, TAR
	// pinned_tool_manifests, and ServiceInfo.ToolManifestSha256.
	PinnedToolManifest []byte

	// OnManifestAlert optionally receives inline MCP tool-manifest integrity
	// violations for security telemetry and external auditor alerting.
	OnManifestAlert func(MCPManifestAlert)
}

// HTTPRequestFacts is what an HTTP request contributes to policy.
type HTTPRequestFacts struct {
	Method string
	Path   string
}

// EgressFacts is the destination of an egress request.
type EgressFacts struct {
	Host string
	Port int
}

// recoverStreamHandler isolates a panic while processing untrusted peer bytes
// to the single stream, resetting it instead of crashing the whole node.
func recoverStreamHandler(name string, next network.StreamHandler) network.StreamHandler {
	return func(s network.Stream) {
		defer func() {
			if r := recover(); r != nil {
				logger.Errorf("[%s] panic recovered from peer %s: %v\n%s", name, s.Conn().RemotePeer(), r, debug.Stack())
				_ = s.Reset()
			}
		}()
		next(s)
	}
}

// trackingStream wraps a network.Stream to count bytes read and written.
type trackingStream struct {
	network.Stream
	bytesRead    atomic.Int64
	bytesWritten atomic.Int64
}

func (t *trackingStream) Read(p []byte) (n int, err error) {
	n, err = t.Stream.Read(p)
	t.bytesRead.Add(int64(n))
	return n, err
}
func (t *trackingStream) Write(p []byte) (n int, err error) {
	n, err = t.Stream.Write(p)
	t.bytesWritten.Add(int64(n))
	return n, err
}

// WithBiscuitAuth enforces a Protobuf handshake on a stream before calling the next handler.
func (n *AgentMeshNode) WithBiscuitAuth(next func(network.Stream, RequestContext)) network.StreamHandler {
	return func(s network.Stream) {
		ts := &trackingStream{Stream: s}
		remotePeer := s.Conn().RemotePeer()
		var reqCtx RequestContext

		defer func() {
			target := reqCtx.Target
			if target == "" {
				target = "unauthenticated_or_failed"
			}
			logger.Infow("Stream Accounting",
				"peer_id", remotePeer.String(),
				"target", truncateForLog(target),
				"protocol", reqCtx.Protocol,
				"bytes_read", ts.bytesRead.Load(),
				"bytes_written", ts.bytesWritten.Load(),
			)
			if err := ts.Close(); err != nil {
				logger.Debugf("[Auth] Failed to close stream: %v", err)
			}
		}()

		if !n.rateLimiter.Allow(remotePeer.String()) {
			logger.Warnf("[Auth] Rate limit exceeded for %s, dropping connection", remotePeer)
			_ = ts.Reset()
			return
		}

		// The peer is not authorized yet: it gets the handshake budget to
		// produce its frame, not an open-ended hold on this goroutine.
		if err := ts.SetReadDeadline(time.Now().Add(authHandshakeTimeout)); err != nil {
			logger.Debugf("[Auth] Failed to set auth frame deadline for %s: %v", remotePeer, err)
		}

		// Read AuthFrame
		reader := msgio.NewVarintReaderSize(ts, 1024*64)
		msg, err := reader.ReadMsg()
		if err != nil {
			logger.Errorf("[Auth] Failed to read auth frame from %s: %v", remotePeer, err)
			return
		}
		defer reader.ReleaseMsg(msg)

		var authFrame api.AuthFrame
		if err := proto.Unmarshal(msg, &authFrame); err != nil {
			logger.Warnf("[Auth] Invalid auth frame from %s", remotePeer)
			return
		}
		if n.restoreFrozen.Load() {
			logger.Warnf("[Auth] Rejecting auth frame from %s: post-restore entropy gate is frozen", remotePeer)
			_ = ts.Reset()
			return
		}
		if err := n.checkPeerQuorumMinEpoch(authFrame.GetQuorumMinEpoch()); err != nil {
			logger.Warnf("[Auth] Rejecting auth frame from %s: %v", remotePeer, err)
			writer := msgio.NewVarintWriter(ts)
			// Omit QuorumMinEpoch and numeric floor on failure so callers cannot echo it.
			respBytes, _ := proto.Marshal(&api.AuthResponse{Success: false, Error: ErrStaleQuorumEpoch.Error()})
			_ = writer.WriteMsg(respBytes)
			return
		}

		reqCtx = RequestContext{
			PeerID:        remotePeer,
			User:          "", // Not used in Authorize
			Protocol:      string(ts.Protocol()),
			Target:        authFrame.TargetService,
			AuthStartedAt: time.Now(),
		}

		writer := msgio.NewVarintWriter(ts)

		verified, err := n.verifyBiscuitTokenDetailed(authFrame.Biscuit, reqCtx)
		if err != nil {
			logger.Warnf("[Auth] AuthZ Denied %s: %v", remotePeer, err)
			resp := &api.AuthResponse{Success: false, Error: wireAuthError(err)}
			respBytes, _ := proto.Marshal(resp)
			_ = writer.WriteMsg(respBytes)
			return
		}
		reqCtx.User = verified.user
		reqCtx.Email = verified.email
		reqCtx.Roles = verified.roles
		reqCtx.Claims = verified.claims
		reqCtx.TaskRules = verified.taskRules
		reqCtx.EffectiveExp = verified.effectiveExp
		reqCtx.ActorNode = verified.actorNode
		reqCtx.RevocationIDs = verified.revocationIDs
		reqCtx.StreamTags = verified.streamTags
		reqCtx.PinnedToolManifest = verified.pinnedManifest

		if n.restoreFrozen.Load() {
			logger.Warnf("[Auth] Rejecting auth frame from %s: froze during verification", remotePeer)
			_ = ts.Reset()
			return
		}
		// Valid. Mutual auth: return our sealed control-plane-minted identity so
		// the caller can verify this node's attested facts (e.g. region) before
		// sending request data without being able to attenuate it offline.
		resp := &api.AuthResponse{Success: true, Biscuit: n.GetSealedIdentity(), QuorumMinEpoch: n.quorumMinEpoch.Load()}
		respBytes, _ := proto.Marshal(resp)
		if err := writer.WriteMsg(respBytes); err != nil {
			logger.Errorf("[Auth] Failed to write ACK to %s: %v", remotePeer, err)
			return
		}

		// Authorized: the session itself is long-lived, so the pre-auth
		// deadline comes off.
		if err := ts.SetReadDeadline(time.Time{}); err != nil {
			logger.Debugf("[Auth] Failed to clear auth frame deadline for %s: %v", remotePeer, err)
		}

		next(ts, reqCtx)
	}
}

type verifiedStreamAuth struct {
	user                     string
	email                    string
	roles                    []string
	claims                   map[string][]string
	taskRules                []*api.TaskAuthorizationRule
	effectiveExp             time.Time
	actorNode                string
	nodePeerID               string
	revocationIDs            []string
	streamTags               tokenCacheTags
	pinnedManifest           []byte
	usedDeclassify           bool
	declassifyEpoch          uint64
	consumedDeclassifyNonces [][sha256.Size]byte
}

func (n *AgentMeshNode) checkCallerRevoked(peerID peer.ID, actorNode string, revocationIDs []string) error {
	if err := n.checkPeerRevoked(peerID, actorNode); err != nil {
		return err
	}
	for _, id := range revocationIDs {
		if n.isRevocationIDRevoked(id) {
			return fmt.Errorf("caller biscuit %s is revoked", id)
		}
	}
	return nil
}

func (n *AgentMeshNode) checkPeerRevoked(peerID peer.ID, actorNode string) error {
	if n == nil {
		return nil
	}
	if peerID != "" && n.revocations.IsPeerIDBanned(peerID) {
		return fmt.Errorf("peer %s is revoked", peerID.String())
	}
	if actorNode != "" {
		if actorPID, err := peer.Decode(actorNode); err == nil {
			if n.revocations.IsPeerIDBanned(actorPID) {
				return fmt.Errorf("actor_node %s is revoked", actorPID.String())
			}
		}
	}
	return nil
}

// VerifyBiscuitToken checks revocation, cache, and evaluates the token against trusted keys and local policies.
func (n *AgentMeshNode) VerifyBiscuitToken(biscuitBytes []byte, reqCtx RequestContext) error {
	_, err := n.verifyBiscuitTokenDetailed(biscuitBytes, reqCtx)
	return err
}

func (n *AgentMeshNode) verifyBiscuitTokenWithRules(biscuitBytes []byte, reqCtx RequestContext) ([]*api.TaskAuthorizationRule, tokenCacheTags, error) {
	res, err := n.verifyBiscuitTokenDetailed(biscuitBytes, reqCtx)
	if err != nil {
		return nil, tokenCacheTags{}, err
	}
	return res.taskRules, res.streamTags, nil
}

func (n *AgentMeshNode) verifyBiscuitTokenWithDetails(biscuitBytes []byte, reqCtx RequestContext) ([]*api.TaskAuthorizationRule, tokenCacheTags, []byte, bool, error) {
	res, err := n.verifyBiscuitTokenDetailed(biscuitBytes, reqCtx)
	if err != nil {
		return nil, tokenCacheTags{}, nil, false, err
	}
	return res.taskRules, res.streamTags, res.pinnedManifest, res.usedDeclassify, nil
}

var errPeerRevoked = errors.New("peer is revoked")

// wireAuthError maps internal authorization failures to a fixed wire message so
// local Datalog check expressions and policy internals are never leaked to
// denied remote peers in AuthResponse.Error (R3-C01-15).
func wireAuthError(err error) string {
	if errors.Is(err, errPeerRevoked) {
		return errPeerRevoked.Error()
	}
	return "authorization denied"
}

func (n *AgentMeshNode) verifyBiscuitTokenDetailed(biscuitBytes []byte, reqCtx RequestContext) (*verifiedStreamAuth, error) {
	remotePeer := reqCtx.PeerID

	// Check non-evictable revocation store.
	if n.revocations.IsPeerIDBanned(remotePeer) {
		logger.Warnf("[Auth] Peer %s is revoked", remotePeer)
		return nil, errPeerRevoked
	}

	now := time.Now()
	opts := n.scopedVerifyOptions(now)
	if len(opts.TrustedTier0) == 0 && len(opts.TrustedLegacy) == 0 {
		return nil, fmt.Errorf("authorization failed: no trusted control plane keys")
	}
	parsed, _, verifyingKey, _, _, tier1Cert, err := identity.VerifyBiscuitWithScopeAuthorizer(biscuitBytes, "", n.BiscuitTimeout, opts)
	if err != nil {
		return nil, err
	}
	var tier1Scope *api.IssuerScopeConstraints
	if tier1Cert != nil {
		tier1Scope = tier1Cert.GetScope()
	}
	authorizer, err := identity.NewScopedAuthorizer(parsed.Biscuit, verifyingKey, tier1Scope, n.BiscuitTimeout)
	if err != nil {
		return nil, err
	}
	return n.authorizeParsed(parsed, authorizer, reqCtx, now)
}

func (n *AgentMeshNode) Authorize(rawToken []byte, req RequestContext, pubKey ed25519.PublicKey) error {
	_, err := n.authorizeDetailed(rawToken, req, pubKey)
	return err
}

func (n *AgentMeshNode) authorizeDetailed(rawToken []byte, req RequestContext, pubKey ed25519.PublicKey) (*verifiedStreamAuth, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key size: %d", len(pubKey))
	}
	now := time.Now()
	if opts := n.scopedVerifyOptions(now); len(opts.TrustedTier0) > 0 {
		parsed, _, verifyingKey, _, _, tier1Cert, err := identity.VerifyBiscuitWithScopeAuthorizer(rawToken, "", n.BiscuitTimeout, opts)
		if err != nil {
			return nil, err
		}
		var tier1Scope *api.IssuerScopeConstraints
		if tier1Cert != nil {
			tier1Scope = tier1Cert.GetScope()
		}
		authorizer, err := identity.NewScopedAuthorizer(parsed.Biscuit, verifyingKey, tier1Scope, n.BiscuitTimeout)
		if err != nil {
			return nil, err
		}
		return n.authorizeParsed(parsed, authorizer, req, now)
	}
	parsed, err := identity.UnmarshalInboundWithOptions(rawToken, n.inboundVerifyOptions())
	if err != nil {
		return nil, fmt.Errorf("invalid biscuit: %w", err)
	}
	authorizer, err := parsed.Biscuit.Authorizer(pubKey, identity.AuthorizerOptions(n.BiscuitTimeout)...)
	if err != nil {
		return nil, err
	}
	return n.authorizeParsed(parsed, authorizer, req, now)
}

func (n *AgentMeshNode) authorizeParsed(parsed *identity.ParsedInboundBiscuit, authorizer biscuit.Authorizer, req RequestContext, now time.Time) (*verifiedStreamAuth, error) {
	b := parsed.Biscuit
	taskRules := parsed.TaskRules
	if n.IsBiscuitRevoked(b) {
		logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", "biscuit is revoked")...)
		return nil, fmt.Errorf("biscuit is revoked")
	}

	if err := identity.RequireAuthorityRequestBinding(b, req.PeerID); err != nil {
		return nil, err
	}

	var auditorPeers []string
	if req.PeerID != "" {
		auditorPeers = append(auditorPeers, req.PeerID.String())
	}
	for _, factName := range []string{api.FactNode, api.FactActorNode, api.FactClientPeerID} {
		if pVals, qErr := queryStringFacts(authorizer, factName); qErr == nil {
			for _, pv := range pVals {
				if pv != "" && !slices.Contains(auditorPeers, pv) {
					auditorPeers = append(auditorPeers, pv)
				}
			}
		}
	}
	auditorFloorRank := n.auditorTierFloorForPeers(auditorPeers, now)

	// The request as every enforcement point describes it: the service it
	// names, or the connection protocol in the system namespace when it
	// names none; the HTTP line and egress destination when present; and
	// the connection peer, which binds client_peer_id to this stream.
	meshReq := identity.MeshRequest{
		ConnectionPeer:       req.PeerID,
		Unrestricted:         req.Local,
		MCPTool:              req.MCPTool,
		AllowMCPStreamInit:   req.AllowMCPStreamInit || (req.HTTP == nil && req.MCPTool == "" && req.Protocol == string(api.MCPProtocolID)),
		AuditorTierFloorRank: auditorFloorRank,
		HWPoPNonceCache:      n.getHWPoPNonceCache(),
		ParsedInbound:        parsed,
		Now:                  now,
	}
	if req.Target == "" {
		meshReq.ServiceType = api.SystemNamespace
		meshReq.ServiceName = req.Protocol
	} else {
		rawType, rawName := api.ParseServiceTarget(req.Target)
		meshReq.ServiceType = strings.ToLower(rawType)
		meshReq.ServiceName = rawName
		if meshReq.ServiceType == api.ServiceTypeStringEgress {
			meshReq.ServiceName = api.NormalizeMeshHost(rawName)
		}
	}
	meshReq.HWPoPPreCheckOnly = req.PreCheckOnly
	if req.HTTP != nil {
		meshReq.HasHTTP = true
		meshReq.Method = req.HTTP.Method
		meshReq.Path = req.HTTP.Path
	}
	if req.Egress != nil {
		meshReq.HasEgress = true
		meshReq.EgressHost = req.Egress.Host
		meshReq.EgressPort = int64(req.Egress.Port)
	}

	pol, err := n.meshPolicy()
	if err != nil {
		return nil, err
	}
	if err := identity.AuthorizeMeshRequest(authorizer, meshReq, pol); err != nil {
		logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", err.Error())...)
		logger.Debugf("Authorizer failure: %v, token: %s", err, b.String())
		logger.Debugf("Authorizer state: %s", authorizer.PrintWorld())
		return nil, err
	}

	// Enforce per-service ServiceInfo.min_caller_hw_tier and
	// required_caller_hw_caps on ALL service invocation paths (/libp2p-http,
	// /mesh/mcp/1.0.0, ext_authz, and local egress), and gather target FlowRoles
	// and pinned MCP tool-manifest digest for chronological taint evaluation.
	var svcInfo *api.ServiceInfo
	if n.services != nil && meshReq.ServiceType != "" && meshReq.ServiceType != api.SystemNamespace && meshReq.ServiceName != "" {
		if svcType, stErr := api.ParseServiceType(meshReq.ServiceType); stErr == nil {
			if svc, ok := n.services.GetTyped(svcType, meshReq.ServiceName); ok && svc != nil && svc.Info() != nil {
				svcInfo = svc.Info()
				if hwErr := checkAuthorizerServiceHardware(authorizer, svcInfo); hwErr != nil {
					logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", hwErr.Error())...)
					return nil, hwErr
				}
			}
		}
	}

	if n.nodeConfig != nil && (n.nodeConfig.RequireTaskScope || n.nodeConfig.MaxTaskTTL > 0) && (!req.Local || req.Protocol == "ext_authz") {
		if len(taskRules) == 0 {
			logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", "task-scoped credential (tar_block) is required")...)
			return nil, fmt.Errorf("task-scoped credential (tar_block) is required")
		}
		if n.nodeConfig.MaxTaskTTL > 0 {
			authExp, expErr := queryExpiration(authorizer)
			if expErr != nil {
				logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", "missing credential expiration for max_task_ttl check")...)
				return nil, fmt.Errorf("credential expiration required for max_task_ttl: %w", expErr)
			}
			effectiveExp := api.EffectiveTARExpiration(authExp, taskRules)
			if effectiveExp.IsZero() {
				logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", "effective credential expiration is zero")...)
				return nil, fmt.Errorf("effective credential expiration is zero")
			}
			if remaining := time.Until(effectiveExp); remaining > n.nodeConfig.MaxTaskTTL {
				reason := fmt.Sprintf("credential remaining lifetime %s exceeds max_task_ttl %s", remaining.Round(time.Second), n.nodeConfig.MaxTaskTTL)
				logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", reason)...)
				return nil, errors.New(reason)
			}
		}
	}

	// Combine target FlowRoles from RequestContext, ServiceInfo, and node metadata.
	targetFlowRoles := slices.Clone(req.TargetFlowRoles)
	if svcInfo != nil {
		for _, r := range svcInfo.GetFlowRoles() {
			if r != api.FlowRole_FLOW_ROLE_UNSPECIFIED && !slices.Contains(targetFlowRoles, r) {
				targetFlowRoles = append(targetFlowRoles, r)
			}
		}
	}
	if meshReq.ServiceType != "" && meshReq.ServiceName != "" {
		metaRoles, _ := n.GetServiceFlowMetadata(api.CanonicalServiceKey(meshReq.ServiceType + "://" + meshReq.ServiceName))
		for _, r := range metaRoles {
			if r != api.FlowRole_FLOW_ROLE_UNSPECIFIED && !slices.Contains(targetFlowRoles, r) {
				targetFlowRoles = append(targetFlowRoles, r)
			}
		}
	}
	if meshReq.ServiceType == api.ServiceTypeStringEgress && len(targetFlowRoles) == 0 {
		targetFlowRoles = []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS}
	}

	// Never conflate unrelated remote peers into domain 0: only consult the
	// local enclave taint floor when a non-zero attributed TaintDomainID is present.
	var enclaveFloor *identity.TaintFloor
	if req.TaintDomainID != 0 {
		enclaveFloor = n.taintCtrl.Floor(req.TaintDomainID)
	}
	targetScope := req.TargetScope
	if targetScope == "" && meshReq.ServiceType != "" && meshReq.ServiceName != "" {
		targetScope = api.CanonicalServiceKey(meshReq.ServiceType + "://" + meshReq.ServiceName)
	}
	allowedScopes := slices.Clone(req.AllowedTargetScopes)
	if targetScope != "" && !slices.Contains(allowedScopes, targetScope) {
		allowedScopes = append(allowedScopes, targetScope)
	}
	if targetScope != "" && n.Host != nil && n.Host.ID() != "" {
		pinned := targetScope + "@" + n.Host.ID().String()
		if !slices.Contains(allowedScopes, pinned) {
			allowedScopes = append(allowedScopes, pinned)
		}
	}

	var taintOutcome *identity.TaintChainOutcome
	usedDeclassify := false
	var declassifyEpoch uint64
	if enclaveFloor != nil {
		declassifyEpoch = enclaveFloor.TaintEpoch
	}
	if len(taskRules) > 0 || len(parsed.ThirdPartyBlocks) > 0 || enclaveFloor != nil {
		var tErr error
		taintOutcome, tErr = identity.EvaluateTaskAndTaintChain(parsed, identity.TaintEvaluationRequest{
			TaskRequest:          meshReq.TaskRequest(),
			TargetFlowRoles:      targetFlowRoles,
			TargetScope:          targetScope,
			AllowedTargetScopes:  allowedScopes,
			PayloadSHA256:        req.PayloadSHA256,
			EnclaveFloor:         enclaveFloor,
			DeclassifyNonceCache: n.getDeclassifyNonceCache(),
			PreCheckOnly:         req.PreCheckOnly,
			Authorizer:           authorizer,
			Now:                  now,
		})
		if tErr != nil {
			logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", tErr.Error())...)
			return nil, tErr
		}
		usedDeclassify = taintOutcome != nil && taintOutcome.UsedDeclassify
	}
	var consumedDeclassifyNonces [][sha256.Size]byte
	if taintOutcome != nil && len(taintOutcome.ConsumedNonceKeys) > 0 {
		consumedDeclassifyNonces = slices.Clone(taintOutcome.ConsumedNonceKeys)
	}

	// Merge pinned MCP tool-manifest SHA-256 digests from Block-0
	// mcp_tool_manifest, TAR pinned_tool_manifests, and ServiceInfo (fail-closed
	// on any mismatch between sources).
	var pinnedManifest []byte
	if meshReq.ServiceType == api.ServiceTypeStringMCP && meshReq.ServiceName != "" {
		svcKey := api.CanonicalServiceKey(api.MCPServicePrefix + meshReq.ServiceName)
		authManifests, mErr := identity.ExtractAuthorityToolManifests(authorizer)
		if mErr != nil {
			return nil, mErr
		}
		var sources [][]byte
		if svcInfo != nil && len(svcInfo.GetToolManifestSha256()) > 0 {
			sources = append(sources, svcInfo.GetToolManifestSha256())
		}
		if d, ok := authManifests[svcKey]; ok {
			sources = append(sources, d[:])
		}
		if taintOutcome != nil {
			if d, ok := taintOutcome.PinnedToolManifests[svcKey]; ok {
				sources = append(sources, d[:])
			}
		}
		if len(req.PinnedToolManifest) > 0 {
			sources = append(sources, req.PinnedToolManifest)
		}
		if d, ok := n.GetPinnedMCPToolManifest(svcKey); ok {
			sources = append(sources, d[:])
		}
		merged, hasMerged, mergeErr := identity.MergePinnedToolManifests(sources...)
		if mergeErr != nil {
			return nil, mergeErr
		}
		if hasMerged {
			pinnedManifest = slices.Clone(merged[:])
		}
	}

	var userStr, emailStr, roleStr, actorNodeStr, nodePeerIDStr string
	var userStrs []string
	var actorNodes []string

	userFacts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_user", IDs: []biscuit.Term{biscuit.Variable("u")}},
		Body: []biscuit.Predicate{{Name: api.FactUser, IDs: []biscuit.Term{biscuit.Variable("u")}}},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to query user facts: %w", err)
	}
	for _, f := range userFacts {
		if len(f.IDs) == 1 {
			if s, ok := f.IDs[0].(biscuit.String); ok && string(s) != "" {
				if !slices.Contains(userStrs, string(s)) {
					userStrs = append(userStrs, string(s))
				}
			}
		}
	}
	if len(userStrs) > 0 {
		userStr = userStrs[0]
	}

	emailFacts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_email", IDs: []biscuit.Term{biscuit.Variable("e")}},
		Body: []biscuit.Predicate{{Name: api.FactEmail, IDs: []biscuit.Term{biscuit.Variable("e")}}},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to query email facts: %w", err)
	}
	if len(emailFacts) > 0 && len(emailFacts[0].IDs) > 0 {
		if s, ok := emailFacts[0].IDs[0].(biscuit.String); ok {
			emailStr = string(s)
		}
	}

	var roles []string
	roleFacts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_role", IDs: []biscuit.Term{biscuit.Variable("r")}},
		Body: []biscuit.Predicate{{Name: api.FactRole, IDs: []biscuit.Term{biscuit.Variable("r")}}},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to query role facts: %w", err)
	}
	for _, f := range roleFacts {
		if len(f.IDs) > 0 {
			if s, ok := f.IDs[0].(biscuit.String); ok {
				roles = append(roles, string(s))
				if roleStr == "" {
					roleStr = string(s)
				}
			}
		}
	}

	idClaims := make(map[string][]string)
	if userStr != "" {
		idClaims[api.FactUser] = []string{userStr}
	}
	if emailStr != "" {
		idClaims[api.FactEmail] = []string{emailStr}
	}
	if facts, _ := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_group", IDs: []biscuit.Term{biscuit.Variable("g")}},
		Body: []biscuit.Predicate{{Name: api.FactGroup, IDs: []biscuit.Term{biscuit.Variable("g")}}},
	}); len(facts) > 0 {
		for _, f := range facts {
			if len(f.IDs) > 0 {
				if s, ok := f.IDs[0].(biscuit.String); ok {
					idClaims[api.FactGroup] = append(idClaims[api.FactGroup], string(s))
				}
			}
		}
	}
	if facts, _ := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_idp_role", IDs: []biscuit.Term{biscuit.Variable("r")}},
		Body: []biscuit.Predicate{{Name: api.FactIdpRole, IDs: []biscuit.Term{biscuit.Variable("r")}}},
	}); len(facts) > 0 {
		for _, f := range facts {
			if len(f.IDs) > 0 {
				if s, ok := f.IDs[0].(biscuit.String); ok {
					idClaims[api.FactIdpRole] = append(idClaims[api.FactIdpRole], string(s))
				}
			}
		}
	}

	actorFacts, err := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_actor_node", IDs: []biscuit.Term{biscuit.Variable("a")}},
		Body: []biscuit.Predicate{{Name: api.FactActorNode, IDs: []biscuit.Term{biscuit.Variable("a")}}},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to query actor_node facts: %w", err)
	}
	for _, f := range actorFacts {
		if len(f.IDs) == 1 {
			if s, ok := f.IDs[0].(biscuit.String); ok && string(s) != "" {
				if !slices.Contains(actorNodes, string(s)) {
					actorNodes = append(actorNodes, string(s))
				}
			}
		}
	}

	if facts, _ := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_node", IDs: []biscuit.Term{biscuit.Variable("n")}},
		Body: []biscuit.Predicate{{Name: api.FactNode, IDs: []biscuit.Term{biscuit.Variable("n")}}},
	}); len(facts) > 0 && len(facts[0].IDs) > 0 {
		if s, ok := facts[0].IDs[0].(biscuit.String); ok {
			if pid, pErr := peer.Decode(string(s)); pErr == nil {
				nodePeerIDStr = pid.String()
			} else {
				logger.Warnw("Ignoring uncanonicalizable node peer ID fact in Biscuit", "raw_node", string(s), "error", pErr.Error())
			}
		}
	}

	auditFields := append(req.auditFields(),
		"decision", "allow",
		"user", userStr,
		"email", emailStr,
		"role", roleStr,
	)
	now = time.Now()
	streamTags := tokenCacheTags{
		BiscuitIDs: biscuitIDKeys(b.RevocationIds()),
	}
	if rkid := b.RootKeyID(); rkid != nil {
		if n.revocations.IsIntermediateKeyRevoked(*rkid, now) {
			logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", "intermediate issuer key is revoked")...)
			return nil, errors.New("intermediate issuer key is revoked")
		}
		streamTags.RootKeyIDs = append(streamTags.RootKeyIDs, *rkid)
	}
	if req.PeerID != "" {
		streamTags.PeerIDs = append(streamTags.PeerIDs, req.PeerID.String())
	}
	for _, actorNodeStrVal := range actorNodes {
		actorPID, pErr := peer.Decode(actorNodeStrVal)
		if pErr != nil {
			return nil, fmt.Errorf("invalid actor_node peer ID in biscuit: %w", pErr)
		}
		canonicalActor := actorPID.String()
		if actorNodeStr == "" {
			actorNodeStr = canonicalActor
		}
		if !slices.Contains(streamTags.PeerIDs, canonicalActor) {
			streamTags.PeerIDs = append(streamTags.PeerIDs, canonicalActor)
		}
		if n.revocations.IsPeerBanned(canonicalActor) {
			logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", "actor_node is revoked")...)
			return nil, fmt.Errorf("actor_node %s is revoked", canonicalActor)
		}
	}
	if len(actorNodes) > 0 {
		auditFields = append(auditFields, "actor_node", actorNodes[0])
	}

	claims, cErr := queryClaimFacts(authorizer)
	if cErr != nil {
		return nil, fmt.Errorf("failed to query claim facts: %w", cErr)
	}
	if len(claims) > 0 {
		auditFields = append(auditFields, "claims", api.FormatClaims(claims))
		subjects := make([]string, 0, len(userStrs)+len(claims["sub"]))
		for _, u := range userStrs {
			if !slices.Contains(subjects, u) {
				subjects = append(subjects, u)
			}
		}
		for _, sub := range claims["sub"] {
			if sub != "" && !slices.Contains(subjects, sub) {
				subjects = append(subjects, sub)
			}
		}
		for _, iss := range claims["iss"] {
			for _, sub := range subjects {
				d, dErr := api.SubjectRevocationDigest(iss, sub)
				if dErr != nil {
					continue
				}
				if !slices.Contains(streamTags.SubjectDigests, d) {
					streamTags.SubjectDigests = append(streamTags.SubjectDigests, d)
				}
				if n.revocations.IsSubjectDigestRevoked(d, now) {
					logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", "subject is revoked")...)
					return nil, errors.New("subject is revoked")
				}
			}
		}
	}

	for _, factName := range []string{"hw_key_hash", "actor_hw_key_hash"} {
		facts, qErr := authorizer.Query(biscuit.Rule{
			Head: biscuit.Predicate{Name: "get_hw", IDs: []biscuit.Term{biscuit.Variable("h")}},
			Body: []biscuit.Predicate{{Name: factName, IDs: []biscuit.Term{biscuit.Variable("h")}}},
		})
		if qErr != nil {
			return nil, fmt.Errorf("failed to query %s facts: %w", factName, qErr)
		}
		for _, f := range facts {
			if len(f.IDs) == 1 {
				if raw, ok := f.IDs[0].(biscuit.Bytes); ok && len(raw) == sha256.Size {
					var h [sha256.Size]byte
					copy(h[:], raw)
					if !slices.Contains(streamTags.HWKeyHashes, h) {
						streamTags.HWKeyHashes = append(streamTags.HWKeyHashes, h)
					}
					if n.revocations.IsHWKeyRevoked(h, now) {
						logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", "hardware key is revoked")...)
						return nil, errors.New("hardware key is revoked")
					}
				}
			}
		}
	}
	if parsed != nil {
		for _, tp := range parsed.ThirdPartyBlocks {
			if tp == nil || tp.KeyHash == ([sha256.Size]byte{}) {
				continue
			}
			if !slices.Contains(streamTags.HWKeyHashes, tp.KeyHash) {
				streamTags.HWKeyHashes = append(streamTags.HWKeyHashes, tp.KeyHash)
			}
			if n.revocations.IsHWKeyRevoked(tp.KeyHash, now) {
				logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", "third-party hardware key is revoked")...)
				return nil, errors.New("hardware key is revoked")
			}
		}
	}
	if len(taskRules) > 0 {
		auditFields = append(auditFields, "task", taskRules[len(taskRules)-1].GetName())
	}
	if labels, lErr := queryLabelFacts(authorizer); lErr == nil && len(labels) > 0 {
		auditFields = append(auditFields, "labels", api.FormatLabels(labels))
	}
	logger.Infow("Audit Traceability", auditFields...)

	var effectiveExp time.Time
	if authExp, expErr := queryExpiration(authorizer); expErr == nil {
		effectiveExp = api.EffectiveTARExpiration(authExp, taskRules)
	}

	return &verifiedStreamAuth{
		user:                     userStr,
		email:                    emailStr,
		roles:                    roles,
		claims:                   idClaims,
		taskRules:                taskRules,
		effectiveExp:             effectiveExp,
		actorNode:                actorNodeStr,
		nodePeerID:               nodePeerIDStr,
		revocationIDs:            encodeBiscuitRevocationIDs(b),
		streamTags:               streamTags,
		pinnedManifest:           pinnedManifest,
		usedDeclassify:           usedDeclassify,
		declassifyEpoch:          declassifyEpoch,
		consumedDeclassifyNonces: consumedDeclassifyNonces,
	}, nil
}

func checkAuthorizerServiceHardware(authorizer biscuit.Authorizer, svcInfo *api.ServiceInfo) error {
	if svcInfo == nil {
		return nil
	}
	minTier := svcInfo.GetMinCallerHwTier()
	reqCaps := svcInfo.GetRequiredCallerHwCaps()
	if minTier == api.HardwareTier_HARDWARE_TIER_UNSPECIFIED && reqCaps == 0 {
		return nil
	}
	if minTier != api.HardwareTier_HARDWARE_TIER_UNSPECIFIED {
		missingFacts, err := authorizer.Query(biscuit.Rule{
			Head: biscuit.Predicate{Name: "q_miss", IDs: []biscuit.Term{biscuit.Variable("v")}},
			Body: []biscuit.Predicate{{Name: api.FactHWTierMissing, IDs: []biscuit.Term{biscuit.Variable("v")}}},
		})
		if err != nil {
			return fmt.Errorf("query %s: %w", api.FactHWTierMissing, err)
		}
		if len(missingFacts) > 0 {
			return fmt.Errorf("service %q requires hardware tier %v, but caller lacks hardware attestation", svcInfo.GetName(), minTier)
		}
		rankFacts, err := authorizer.Query(biscuit.Rule{
			Head: biscuit.Predicate{Name: "q_eff", IDs: []biscuit.Term{biscuit.Variable("r")}},
			Body: []biscuit.Predicate{{Name: api.FactEffectiveHWRank, IDs: []biscuit.Term{biscuit.Variable("r")}}},
		})
		if err != nil {
			return fmt.Errorf("query %s: %w", api.FactEffectiveHWRank, err)
		}
		if len(rankFacts) == 0 {
			return fmt.Errorf("service %q requires hardware tier %v, but caller effective hardware rank is absent", svcInfo.GetName(), minTier)
		}
		var worstRank int64 = -1
		for _, f := range rankFacts {
			if len(f.IDs) == 1 {
				if r, ok := f.IDs[0].(biscuit.Integer); ok && int64(r) > worstRank {
					worstRank = int64(r)
				}
			}
		}
		if worstRank < 0 || !api.HardwareTierMeetsMin(worstRank, minTier) {
			return fmt.Errorf("caller effective hardware rank %d does not satisfy service %q min_caller_hw_tier %v", worstRank, svcInfo.GetName(), minTier)
		}
	}
	if reqCaps != 0 {
		capFacts, err := authorizer.Query(biscuit.Rule{
			Head: biscuit.Predicate{Name: "q_caps", IDs: []biscuit.Term{biscuit.Variable("m")}},
			Body: []biscuit.Predicate{{Name: api.FactEffectiveHWCapsMask, IDs: []biscuit.Term{biscuit.Variable("m")}}},
		})
		if err != nil {
			return fmt.Errorf("query %s: %w", api.FactEffectiveHWCapsMask, err)
		}
		if len(capFacts) == 0 {
			return fmt.Errorf("service %q requires hardware capabilities 0x%x, but caller capability mask is absent", svcInfo.GetName(), reqCaps)
		}
		for _, f := range capFacts {
			if len(f.IDs) == 1 {
				if m, ok := f.IDs[0].(biscuit.Integer); !ok || !api.HardwareCapMaskSatisfies(uint64(m), reqCaps) {
					return fmt.Errorf("caller hardware capabilities do not satisfy service %q required_caller_hw_caps 0x%x", svcInfo.GetName(), reqCaps)
				}
			}
		}
	}
	return nil
}

// auditFields is what every authorization decision logs about the request:
// who asked, for what, and the request facts policy saw. One line per
// decision, allow or deny, is the audit trail of the PEP.
func (req RequestContext) auditFields() []any {
	fields := []any{
		"peer_id", req.PeerID.String(),
		"target", req.Target,
		"protocol", req.Protocol,
	}
	if req.HTTP != nil {
		fields = append(fields, "method", req.HTTP.Method, "path", req.HTTP.Path)
	}
	if req.Egress != nil {
		fields = append(fields, "host", req.Egress.Host, "port", req.Egress.Port)
	}
	if req.MCPTool != "" {
		fields = append(fields, "mcp_tool", req.MCPTool)
	}
	return fields
}

// meshPolicy is what this node adds to every authorization it performs,
// on whichever path the request arrived: the target facts of its own
// credential, its local attenuation from agentmesh-node.yaml, and the mesh
// policy rules it last synced. Both the in-mesh verifier
// (verifyBiscuitTokenWithRules) and the external ingress handler build their
// authorizer from this one value, so neither can drift from the other.
func (n *AgentMeshNode) meshPolicy() (identity.MeshPolicy, error) {
	targetFacts, err := n.ownTargetFacts()
	if err != nil {
		return identity.MeshPolicy{}, err
	}
	n.MeshPolicyMu.RLock()
	meshRules := n.MeshPolicyRules
	n.MeshPolicyMu.RUnlock()

	pol := identity.MeshPolicy{TargetFacts: targetFacts, MeshRules: meshRules}
	if n.nodeConfig != nil {
		pol.LocalPolicies = n.nodeConfig.Policies
		pol.LocalChecks = n.nodeConfig.Checks
		pol.LocalRules = n.nodeConfig.Rules
	}
	return pol, nil
}

// ownTargetFacts queries this node's own credential for the target_fact()
// facts a caller's target grants are matched against. A node without an
// identity yet contributes none: BaselineTargetCheck then admits only a
// caller whose grant is unrestricted.
func (n *AgentMeshNode) ownTargetFacts() ([]biscuit.Fact, error) {
	ourIdentity := n.GetIdentity()
	if len(ourIdentity) == 0 {
		logger.Debugf("[Auth] Node identity is missing, no target facts to match against")
		return nil, nil
	}
	facts, err := identity.TargetFactsFromBiscuitWithScope(ourIdentity, n.BiscuitTimeout, n.scopedVerifyOptions(time.Now()))
	if err != nil {
		return nil, fmt.Errorf("failed to inject target facts: %w", err)
	}
	return facts, nil
}

// VerifiedCaller carries the cryptographically verified mesh caller identity
// attached to inbound /libp2p-http request contexts by StartIngressServer.
type VerifiedCaller struct {
	PeerID       string
	NodePeerID   string
	User         string
	Email        string
	Roles        []string
	Claims       map[string][]string
	ExpiresAt    time.Time
	CheckRevoked func() error
}

type verifiedCallerContextKey struct{}

// WithVerifiedCaller attaches a cryptographically verified mesh caller to ctx.
func WithVerifiedCaller(ctx context.Context, caller VerifiedCaller) context.Context {
	return context.WithValue(ctx, verifiedCallerContextKey{}, caller)
}

// VerifiedCallerFromContext extracts the verified mesh caller from ctx.
func VerifiedCallerFromContext(ctx context.Context) (VerifiedCaller, bool) {
	c, ok := ctx.Value(verifiedCallerContextKey{}).(VerifiedCaller)
	return c, ok
}
