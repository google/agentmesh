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
	"errors"
	"fmt"
	"runtime/debug"
	"sort"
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

	// CallerClaims holds verified claims from the caller's Biscuit token, if available.
	CallerClaims *identity.VerifiedBiscuitClaims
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

		reqCtx = RequestContext{
			PeerID:   remotePeer,
			User:     "", // Not used in Authorize
			Protocol: string(ts.Protocol()),
			Target:   authFrame.TargetService,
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
		if verified == nil || verified.callerClaims == nil {
			logger.Warnf("[Auth] AuthZ Denied %s: verified caller claims unavailable", remotePeer)
			resp := &api.AuthResponse{Success: false, Error: "authorization denied"}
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
		reqCtx.CallerClaims = verified.callerClaims

		// Valid. Mutual auth: return our sealed control-plane-minted identity so
		// the caller can verify this node's attested facts (e.g. region) before
		// sending request data without being able to attenuate it offline.
		resp := &api.AuthResponse{Success: true, Biscuit: n.GetSealedIdentity()}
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
	user          string
	email         string
	roles         []string
	claims        map[string][]string
	taskRules     []*api.TaskAuthorizationRule
	effectiveExp  time.Time
	actorNode     string
	nodePeerID    string
	revocationIDs []string
	callerClaims  *identity.VerifiedBiscuitClaims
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
	if n == nil || n.revokedPeers == nil {
		return nil
	}
	if peerID != "" {
		if _, isRevoked := n.revokedPeers.Get(peerID.String()); isRevoked {
			return fmt.Errorf("peer %s is revoked", peerID.String())
		}
	}
	if actorNode != "" {
		if actorPID, err := peer.Decode(actorNode); err == nil {
			if _, isRevoked := n.revokedPeers.Get(actorPID.String()); isRevoked {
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

func (n *AgentMeshNode) verifyBiscuitTokenWithRules(biscuitBytes []byte, reqCtx RequestContext) ([]*api.TaskAuthorizationRule, error) {
	res, err := n.verifyBiscuitTokenDetailed(biscuitBytes, reqCtx)
	if err != nil {
		return nil, err
	}
	return res.taskRules, nil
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

	// Check revocation cache
	if n.revokedPeers != nil {
		if _, isRevoked := n.revokedPeers.Get(remotePeer.String()); isRevoked {
			logger.Warnf("[Auth] Peer %s is revoked", remotePeer)
			return nil, errPeerRevoked
		}
	}

	n.keysMu.RLock()
	keys := n.trustedKeys
	n.keysMu.RUnlock()

	var authorized bool
	var result *verifiedStreamAuth
	var lastErr error
	for _, pubKey := range keys {
		logger.Infof("[Auth] Trying key: %x", pubKey.Key)
		if res, err := n.authorizeDetailed(biscuitBytes, reqCtx, pubKey.Key); err == nil {
			authorized = true
			result = res
			break
		} else {
			lastErr = err
			if !errors.Is(err, biscuit.ErrInvalidSignature) {
				break
			}
		}
	}

	if !authorized {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("authorization failed")
	}

	return result, nil
}

func (n *AgentMeshNode) Authorize(rawToken []byte, req RequestContext, pubKey ed25519.PublicKey) error {
	_, err := n.authorizeDetailed(rawToken, req, pubKey)
	return err
}

func (n *AgentMeshNode) authorizeDetailed(rawToken []byte, req RequestContext, pubKey ed25519.PublicKey) (*verifiedStreamAuth, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key size: %d", len(pubKey))
	}
	b, taskRules, err := identity.UnmarshalInbound(rawToken)
	if err != nil {
		return nil, fmt.Errorf("invalid biscuit: %w", err)
	}
	if n.IsBiscuitRevoked(b) {
		logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", "biscuit is revoked")...)
		return nil, fmt.Errorf("biscuit is revoked")
	}

	authorizer, err := b.Authorizer(pubKey, identity.AuthorizerOptions(n.BiscuitTimeout)...)
	if err != nil {
		return nil, err
	}

	if err := identity.RequireAuthorityRequestBinding(b, req.PeerID); err != nil {
		return nil, err
	}

	// The request as every enforcement point describes it: the service it
	// names, or the connection protocol in the system namespace when it
	// names none; the HTTP line and egress destination when present; and
	// the connection peer, which binds client_peer_id to this stream.
	meshReq := identity.MeshRequest{
		ConnectionPeer:     req.PeerID,
		Unrestricted:       req.Local,
		MCPTool:            req.MCPTool,
		AllowMCPStreamInit: req.AllowMCPStreamInit || (req.HTTP == nil && req.MCPTool == "" && req.Protocol == string(api.MCPProtocolID)),
	}
	if req.Target == "" {
		meshReq.ServiceType = api.SystemNamespace
		meshReq.ServiceName = req.Protocol
	} else {
		meshReq.ServiceType, meshReq.ServiceName = api.ParseServiceTarget(req.Target)
	}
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

	if len(taskRules) > 0 {
		if err := api.EvaluateTaskRules(taskRules, meshReq.TaskRequest(), time.Now()); err != nil {
			logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", err.Error())...)
			return nil, err
		}
	}

	var userStr, emailStr, roleStr, actorNodeStr, nodePeerIDStr, clientPeerIDStr string

	if facts, _ := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_user", IDs: []biscuit.Term{biscuit.Variable("u")}},
		Body: []biscuit.Predicate{{Name: api.FactUser, IDs: []biscuit.Term{biscuit.Variable("u")}}},
	}); len(facts) > 0 && len(facts[0].IDs) > 0 {
		if s, ok := facts[0].IDs[0].(biscuit.String); ok {
			userStr = string(s)
		}
	}

	if facts, _ := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_email", IDs: []biscuit.Term{biscuit.Variable("e")}},
		Body: []biscuit.Predicate{{Name: api.FactEmail, IDs: []biscuit.Term{biscuit.Variable("e")}}},
	}); len(facts) > 0 && len(facts[0].IDs) > 0 {
		if s, ok := facts[0].IDs[0].(biscuit.String); ok {
			emailStr = string(s)
		}
	}

	var roles []string
	if facts, _ := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_role", IDs: []biscuit.Term{biscuit.Variable("r")}},
		Body: []biscuit.Predicate{{Name: api.FactRole, IDs: []biscuit.Term{biscuit.Variable("r")}}},
	}); len(facts) > 0 {
		for _, f := range facts {
			if len(f.IDs) > 0 {
				if s, ok := f.IDs[0].(biscuit.String); ok {
					roles = append(roles, string(s))
					if roleStr == "" {
						roleStr = string(s)
					}
				}
			}
		}
		sort.Strings(roles)
	}

	idClaims := make(map[string][]string)
	if userStr != "" {
		idClaims[api.FactUser] = []string{userStr}
	}
	if emailStr != "" {
		idClaims[api.FactEmail] = []string{emailStr}
	}
	var groups []string
	if facts, _ := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_group", IDs: []biscuit.Term{biscuit.Variable("g")}},
		Body: []biscuit.Predicate{{Name: api.FactGroup, IDs: []biscuit.Term{biscuit.Variable("g")}}},
	}); len(facts) > 0 {
		for _, f := range facts {
			if len(f.IDs) > 0 {
				if s, ok := f.IDs[0].(biscuit.String); ok {
					groups = append(groups, string(s))
				}
			}
		}
		sort.Strings(groups)
		if len(groups) > 0 {
			idClaims[api.FactGroup] = groups
		}
	}
	var idpRoles []string
	if facts, _ := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_idp_role", IDs: []biscuit.Term{biscuit.Variable("r")}},
		Body: []biscuit.Predicate{{Name: api.FactIdpRole, IDs: []biscuit.Term{biscuit.Variable("r")}}},
	}); len(facts) > 0 {
		for _, f := range facts {
			if len(f.IDs) > 0 {
				if s, ok := f.IDs[0].(biscuit.String); ok {
					idpRoles = append(idpRoles, string(s))
				}
			}
		}
		sort.Strings(idpRoles)
		if len(idpRoles) > 0 {
			idClaims[api.FactIdpRole] = idpRoles
		}
	}

	if facts, _ := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_actor_node", IDs: []biscuit.Term{biscuit.Variable("a")}},
		Body: []biscuit.Predicate{{Name: api.FactActorNode, IDs: []biscuit.Term{biscuit.Variable("a")}}},
	}); len(facts) > 0 && len(facts[0].IDs) > 0 {
		if s, ok := facts[0].IDs[0].(biscuit.String); ok {
			actorNodeStr = string(s)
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

	if facts, _ := authorizer.Query(biscuit.Rule{
		Head: biscuit.Predicate{Name: "get_client_peer", IDs: []biscuit.Term{biscuit.Variable("c")}},
		Body: []biscuit.Predicate{{Name: api.FactClientPeerID, IDs: []biscuit.Term{biscuit.Variable("c")}}},
	}); len(facts) > 0 && len(facts[0].IDs) > 0 {
		if s, ok := facts[0].IDs[0].(biscuit.String); ok {
			if pid, pErr := peer.Decode(string(s)); pErr == nil {
				clientPeerIDStr = pid.String()
			}
		}
	}

	attestedClaims, cErr := queryClaimFacts(authorizer)
	if cErr != nil {
		logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", "failed to extract biscuit claims")...)
		return nil, fmt.Errorf("failed to extract biscuit claims: %w", cErr)
	}
	for k := range attestedClaims {
		sort.Strings(attestedClaims[k])
	}
	attestedLabels, lErr := queryLabelFacts(authorizer)
	if lErr != nil {
		logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", "failed to extract biscuit labels")...)
		return nil, fmt.Errorf("failed to extract biscuit labels: %w", lErr)
	}

	auditFields := append(req.auditFields(),
		"decision", "allow",
		"user", userStr,
		"email", emailStr,
		"role", roleStr,
	)
	if actorNodeStr != "" {
		if n.revokedPeers != nil {
			if actorPID, pErr := peer.Decode(actorNodeStr); pErr == nil {
				if _, isRevoked := n.revokedPeers.Get(actorPID.String()); isRevoked {
					logger.Infow("Audit Traceability", append(req.auditFields(), "decision", "deny", "reason", "actor_node is revoked")...)
					return nil, fmt.Errorf("actor_node %s is revoked", actorPID.String())
				}
			}
		}
		auditFields = append(auditFields, "actor_node", actorNodeStr)
	}
	if len(taskRules) > 0 {
		auditFields = append(auditFields, "task", taskRules[len(taskRules)-1].GetName())
	}
	if len(attestedClaims) > 0 {
		auditFields = append(auditFields, "claims", api.FormatClaims(attestedClaims))
	}
	if len(attestedLabels) > 0 {
		auditFields = append(auditFields, "labels", api.FormatLabels(attestedLabels))
	}
	logger.Infow("Audit Traceability", auditFields...)

	var effectiveExp time.Time
	if authExp, expErr := queryExpiration(authorizer); expErr == nil {
		effectiveExp = api.EffectiveTARExpiration(authExp, taskRules)
	}

	callerClaims := &identity.VerifiedBiscuitClaims{
		Biscuit:         b,
		VerifyingKey:    pubKey,
		User:            userStr,
		Email:           emailStr,
		Groups:          groups,
		IdpRoles:        idpRoles,
		Roles:           roles,
		Labels:          attestedLabels,
		Claims:          attestedClaims,
		NodePeerID:      nodePeerIDStr,
		ActorNodePeerID: actorNodeStr,
		ClientPeerID:    clientPeerIDStr,
		Expiration:      effectiveExp,
		RevocationIDs:   b.RevocationIds(),
		TaskRules:       taskRules,
	}

	return &verifiedStreamAuth{
		user:          userStr,
		email:         emailStr,
		roles:         roles,
		claims:        idClaims,
		taskRules:     taskRules,
		effectiveExp:  effectiveExp,
		actorNode:     actorNodeStr,
		nodePeerID:    nodePeerIDStr,
		revocationIDs: encodeBiscuitRevocationIDs(b),
		callerClaims:  callerClaims,
	}, nil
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
	ourB, err := biscuit.Unmarshal(ourIdentity)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal node identity: %w", err)
	}
	facts, err := identity.TargetFactsFromBiscuit(ourB, n.trustedPublicKeys(), n.BiscuitTimeout)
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
