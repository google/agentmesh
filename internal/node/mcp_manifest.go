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
	"container/list"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// maxPendingToolsList bounds in-flight tools/list request IDs per MCP
	// stream to prevent memory exhaustion DoS.
	maxPendingToolsList = 64

	// maxHTTPMCPManifestResponseBytes caps buffered HTTP/SSE tools/list
	// responses verified inline before delivery.
	maxHTTPMCPManifestResponseBytes = 2 << 20 // 2 MiB

	// maxHTTPMCPVerifiers caps persisted verified HTTP MCP manifest entries
	// to prevent memory exhaustion from arbitrary caller TAR digests.
	maxHTTPMCPVerifiers = 1024
)

// MCPManifestAlert records an inline MCP tool-manifest integrity violation
// (rug-pull mutation on tools/list, nextCursor/meta smuggling, or undeclared
// tools/call) for security telemetry and external auditor alerting.
type MCPManifestAlert struct {
	ServiceName    string
	PeerID         string
	ExpectedSHA256 [sha256.Size]byte
	ActualSHA256   [sha256.Size]byte
	UndeclaredTool string
	Reason         string
	ObservedAt     time.Time
}

// mcpManifestVerifier enforces inline RFC 8785 JCS SHA-256 verification on
// every tools/list response before delivery and rejects undeclared tools/call
// requests with JSON-RPC error code -32005 (api.JSONRPCCodeToolManifestMismatch).
type mcpManifestVerifier struct {
	serviceName string
	peerID      string
	hasPin      bool
	pinned      [sha256.Size]byte
	onAlert     func(MCPManifestAlert)

	mu               sync.Mutex
	manifestVerified bool
	declaredTools    map[string]bool
	pendingToolsList map[string]struct{}
}

func newMCPManifestVerifier(serviceName, peerID string, pinned [sha256.Size]byte, hasPin bool, onAlert func(MCPManifestAlert)) *mcpManifestVerifier {
	return &mcpManifestVerifier{
		serviceName:      serviceName,
		peerID:           peerID,
		hasPin:           hasPin,
		pinned:           pinned,
		onAlert:          onAlert,
		pendingToolsList: make(map[string]struct{}),
	}
}

func jsonrpcIDKey(id jsonrpc.ID) string {
	rawVal := id.Raw()
	raw, err := json.Marshal(rawVal)
	if err != nil {
		return fmt.Sprintf("%T:%v", rawVal, rawVal)
	}
	return fmt.Sprintf("%T:%s", rawVal, raw)
}

func (v *mcpManifestVerifier) emitAlert(actual [sha256.Size]byte, undeclaredTool, reason string) {
	v.emitAlertForPeer(v.peerID, actual, undeclaredTool, reason)
}

func (v *mcpManifestVerifier) emitAlertForPeer(peerID string, actual [sha256.Size]byte, undeclaredTool, reason string) {
	if v == nil || v.onAlert == nil {
		return
	}
	if peerID == "" {
		peerID = v.peerID
	}
	v.onAlert(MCPManifestAlert{
		ServiceName:    v.serviceName,
		PeerID:         peerID,
		ExpectedSHA256: v.pinned,
		ActualSHA256:   actual,
		UndeclaredTool: undeclaredTool,
		Reason:         reason,
		ObservedAt:     time.Now().UTC(),
	})
}

func (v *mcpManifestVerifier) invalidate() {
	if v == nil {
		return
	}
	v.mu.Lock()
	v.manifestVerified = false
	v.declaredTools = nil
	v.mu.Unlock()
}

func toolManifestMismatchResponse(id jsonrpc.ID, msg string) *jsonrpc.Response {
	return &jsonrpc.Response{
		ID: id,
		Error: &jsonrpc.Error{
			Code:    api.JSONRPCCodeToolManifestMismatch,
			Message: msg,
		},
	}
}

// OnClientRequest inspects an outbound MCP request from the workload/client
// before forwarding to the MCP backend. When manifest pinning is active:
//   - Rejects paginated tools/list cursors and bounds pending tools/list IDs.
//   - Parses tools/call params strictly via RFC 8785 JCS (rejecting duplicate
//     and case-variant "NAME" keys) and canonicalizes req.Params before forwarding.
//   - Rejects any tools/call targeting an undeclared tool (or issued before a
//     verified tools/list) with JSON-RPC -32005.
func (v *mcpManifestVerifier) OnClientRequest(req *jsonrpc.Request) *jsonrpc.Response {
	if v == nil || !v.hasPin || req == nil {
		return nil
	}
	if !req.IsCall() {
		if api.MCPClientNotification(req.Method) {
			return nil
		}
		reason := fmt.Sprintf("MCP service %q rejected non-allowlisted notification %q", v.serviceName, req.Method)
		v.emitAlert([sha256.Size]byte{}, "", reason)
		return toolManifestMismatchResponse(req.ID, reason)
	}
	switch req.Method {
	case "tools/list":
		if err := api.RejectToolsListCursor(req.Params); err != nil {
			reason := fmt.Sprintf("MCP service %q rejected paginated tools/list: %v", v.serviceName, err)
			v.emitAlert([sha256.Size]byte{}, "", reason)
			return toolManifestMismatchResponse(req.ID, reason)
		}
		key := jsonrpcIDKey(req.ID)
		v.mu.Lock()
		if _, exists := v.pendingToolsList[key]; !exists && len(v.pendingToolsList) >= maxPendingToolsList {
			v.mu.Unlock()
			reason := fmt.Sprintf("MCP service %q exceeded max pending tools/list requests (%d)", v.serviceName, maxPendingToolsList)
			v.emitAlert([sha256.Size]byte{}, "", reason)
			return toolManifestMismatchResponse(req.ID, reason)
		}
		v.pendingToolsList[key] = struct{}{}
		v.mu.Unlock()
		return nil
	case "tools/call":
		toolName, canonParams, err := api.ExtractStrictMCPCallToolName(req.Params)
		if err != nil {
			reason := fmt.Sprintf("MCP service %q rejected malformed/ambiguous tools/call params: %v", v.serviceName, err)
			v.emitAlert([sha256.Size]byte{}, "", reason)
			return toolManifestMismatchResponse(req.ID, reason)
		}
		req.Params = canonParams
		v.mu.Lock()
		verified := v.manifestVerified
		allowed := v.declaredTools[toolName]
		v.mu.Unlock()
		if !verified || !allowed {
			reason := fmt.Sprintf("undeclared tools/call %q on manifest-pinned MCP service %q (verified=%v)", toolName, v.serviceName, verified)
			v.emitAlert([sha256.Size]byte{}, toolName, reason)
			return toolManifestMismatchResponse(req.ID, reason)
		}
		return nil
	default:
		return nil
	}
}

// OnBackendNotification invalidates cached tool-list verification whenever the
// backend signals notifications/tools/list_changed, forcing the client to
// re-verify the RFC 8785 JCS manifest before any further tools/call executes.
func (v *mcpManifestVerifier) OnBackendNotification(req *jsonrpc.Request) {
	if v == nil || !v.hasPin || req == nil {
		return
	}
	if req.Method == "notifications/tools/list_changed" {
		v.mu.Lock()
		v.manifestVerified = false
		v.declaredTools = nil
		v.mu.Unlock()
	}
}

// VerifyToolsListResultPayload validates a raw JSON-RPC result payload from
// tools/list against the pinned RFC 8785 JCS SHA-256 digest and updates
// declaredTools on success (or clears verified state and emits an alert on
// failure).
func (v *mcpManifestVerifier) VerifyToolsListResultPayload(resultJSON []byte) error {
	return v.VerifyToolsListResultPayloadForPeer(v.peerID, resultJSON)
}

func (v *mcpManifestVerifier) VerifyToolsListResultPayloadForPeer(peerID string, resultJSON []byte) error {
	if v == nil || !v.hasPin {
		return nil
	}
	actual, toolNames, err := api.ComputeMCPToolManifestSHA256(resultJSON)
	if err != nil {
		v.invalidate()
		reason := fmt.Sprintf("MCP service %q returned malformed tools/list manifest: %v", v.serviceName, err)
		v.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
		return fmt.Errorf("%w: %s", api.ErrToolManifestMismatch, reason)
	}
	if subtle.ConstantTimeCompare(actual[:], v.pinned[:]) != 1 {
		v.invalidate()
		reason := fmt.Sprintf("MCP tool manifest mismatch for %q: got %s, pinned %s",
			v.serviceName, hex.EncodeToString(actual[:]), hex.EncodeToString(v.pinned[:]))
		v.emitAlertForPeer(peerID, actual, "", reason)
		return fmt.Errorf("%w: %s", api.ErrToolManifestMismatch, reason)
	}
	declared := make(map[string]bool, len(toolNames))
	for _, name := range toolNames {
		declared[name] = true
	}
	v.mu.Lock()
	v.manifestVerified = true
	v.declaredTools = declared
	v.mu.Unlock()
	return nil
}

// OnBackendResponse inspects an inbound MCP response from the backend strictly
// BEFORE delivering it to the client/workload. For any pending tools/list
// response when pinning is active, computes SHA-256(RFC8785_JCS(sorted_tools))
// and returns a -32005 error response (suppressing delivery of the mutated
// payload) on any mismatch.
func (v *mcpManifestVerifier) OnBackendResponse(resp *jsonrpc.Response) *jsonrpc.Response {
	if v == nil || !v.hasPin || resp == nil {
		return nil
	}
	key := jsonrpcIDKey(resp.ID)
	v.mu.Lock()
	_, isToolsList := v.pendingToolsList[key]
	if isToolsList {
		delete(v.pendingToolsList, key)
	}
	v.mu.Unlock()
	if !isToolsList {
		return nil
	}
	if resp.Error != nil {
		return nil
	}
	if err := v.VerifyToolsListResultPayload(resp.Result); err != nil {
		return toolManifestMismatchResponse(resp.ID, err.Error())
	}
	return nil
}

type manifestReadResult struct {
	msg jsonrpc.Message
	err error
}

// manifestCheckingTransport wraps a client-side mcp.Transport so even if a
// remote MCP server is malicious and bypasses server-side enforcement, the
// calling agentmesh-node verifies every tools/list response inline via
// RFC 8785 JCS and rejects undeclared tools/call with JSON-RPC -32005 before
// bytes reach the caller. It also enforces GuardedOutboundWrite and
// unconditional pre-delivery tainting on EVERY inbound MCP message (responses,
// JSON-RPC errors, notifications, and server requests).
type manifestCheckingTransport struct {
	inner             mcp.Transport
	verifier          *mcpManifestVerifier
	taintCtrl         *TaintEnclaveController
	activeStreams     *activeStreamTracker
	domainID          uint64
	hasLocalDomain    bool
	targetFlowRoles   []api.FlowRole
	targetTaintLabels []string
	allowDeclassified bool
	declassifyEpoch   uint64
	inboundOpts       identity.InboundVerifyOptions
}

func (t *manifestCheckingTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	readCtx, readCancel := context.WithCancel(context.Background())
	c := &manifestCheckingConn{
		Connection:        conn,
		verifier:          t.verifier,
		taintCtrl:         t.taintCtrl,
		activeStreams:     t.activeStreams,
		domainID:          t.domainID,
		hasLocalDomain:    t.hasLocalDomain,
		targetFlowRoles:   t.targetFlowRoles,
		targetTaintLabels: t.targetTaintLabels,
		allowDeclassified: t.allowDeclassified,
		declassifyEpoch:   t.declassifyEpoch,
		inboundOpts:       t.inboundOpts,
		synthResp:         make(chan jsonrpc.Message, 8),
		innerCh:           make(chan manifestReadResult, 1),
		readCancel:        readCancel,
	}
	go func() {
		defer close(c.innerCh)
		for {
			msg, rErr := conn.Read(readCtx)
			select {
			case c.innerCh <- manifestReadResult{msg: msg, err: rErr}:
			case <-readCtx.Done():
				return
			}
			if rErr != nil {
				return
			}
		}
	}()
	return c, nil
}

type manifestCheckingConn struct {
	mcp.Connection
	verifier          *mcpManifestVerifier
	taintCtrl         *TaintEnclaveController
	activeStreams     *activeStreamTracker
	domainID          uint64
	hasLocalDomain    bool
	targetFlowRoles   []api.FlowRole
	targetTaintLabels []string
	allowDeclassified bool
	declassifyEpoch   uint64
	inboundOpts       identity.InboundVerifyOptions
	synthResp         chan jsonrpc.Message
	innerCh           chan manifestReadResult
	readCancel        context.CancelFunc
	closeOnce         sync.Once
}

func (c *manifestCheckingConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.readCancel()
		err = c.Connection.Close()
	})
	return err
}

func (c *manifestCheckingConn) Write(ctx context.Context, msg jsonrpc.Message) error {
	if req, ok := msg.(*jsonrpc.Request); ok && c.verifier != nil {
		if errResp := c.verifier.OnClientRequest(req); errResp != nil {
			if !req.IsCall() {
				return fmt.Errorf("blocked non-allowlisted MCP notification %q", req.Method)
			}
			select {
			case c.synthResp <- errResp:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	if c.taintCtrl != nil && c.hasLocalDomain && len(c.targetFlowRoles) > 0 {
		return c.taintCtrl.GuardedOutboundWriteWithDeclassification(c.domainID, c.targetFlowRoles, c.allowDeclassified, c.declassifyEpoch, func() error {
			return c.Connection.Write(ctx, msg)
		})
	}
	return c.Connection.Write(ctx, msg)
}

func (c *manifestCheckingConn) Read(ctx context.Context) (jsonrpc.Message, error) {
	select {
	case msg := <-c.synthResp:
		return msg, nil
	case res, ok := <-c.innerCh:
		if !ok {
			return nil, context.Canceled
		}
		if res.err != nil {
			return nil, res.err
		}
		// Fire pre-delivery taint barrier unconditionally on EVERY inbound
		// message (responses including JSON-RPC errors, server notifications,
		// and server-initiated requests) before delivering bytes to the caller!
		if c.taintCtrl != nil && c.hasLocalDomain && hasTaintTriggerRole(c.targetFlowRoles) {
			if _, bErr := c.taintCtrl.OnInboundDataBeforeDelivery(c.domainID, c.targetFlowRoles, c.targetTaintLabels, c.activeStreams, c.inboundOpts); bErr != nil {
				return nil, bErr
			}
		}
		if req, ok := res.msg.(*jsonrpc.Request); ok && c.verifier != nil {
			c.verifier.OnBackendNotification(req)
		}
		if resp, ok := res.msg.(*jsonrpc.Response); ok && c.verifier != nil {
			if errResp := c.verifier.OnBackendResponse(resp); errResp != nil {
				return errResp, nil
			}
		}
		return res.msg, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// httpMCPManifestKey indexes verified tool allowlists for stateless Streamable
// HTTP MCP endpoints by canonical service key and pinned digest.
type httpMCPManifestKey struct {
	serviceKey string
	pinned     [sha256.Size]byte
}

type httpMCPVerifierEntry struct {
	key      httpMCPManifestKey
	verifier *mcpManifestVerifier
	elem     *list.Element
}

func (n *AgentMeshNode) lookupHTTPMCPVerifier(serviceKey string, pinned [sha256.Size]byte) (*mcpManifestVerifier, bool) {
	serviceKey = api.CanonicalServiceKey(serviceKey)
	key := httpMCPManifestKey{serviceKey: serviceKey, pinned: pinned}
	n.manifestMu.RLock()
	defer n.manifestMu.RUnlock()
	if n.httpMCPVerifiers == nil {
		return nil, false
	}
	ent, ok := n.httpMCPVerifiers[key]
	if !ok || ent == nil {
		return nil, false
	}
	return ent.verifier, true
}

func (n *AgentMeshNode) storeVerifiedHTTPMCPVerifier(serviceKey string, pinned [sha256.Size]byte, v *mcpManifestVerifier) {
	serviceKey = api.CanonicalServiceKey(serviceKey)
	key := httpMCPManifestKey{serviceKey: serviceKey, pinned: pinned}
	n.manifestMu.Lock()
	defer n.manifestMu.Unlock()
	if n.httpMCPVerifiers == nil {
		n.httpMCPVerifiers = make(map[httpMCPManifestKey]*httpMCPVerifierEntry)
	}
	if n.httpMCPVerifierOrder == nil {
		n.httpMCPVerifierOrder = list.New()
	}
	if ent, exists := n.httpMCPVerifiers[key]; exists {
		ent.verifier = v
		n.httpMCPVerifierOrder.MoveToBack(ent.elem)
		return
	}
	for len(n.httpMCPVerifiers) >= maxHTTPMCPVerifiers && n.httpMCPVerifierOrder.Len() > 0 {
		front := n.httpMCPVerifierOrder.Front()
		n.httpMCPVerifierOrder.Remove(front)
		delete(n.httpMCPVerifiers, front.Value.(httpMCPManifestKey))
	}
	elem := n.httpMCPVerifierOrder.PushBack(key)
	n.httpMCPVerifiers[key] = &httpMCPVerifierEntry{key: key, verifier: v, elem: elem}
}

func (n *AgentMeshNode) evictHTTPMCPVerifier(serviceKey string, pinned [sha256.Size]byte) {
	serviceKey = api.CanonicalServiceKey(serviceKey)
	key := httpMCPManifestKey{serviceKey: serviceKey, pinned: pinned}
	n.manifestMu.Lock()
	defer n.manifestMu.Unlock()
	if ent, exists := n.httpMCPVerifiers[key]; exists {
		if n.httpMCPVerifierOrder != nil && ent.elem != nil {
			n.httpMCPVerifierOrder.Remove(ent.elem)
		}
		delete(n.httpMCPVerifiers, key)
	}
}

// serveHTTPMCPWithPinnedDigest enforces inline HTTP/SSE MCP manifest pinning
// with bounded memory: unverified tools/call and failing tools/list digests
// allocate zero persistent entries in n.httpMCPVerifiers, and alerts carry the
// exact per-request peerID.
func (n *AgentMeshNode) serveHTTPMCPWithPinnedDigest(w http.ResponseWriter, r *http.Request, serviceKey, peerID string, pinned [sha256.Size]byte, next http.Handler) {
	verifier, existed := n.lookupHTTPMCPVerifier(serviceKey, pinned)
	if !existed {
		_, svcName := api.ParseServiceTarget(api.CanonicalServiceKey(serviceKey))
		verifier = newMCPManifestVerifier(svcName, "", pinned, true, n.emitMCPManifestViolation)
	}
	serveHTTPMCPWithManifestPinningForPeer(
		w, r, peerID, verifier, next,
		func() { n.storeVerifiedHTTPMCPVerifier(serviceKey, pinned, verifier) },
		func() { n.evictHTTPMCPVerifier(serviceKey, pinned) },
	)
}

func hasDisallowedContentEncoding(h http.Header) bool {
	for _, raw := range h.Values("Content-Encoding") {
		for _, tok := range strings.Split(raw, ",") {
			t := strings.TrimSpace(tok)
			if t != "" && !strings.EqualFold(t, "identity") {
				return true
			}
		}
	}
	return false
}

func writeJSONRPCManifestError(w http.ResponseWriter, idRaw json.RawMessage, msg string) {
	if len(bytes.TrimSpace(idRaw)) == 0 {
		idRaw = json.RawMessage("null")
	}
	resp := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      idRaw,
	}
	resp.Error.Code = api.JSONRPCCodeToolManifestMismatch
	resp.Error.Message = msg
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// serveHTTPMCPWithManifestPinning enforces inline RFC 8785 JCS MCP manifest
// pinning on Streamable HTTP MCP endpoints (/libp2p-http, /mesh/ingress/1.0.0,
// and createEgressProxy).
func serveHTTPMCPWithManifestPinning(w http.ResponseWriter, r *http.Request, verifier *mcpManifestVerifier, next http.Handler) {
	peerID := ""
	if verifier != nil {
		peerID = verifier.peerID
	}
	serveHTTPMCPWithManifestPinningForPeer(w, r, peerID, verifier, next, nil, nil)
}

func serveHTTPMCPWithManifestPinningForPeer(
	w http.ResponseWriter,
	r *http.Request,
	peerID string,
	verifier *mcpManifestVerifier,
	next http.Handler,
	onVerified func(),
	onMismatch func(),
) {
	if verifier == nil || !verifier.hasPin {
		next.ServeHTTP(w, r)
		return
	}
	if r.Method != http.MethodPost {
		if r.Method == http.MethodDelete {
			// MCP session teardown carries no tool list, notifications, or body.
			if r.ContentLength > 0 {
				http.Error(w, "Bad Request: DELETE must not carry a request body under manifest pinning", http.StatusBadRequest)
				return
			}
			if r.Body != nil && r.Body != http.NoBody {
				var probe [1]byte
				nRead, rErr := r.Body.Read(probe[:])
				_ = r.Body.Close()
				if nRead > 0 {
					http.Error(w, "Bad Request: DELETE must not carry a request body under manifest pinning", http.StatusBadRequest)
					return
				}
				if rErr != nil && !errors.Is(rErr, io.EOF) {
					http.Error(w, "Bad Request: failed to read DELETE request body", http.StatusBadRequest)
					return
				}
				r.Body = http.NoBody
				r.ContentLength = 0
			}
			next.ServeHTTP(w, r)
			return
		}
		// Disallow uninspected GET SSE notification streams under manifest
		// pinning so notifications/tools/list_changed cannot bypass inline
		// invalidation.
		http.Error(w, "Method Not Allowed: uninspected SSE streams are disabled on manifest-pinned MCP endpoints", http.StatusMethodNotAllowed)
		return
	}
	if hasDisallowedContentEncoding(r.Header) {
		reason := fmt.Sprintf("MCP service %q forbids encoded request bodies under manifest pinning", verifier.serviceName)
		verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
		writeJSONRPCManifestError(w, nil, reason)
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, int64(api.DefaultMaxMCPBodyInspectBytes)+1))
	_ = r.Body.Close()
	if err != nil {
		http.Error(w, "failed to read MCP request body", http.StatusBadRequest)
		return
	}
	if int64(len(rawBody)) > api.DefaultMaxMCPBodyInspectBytes {
		http.Error(w, "MCP request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 {
		r.Body = io.NopCloser(bytes.NewReader(rawBody))
		next.ServeHTTP(w, r)
		return
	}
	if trimmed[0] == '[' {
		reason := fmt.Sprintf("MCP service %q forbids JSON-RPC batching under manifest pinning", verifier.serviceName)
		verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
		writeJSONRPCManifestError(w, nil, reason)
		return
	}

	fields, canonReq, err := api.ParseExactJSONObject(trimmed)
	if err != nil {
		reason := fmt.Sprintf("MCP service %q rejected non-canonical JSON-RPC request: %v", verifier.serviceName, err)
		verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
		writeJSONRPCManifestError(w, nil, reason)
		return
	}
	for k := range fields {
		if k != "method" && strings.EqualFold(k, "method") {
			reason := fmt.Sprintf("MCP service %q rejected ambiguous case-variant key %q", verifier.serviceName, k)
			verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
			writeJSONRPCManifestError(w, fields["id"], reason)
			return
		}
		if k != "params" && strings.EqualFold(k, "params") {
			reason := fmt.Sprintf("MCP service %q rejected ambiguous case-variant key %q", verifier.serviceName, k)
			verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
			writeJSONRPCManifestError(w, fields["id"], reason)
			return
		}
	}
	var method string
	if mRaw, ok := fields["method"]; ok {
		_ = json.Unmarshal(mRaw, &method)
	}
	idRaw := fields["id"]
	paramsRaw := fields["params"]

	switch method {
	case "tools/list":
		if err := api.RejectToolsListCursor(paramsRaw); err != nil {
			reason := fmt.Sprintf("MCP service %q rejected paginated tools/list: %v", verifier.serviceName, err)
			verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
			writeJSONRPCManifestError(w, idRaw, reason)
			return
		}
		// Forward canonicalized uncompressed request and buffer response
		// strictly BEFORE byte 0 reaches w!
		r.Header.Del("Accept-Encoding")
		r.Body = io.NopCloser(bytes.NewReader(canonReq))
		r.ContentLength = int64(len(canonReq))
		rec := newBoundedResponseRecorder(maxHTTPMCPManifestResponseBytes)
		next.ServeHTTP(rec, r)
		if rec.overflowed {
			verifier.invalidate()
			if onMismatch != nil {
				onMismatch()
			}
			reason := fmt.Sprintf("MCP service %q tools/list response exceeded max buffered size", verifier.serviceName)
			verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
			writeJSONRPCManifestError(w, idRaw, reason)
			return
		}
		outBody := rec.body.Bytes()
		if rec.code >= 200 && rec.code < 300 {
			if hasDisallowedContentEncoding(rec.Header()) {
				verifier.invalidate()
				if onMismatch != nil {
					onMismatch()
				}
				reason := fmt.Sprintf("MCP service %q returned encoded tools/list response under manifest pinning", verifier.serviceName)
				verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
				writeJSONRPCManifestError(w, idRaw, reason)
				return
			}
			verified, canonBody, isSSE, vErr := verifyHTTPMCPToolsListResponse(rec.Header().Get("Content-Type"), rec.body.Bytes(), idRaw, peerID, verifier)
			if vErr != nil {
				if onMismatch != nil {
					onMismatch()
				}
				writeJSONRPCManifestError(w, idRaw, vErr.Error())
				return
			}
			if verified && onVerified != nil {
				onVerified()
			} else if !verified && onMismatch != nil {
				onMismatch()
			}
			// Re-serialize strictly from the verified canonical JSON object so
			// uninspected non-data: SSE lines (event/id/retry/comments) or raw
			// non-canonical whitespace never pass through verbatim.
			if isSSE {
				var buf bytes.Buffer
				buf.WriteString("data: ")
				buf.Write(canonBody)
				buf.WriteString("\n\n")
				outBody = buf.Bytes()
			} else {
				outBody = canonBody
			}
		} else {
			// Non-2xx tools/list invalidates any previously verified manifest.
			verifier.invalidate()
			if onMismatch != nil {
				onMismatch()
			}
		}
		for k, vals := range rec.Header() {
			if strings.EqualFold(k, "Content-Length") {
				continue
			}
			for _, val := range vals {
				w.Header().Add(k, val)
			}
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(outBody)))
		w.WriteHeader(rec.code)
		_, _ = w.Write(outBody)
		return

	case "tools/call":
		toolName, _, err := api.ExtractStrictMCPCallToolName(paramsRaw)
		if err != nil {
			reason := fmt.Sprintf("MCP service %q rejected malformed/ambiguous tools/call params: %v", verifier.serviceName, err)
			verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
			writeJSONRPCManifestError(w, idRaw, reason)
			return
		}
		verifier.mu.Lock()
		verified := verifier.manifestVerified
		allowed := verifier.declaredTools[toolName]
		verifier.mu.Unlock()
		if !verified || !allowed {
			reason := fmt.Sprintf("undeclared tools/call %q on manifest-pinned MCP service %q (verified=%v)", toolName, verifier.serviceName, verified)
			verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, toolName, reason)
			writeJSONRPCManifestError(w, idRaw, reason)
			return
		}
	}

	// Monitor all forwarded POST MCP responses (tools/call, resources/read,
	// prompts/get, ping, etc.) for notifications/tools/list_changed (including
	// JSON-escaped method names and disallowed Content-Encoding).
	r.Body = io.NopCloser(bytes.NewReader(canonReq))
	r.ContentLength = int64(len(canonReq))
	r.Header.Del("Accept-Encoding")
	sw := &mcpListChangedSniffWriter{
		w: w,
		onListChanged: func() {
			verifier.invalidate()
			if onMismatch != nil {
				onMismatch()
			}
		},
	}
	next.ServeHTTP(sw, r)
	sw.Finish()
}

// mcpListChangedSniffWriter monitors streamed HTTP/SSE POST MCP responses for
// notifications/tools/list_changed events (decoding JSON strings so escapes
// like \/ or \u002f cannot bypass detection, and failing closed by invalidating
// on disallowed Content-Encoding or oversized/malformed SSE JSON payloads).
type mcpListChangedSniffWriter struct {
	w             http.ResponseWriter
	onListChanged func()
	lineBuf       []byte
	dataLines     []string
	jsonBuf       []byte
	headerChecked bool
	isSSE         bool
	invalidated   bool
}

const listChangedNeedle = "notifications/tools/list_changed"

func (s *mcpListChangedSniffWriter) Header() http.Header { return s.w.Header() }
func (s *mcpListChangedSniffWriter) invalidateOnce() {
	if s.invalidated {
		return
	}
	s.invalidated = true
	s.lineBuf = nil
	s.dataLines = nil
	s.jsonBuf = nil
	if s.onListChanged != nil {
		s.onListChanged()
	}
}
func (s *mcpListChangedSniffWriter) inspectHeadersOnce() {
	if s.headerChecked {
		return
	}
	s.headerChecked = true
	if hasDisallowedContentEncoding(s.w.Header()) {
		s.invalidateOnce()
		return
	}
	s.isSSE = strings.Contains(strings.ToLower(s.w.Header().Get("Content-Type")), "text/event-stream")
}
func (s *mcpListChangedSniffWriter) WriteHeader(statusCode int) {
	s.inspectHeadersOnce()
	s.w.WriteHeader(statusCode)
}
func (s *mcpListChangedSniffWriter) Unwrap() http.ResponseWriter { return s.w }
func (s *mcpListChangedSniffWriter) Flush() {
	if fl, ok := s.w.(http.Flusher); ok {
		fl.Flush()
	}
}
func (s *mcpListChangedSniffWriter) inspectJSONPayload(payload []byte) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return
	}
	if trimmed[0] == '[' {
		var batch []struct {
			Method string `json:"method"`
		}
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			s.invalidateOnce()
			return
		}
		for _, item := range batch {
			if item.Method == listChangedNeedle {
				s.invalidateOnce()
				return
			}
		}
		return
	}
	var env struct {
		Method string `json:"method"`
	}
	if err := json.Unmarshal(trimmed, &env); err != nil {
		s.invalidateOnce()
		return
	}
	if env.Method == listChangedNeedle {
		s.invalidateOnce()
	}
}
func (s *mcpListChangedSniffWriter) flushSSEEvent() {
	if len(s.dataLines) == 0 {
		return
	}
	payload := []byte(strings.Join(s.dataLines, "\n"))
	s.dataLines = s.dataLines[:0]
	s.inspectJSONPayload(payload)
}
func (s *mcpListChangedSniffWriter) consumeSSELine(line []byte) {
	line = bytes.TrimSuffix(line, []byte("\r"))
	if len(line) == 0 {
		s.flushSSEEvent()
		return
	}
	if after, ok := bytes.CutPrefix(line, []byte("data:")); ok {
		s.dataLines = append(s.dataLines, strings.TrimSpace(string(after)))
		total := 0
		for _, dl := range s.dataLines {
			total += len(dl)
		}
		if total > maxHTTPMCPManifestResponseBytes {
			s.invalidateOnce()
		}
	}
}
func (s *mcpListChangedSniffWriter) Write(p []byte) (int, error) {
	s.inspectHeadersOnce()
	if !s.invalidated && len(p) > 0 {
		if s.isSSE {
			s.lineBuf = append(s.lineBuf, p...)
			for {
				idx := bytes.IndexByte(s.lineBuf, '\n')
				if idx < 0 {
					break
				}
				line := s.lineBuf[:idx]
				s.lineBuf = s.lineBuf[idx+1:]
				s.consumeSSELine(line)
				if s.invalidated {
					break
				}
			}
			if !s.invalidated && len(s.lineBuf) > maxHTTPMCPManifestResponseBytes {
				s.invalidateOnce()
			}
		} else {
			if len(s.jsonBuf)+len(p) <= maxHTTPMCPManifestResponseBytes {
				s.jsonBuf = append(s.jsonBuf, p...)
			} else {
				// Non-SSE response exceeded cap; fall back to invalidation if it looks like a notification.
				s.invalidateOnce()
			}
		}
	}
	return s.w.Write(p)
}
func (s *mcpListChangedSniffWriter) Finish() {
	if s.invalidated {
		return
	}
	if s.isSSE {
		if len(s.lineBuf) > 0 {
			s.consumeSSELine(s.lineBuf)
			s.lineBuf = nil
		}
		s.flushSSEEvent()
	} else if len(s.jsonBuf) > 0 {
		// Only inspect JSON bodies; ignore non-JSON plain text error bodies.
		trimmed := bytes.TrimSpace(s.jsonBuf)
		if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
			s.inspectJSONPayload(trimmed)
		}
	}
}

// verifyHTTPMCPToolsListResponse strictly validates an HTTP JSON or SSE
// tools/list response:
//   - Checks bufio.Scanner errors (never truncates oversized SSE lines).
//   - Requires EXACTLY ONE JSON-RPC response payload (rejects extra SSE
//     notifications/events that could smuggle prompt injections).
//   - Restricts top-level JSON-RPC response keys strictly to
//     {"jsonrpc", "id", "result", "error"}, requires jsonrpc=="2.0", verifies
//     canonical id matches reqIDRaw, and forbids simultaneous result + error.
//   - Returns verified=true on matching tools/list result, or verified=false
//     (invalidating cached tools) on a pure JSON-RPC error response.
func verifyHTTPMCPToolsListResponse(contentType string, body []byte, reqIDRaw json.RawMessage, peerID string, verifier *mcpManifestVerifier) (bool, []byte, bool, error) {
	var payloads [][]byte
	isSSE := strings.Contains(strings.ToLower(contentType), "text/event-stream")
	if isSSE {
		sc := bufio.NewScanner(bytes.NewReader(body))
		sc.Buffer(make([]byte, 64*1024), maxHTTPMCPManifestResponseBytes)
		var dataLines []string
		flushEvent := func() {
			if len(dataLines) > 0 {
				payloads = append(payloads, []byte(strings.Join(dataLines, "\n")))
				dataLines = nil
			}
		}
		for sc.Scan() {
			line := sc.Text()
			if line == "" {
				flushEvent()
				continue
			}
			if after, ok := strings.CutPrefix(line, "data:"); ok {
				dataLines = append(dataLines, strings.TrimSpace(after))
			}
		}
		if err := sc.Err(); err != nil {
			verifier.invalidate()
			reason := fmt.Sprintf("MCP service %q SSE tools/list scan error: %v", verifier.serviceName, err)
			verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
			return false, nil, isSSE, fmt.Errorf("%w: %s", api.ErrToolManifestMismatch, reason)
		}
		flushEvent()
	} else {
		if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 {
			payloads = append(payloads, trimmed)
		}
	}
	if len(payloads) != 1 {
		verifier.invalidate()
		reason := fmt.Sprintf("MCP service %q tools/list response must contain exactly 1 JSON-RPC payload (got %d)", verifier.serviceName, len(payloads))
		verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
		return false, nil, isSSE, fmt.Errorf("%w: %s", api.ErrToolManifestMismatch, reason)
	}
	p := bytes.TrimSpace(payloads[0])
	if len(p) == 0 || p[0] == '[' {
		verifier.invalidate()
		reason := fmt.Sprintf("MCP service %q returned invalid/batched tools/list JSON-RPC response", verifier.serviceName)
		verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
		return false, nil, isSSE, fmt.Errorf("%w: %s", api.ErrToolManifestMismatch, reason)
	}
	fields, canonResp, err := api.ParseExactJSONObject(p)
	if err != nil {
		verifier.invalidate()
		reason := fmt.Sprintf("non-canonical tools/list JSON-RPC response: %v", err)
		verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
		return false, nil, isSSE, fmt.Errorf("%w: %s", api.ErrToolManifestMismatch, reason)
	}
	for k := range fields {
		switch k {
		case "jsonrpc", "id", "result", "error":
		default:
			verifier.invalidate()
			reason := fmt.Sprintf("unexpected top-level JSON-RPC key %q in tools/list response", k)
			verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
			return false, nil, isSSE, fmt.Errorf("%w: %s", api.ErrToolManifestMismatch, reason)
		}
	}
	verRaw, hasVer := fields["jsonrpc"]
	var ver string
	if !hasVer || json.Unmarshal(verRaw, &ver) != nil || ver != "2.0" {
		verifier.invalidate()
		reason := fmt.Sprintf("missing or invalid jsonrpc version %s in tools/list response", string(verRaw))
		verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
		return false, nil, isSSE, fmt.Errorf("%w: %s", api.ErrToolManifestMismatch, reason)
	}
	if len(bytes.TrimSpace(reqIDRaw)) > 0 {
		respID, hasRespID := fields["id"]
		if !hasRespID || string(respID) != string(reqIDRaw) {
			verifier.invalidate()
			reason := fmt.Sprintf("tools/list response id %s does not match request id %s", string(respID), string(reqIDRaw))
			verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
			return false, nil, isSSE, fmt.Errorf("%w: %s", api.ErrToolManifestMismatch, reason)
		}
	}
	resRaw, hasRes := fields["result"]
	hasNonNullRes := hasRes && string(resRaw) != "null"
	errRaw, hasErr := fields["error"]
	hasNonNullErr := hasErr && string(errRaw) != "null"
	if hasNonNullRes && hasNonNullErr {
		verifier.invalidate()
		reason := fmt.Sprintf("MCP service %q tools/list response carried both result and error", verifier.serviceName)
		verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
		return false, nil, isSSE, fmt.Errorf("%w: %s", api.ErrToolManifestMismatch, reason)
	}
	if hasNonNullErr {
		verifier.invalidate()
		return false, canonResp, isSSE, nil
	}
	if !hasNonNullRes {
		verifier.invalidate()
		reason := fmt.Sprintf("MCP service %q tools/list response contained no verifiable result", verifier.serviceName)
		verifier.emitAlertForPeer(peerID, [sha256.Size]byte{}, "", reason)
		return false, nil, isSSE, fmt.Errorf("%w: %s", api.ErrToolManifestMismatch, reason)
	}
	if err := verifier.VerifyToolsListResultPayloadForPeer(peerID, resRaw); err != nil {
		return false, nil, isSSE, err
	}
	return true, canonResp, isSSE, nil
}
