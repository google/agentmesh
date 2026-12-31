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

package acp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/version"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	// HeaderPairCode carries an optional one-time pairing code over HTTP+SSE.
	// Pairing codes are never read from URL query parameters.
	HeaderPairCode = "X-AgentMesh-Pair-Code"

	// PermissionRPCIDPrefix namespaces held agent->client session/request_permission
	// JSON-RPC IDs exposed over SSE so remote clients can reply with a standard
	// JSON-RPC 2.0 response on POST /acp.
	PermissionRPCIDPrefix = "agentmesh_perm:"

	// ConfigOptionGatewayMode, ConfigOptionProvider, and ConfigOptionModel are
	// standard ACP session/set_config_option IDs mapped to the local LLM gateway.
	ConfigOptionGatewayMode = "agentmesh_gateway_mode"
	ConfigOptionProvider    = "agentmesh_provider"
	ConfigOptionModel       = "agentmesh_model"

	maxHTTPBodyBytes   = 8 * 1024 * 1024
	sseKeepalivePeriod = 15 * time.Second
)

var protoJSONMarshal = protojson.MarshalOptions{
	UseProtoNames:   true,
	EmitUnpopulated: false,
}

type callerContextKey struct{}

// WithCallerIdentity attaches a verified CallerIdentity to a request context.
func WithCallerIdentity(ctx context.Context, caller CallerIdentity) context.Context {
	return context.WithValue(ctx, callerContextKey{}, caller)
}

// CallerIdentityFromContext returns the verified CallerIdentity from ctx, if present.
func CallerIdentityFromContext(ctx context.Context) (CallerIdentity, bool) {
	c, ok := ctx.Value(callerContextKey{}).(CallerIdentity)
	return c, ok
}

// Handler returns the standard ACP JSON-RPC 2.0 over HTTP POST + SSE handler
// mounted privately over /libp2p-http under /acp/<service>/.
//
// Endpoints:
//   - POST /acp (alias POST /): standard ACP JSON-RPC 2.0 requests
//     (initialize, session/list, session/new, session/load, session/prompt,
//     session/cancel, session/close, session/set_mode, session/set_model,
//     session/set_config_option, agentmesh/usage) and JSON-RPC 2.0 responses
//     for held session/request_permission prompts.
//   - GET /acp?sessionId=<id>&afterSeq=<n> (alias GET /, supports Last-Event-ID):
//     replays buffered durable events strictly after afterSeq and streams live
//     standard ACP JSON-RPC 2.0 messages as SSE frames (id: <seq>, data: <jsonrpc>).
//
// Requests lacking verified caller identity fail closed with 403 Forbidden.
func (s *Supervisor) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /acp", s.handlePostJSONRPC)
	mux.HandleFunc("POST /", s.handlePostJSONRPC)
	mux.HandleFunc("GET /acp", s.handleGetSSE)
	mux.HandleFunc("GET /", s.handleGetSSE)
	return mux
}

func (s *Supervisor) resolveCaller(r *http.Request) (CallerIdentity, bool) {
	if caller, ok := CallerIdentityFromContext(r.Context()); ok {
		return caller, true
	}
	if s.callerExtractor != nil {
		return s.callerExtractor(r)
	}
	return CallerIdentity{}, false
}

func (s *Supervisor) authorizeHTTP(w http.ResponseWriter, r *http.Request, reqID json.RawMessage, targetSessionID string, requireUnscoped bool, jsonRPCError bool) (CallerIdentity, bool) {
	caller, ok := s.resolveCaller(r)
	if !ok {
		acpAuthDecisionsTotal.WithLabelValues("deny", "missing_caller_context").Inc()
		msg := ErrUnauthorized.Error() + ": missing verified caller identity"
		if jsonRPCError {
			writeJSONRPCError(w, http.StatusForbidden, reqID, -32001, msg)
		} else {
			http.Error(w, msg, http.StatusForbidden)
		}
		return CallerIdentity{}, false
	}
	// Never read pair_code from URL query parameters (would leak into logs).
	pairCode := strings.TrimSpace(r.Header.Get(HeaderPairCode))
	if err := s.AuthorizeCaller(caller, pairCode, targetSessionID, requireUnscoped); err != nil {
		if jsonRPCError {
			writeJSONRPCError(w, http.StatusForbidden, reqID, -32001, err.Error())
		} else {
			http.Error(w, err.Error(), http.StatusForbidden)
		}
		return CallerIdentity{}, false
	}
	return caller, true
}

func (s *Supervisor) handlePostJSONRPC(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxHTTPBodyBytes))
	if err != nil {
		writeJSONRPCError(w, http.StatusBadRequest, nil, jsonrpc.CodeParseError, "invalid or oversized request body")
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		writeJSONRPCError(w, http.StatusBadRequest, nil, jsonrpc.CodeParseError, "empty JSON-RPC payload")
		return
	}

	var env rpcEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		writeJSONRPCError(w, http.StatusBadRequest, nil, jsonrpc.CodeParseError, "invalid JSON-RPC envelope")
		return
	}

	hasID := len(env.ID) > 0 && string(bytes.TrimSpace(env.ID)) != "null"
	if env.Method == "" && hasID {
		s.handlePermissionResponse(w, r, env)
		return
	}
	if env.Method == "" {
		writeJSONRPCError(w, http.StatusBadRequest, env.ID, jsonrpc.CodeInvalidRequest, "JSON-RPC method is required")
		return
	}

	switch env.Method {
	case "initialize":
		s.handleRPCInitialize(w, r, env)
	case "session/list":
		s.handleRPCSessionList(w, r, env)
	case "session/new":
		s.handleRPCSessionNew(w, r, env)
	case "session/load":
		s.handleRPCSessionLoad(w, r, env)
	case "session/prompt":
		s.handleRPCSessionForward(w, r, env, trimmed)
	case "session/cancel":
		s.handleRPCSessionCancel(w, r, env)
	case "session/close":
		s.handleRPCSessionClose(w, r, env)
	case "session/set_mode", "session/set_model":
		s.handleRPCSessionForward(w, r, env, trimmed)
	case "session/set_config_option":
		s.handleRPCSessionSetConfigOption(w, r, env, trimmed)
	case "agentmesh/usage":
		s.handleRPCUsage(w, r, env)
	default:
		// Authenticate before reporting method-not-found so unauthenticated
		// callers always receive 403 Forbidden.
		if _, ok := s.authorizeHTTP(w, r, env.ID, "", false, true); !ok {
			return
		}
		writeJSONRPCError(w, http.StatusOK, env.ID, jsonrpc.CodeMethodNotFound, fmt.Sprintf("method %q not supported", env.Method))
	}
}

func (s *Supervisor) handlePermissionResponse(w http.ResponseWriter, r *http.Request, env rpcEnvelope) {
	var idStr string
	if err := json.Unmarshal(env.ID, &idStr); err != nil || !strings.HasPrefix(idStr, PermissionRPCIDPrefix) {
		if _, ok := s.authorizeHTTP(w, r, env.ID, "", false, true); !ok {
			return
		}
		writeJSONRPCError(w, http.StatusBadRequest, env.ID, jsonrpc.CodeInvalidRequest, "unrecognized JSON-RPC response id")
		return
	}
	permID := strings.TrimPrefix(idStr, PermissionRPCIDPrefix)
	sessID, sess, found := s.FindSessionForPermission(permID)
	if !found {
		// Authorize before reporting 409 so unauthorized callers cannot probe permission IDs.
		if _, ok := s.authorizeHTTP(w, r, env.ID, "", false, true); !ok {
			return
		}
		writeJSONRPCError(w, http.StatusConflict, env.ID, -32005, fmt.Sprintf("pending permission %q not found or already resolved", permID))
		return
	}
	caller, ok := s.authorizeHTTP(w, r, env.ID, sessID, false, true)
	if !ok {
		return
	}

	var optionID string
	cancelled := false
	if len(env.Error) > 0 && string(bytes.TrimSpace(env.Error)) != "null" {
		cancelled = true
	} else {
		var res struct {
			Outcome struct {
				Outcome  string `json:"outcome"`
				OptionID string `json:"optionId"`
			} `json:"outcome"`
		}
		if len(env.Result) > 0 {
			_ = json.Unmarshal(env.Result, &res)
		}
		if strings.EqualFold(res.Outcome.Outcome, "selected") && strings.TrimSpace(res.Outcome.OptionID) != "" {
			optionID = strings.TrimSpace(res.Outcome.OptionID)
		} else {
			cancelled = true
		}
	}

	if err := sess.ResolvePermission(permID, optionID, cancelled); err != nil {
		writeJSONRPCError(w, http.StatusConflict, env.ID, -32005, err.Error())
		return
	}
	logger.Infow("ACP permission resolved",
		"service", s.serviceName,
		"session_id", sessID,
		"method", "session/request_permission",
		"peer_id", caller.PeerID,
		"principal", canonicalPairingPrincipal(caller),
		"permission_id", permID,
		"option_id", optionID,
		"cancelled", cancelled,
	)
	writeJSONRPCResult(w, http.StatusOK, env.ID, map[string]any{
		"resolved":     true,
		"sessionId":    sessID,
		"permissionId": permID,
		"optionId":     optionID,
		"cancelled":    cancelled,
	})
}

func (s *Supervisor) handleRPCInitialize(w http.ResponseWriter, r *http.Request, env rpcEnvelope) {
	if _, ok := s.authorizeHTTP(w, r, env.ID, "", false, true); !ok {
		return
	}
	info := s.ServiceInfo(r.Context())
	result := map[string]any{
		"protocolVersion": 1,
		"agentCapabilities": map[string]any{
			"loadSession": true,
			"promptCapabilities": map[string]any{
				"embeddedContext": true,
			},
			"sessionCapabilities": map[string]any{
				"list":  map[string]any{},
				"close": map[string]any{},
			},
		},
		"agentInfo": map[string]any{
			"name":    "agentmesh-acp",
			"title":   "Agent Mesh ACP (" + info.ServiceName + ")",
			"version": version.String(),
		},
		"_meta": map[string]any{
			"agentmesh": map[string]any{
				"serviceName":      info.ServiceName,
				"peerId":           info.PeerID,
				"hostname":         info.Hostname,
				"agents":           info.Agents,
				"allowedRoots":     info.AllowedRoots,
				"workspaces":       info.Workspaces,
				"gatewayMode":      info.GatewayMode,
				"gatewayProviders": info.GatewayProviders,
				"meshModels":       info.MeshModels,
				"pairCodeRequired": info.PairCodeRequired,
			},
		},
	}
	writeJSONRPCResult(w, http.StatusOK, env.ID, result)
}

func (s *Supervisor) handleRPCSessionList(w http.ResponseWriter, r *http.Request, env rpcEnvelope) {
	caller, ok := s.authorizeHTTP(w, r, env.ID, "", false, true)
	if !ok {
		return
	}
	sessions := s.ListSessionsForCaller(caller)
	items := make([]map[string]any, 0, len(sessions))
	for _, sess := range sessions {
		items = append(items, map[string]any{
			"sessionId": sess.SessionID,
			"cwd":       sess.CWD,
			"title":     sess.Title,
			"updatedAt": sess.UpdateTime.UTC().Format(time.RFC3339),
			"_meta": map[string]any{
				"agentmesh": sessionSummaryMeta(sess),
			},
		})
	}
	writeJSONRPCResult(w, http.StatusOK, env.ID, map[string]any{
		"sessions": items,
	})
}

func (s *Supervisor) handleRPCSessionNew(w http.ResponseWriter, r *http.Request, env rpcEnvelope) {
	caller, ok := s.authorizeHTTP(w, r, env.ID, "", true, true)
	if !ok {
		return
	}
	var params struct {
		CWD     string `json:"cwd"`
		AgentID string `json:"agentId"`
		Title   string `json:"title"`
		Meta    struct {
			AgentID        string `json:"agentId"`
			Title          string `json:"title"`
			GatewayMode    string `json:"gatewayMode"`
			PinnedProvider string `json:"pinnedProvider"`
			PinnedModel    string `json:"pinnedModel"`
		} `json:"_meta"`
	}
	if len(env.Params) > 0 && string(bytes.TrimSpace(env.Params)) != "null" {
		if err := json.Unmarshal(env.Params, &params); err != nil {
			writeJSONRPCError(w, http.StatusOK, env.ID, -32602, "invalid session/new params")
			return
		}
	}
	agentID := firstNonEmpty(params.Meta.AgentID, params.AgentID)
	title := firstNonEmpty(params.Meta.Title, params.Title)
	var gwMode api.GatewayMode
	if rawMode := strings.TrimSpace(params.Meta.GatewayMode); rawMode != "" {
		parsed, err := api.ParseGatewayMode(rawMode)
		if err != nil {
			writeJSONRPCError(w, http.StatusOK, env.ID, -32602, err.Error())
			return
		}
		gwMode = parsed
	}

	created, err := s.CreateSession(r.Context(), CreateSessionParams{
		AgentID:        agentID,
		CWD:            params.CWD,
		Title:          title,
		GatewayMode:    gwMode,
		PinnedProvider: params.Meta.PinnedProvider,
		PinnedModel:    params.Meta.PinnedModel,
	})
	if err != nil {
		writeJSONRPCError(w, http.StatusOK, env.ID, rpcCodeFor(err), err.Error())
		return
	}

	logger.Infow("ACP session created by caller",
		"service", s.serviceName,
		"session_id", created.Session.SessionID,
		"method", "session/new",
		"peer_id", caller.PeerID,
		"principal", canonicalPairingPrincipal(caller),
	)
	res := s.buildSessionStateResult(r.Context(), created.Session, created.InitializeResultJSON, created.SessionNewResultJSON)
	writeJSONRPCResult(w, http.StatusOK, env.ID, res)
}

func (s *Supervisor) handleRPCSessionLoad(w http.ResponseWriter, r *http.Request, env rpcEnvelope) {
	sessionID := extractSessionID(env.Params)
	if sessionID == "" {
		if _, ok := s.authorizeHTTP(w, r, env.ID, "", false, true); !ok {
			return
		}
		writeJSONRPCError(w, http.StatusOK, env.ID, -32602, "params.sessionId is required")
		return
	}
	if _, ok := s.authorizeHTTP(w, r, env.ID, sessionID, false, true); !ok {
		return
	}
	sum, err := s.GetSessionSummary(sessionID)
	if err != nil {
		writeJSONRPCError(w, http.StatusOK, env.ID, rpcCodeFor(err), err.Error())
		return
	}
	initJSON, newJSON, _ := s.GetSessionHandshake(sessionID)
	res := s.buildSessionStateResult(r.Context(), sum, initJSON, newJSON)
	writeJSONRPCResult(w, http.StatusOK, env.ID, res)
}

func (s *Supervisor) handleRPCSessionForward(w http.ResponseWriter, r *http.Request, env rpcEnvelope, rawBody []byte) {
	sessionID := extractSessionID(env.Params)
	if sessionID == "" {
		if _, ok := s.authorizeHTTP(w, r, env.ID, "", false, true); !ok {
			return
		}
		writeJSONRPCError(w, http.StatusOK, env.ID, -32602, "params.sessionId is required")
		return
	}
	caller, ok := s.authorizeHTTP(w, r, env.ID, sessionID, false, true)
	if !ok {
		return
	}
	sess, err := s.GetLiveSession(sessionID)
	if err != nil {
		writeJSONRPCError(w, http.StatusOK, env.ID, rpcCodeFor(err), err.Error())
		return
	}
	logger.Infow("ACP session RPC",
		"service", s.serviceName,
		"session_id", sessionID,
		"method", env.Method,
		"peer_id", caller.PeerID,
		"principal", canonicalPairingPrincipal(caller),
	)
	respBytes, err := sess.SendRPC(r.Context(), rawBody)
	if err != nil {
		writeJSONRPCError(w, http.StatusOK, env.ID, rpcCodeFor(err), err.Error())
		return
	}
	if len(respBytes) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeRawJSON(w, http.StatusOK, respBytes)
}

func (s *Supervisor) handleRPCSessionCancel(w http.ResponseWriter, r *http.Request, env rpcEnvelope) {
	sessionID := extractSessionID(env.Params)
	if sessionID == "" {
		if _, ok := s.authorizeHTTP(w, r, env.ID, "", false, true); !ok {
			return
		}
		writeJSONRPCError(w, http.StatusOK, env.ID, -32602, "params.sessionId is required")
		return
	}
	caller, ok := s.authorizeHTTP(w, r, env.ID, sessionID, false, true)
	if !ok {
		return
	}
	sess, err := s.GetLiveSession(sessionID)
	if err != nil {
		writeJSONRPCError(w, http.StatusOK, env.ID, rpcCodeFor(err), err.Error())
		return
	}
	logger.Infow("ACP session RPC",
		"service", s.serviceName,
		"session_id", sessionID,
		"method", env.Method,
		"peer_id", caller.PeerID,
		"principal", canonicalPairingPrincipal(caller),
	)
	if err := sess.CancelTurn(); err != nil {
		writeJSONRPCError(w, http.StatusOK, env.ID, -32000, err.Error())
		return
	}
	hasID := len(env.ID) > 0 && string(bytes.TrimSpace(env.ID)) != "null"
	if !hasID {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSONRPCResult(w, http.StatusOK, env.ID, map[string]any{})
}

func (s *Supervisor) handleRPCSessionClose(w http.ResponseWriter, r *http.Request, env rpcEnvelope) {
	sessionID := extractSessionID(env.Params)
	if sessionID == "" {
		if _, ok := s.authorizeHTTP(w, r, env.ID, "", false, true); !ok {
			return
		}
		writeJSONRPCError(w, http.StatusOK, env.ID, -32602, "params.sessionId is required")
		return
	}
	caller, ok := s.authorizeHTTP(w, r, env.ID, sessionID, false, true)
	if !ok {
		return
	}
	if err := s.CloseSession(sessionID); err != nil {
		writeJSONRPCError(w, http.StatusOK, env.ID, rpcCodeFor(err), err.Error())
		return
	}
	logger.Infow("ACP session closed by caller",
		"service", s.serviceName,
		"session_id", sessionID,
		"method", "session/close",
		"peer_id", caller.PeerID,
		"principal", canonicalPairingPrincipal(caller),
	)
	writeJSONRPCResult(w, http.StatusOK, env.ID, map[string]any{
		"sessionId": sessionID,
		"status":    SessionStatusExited.String(),
	})
}

func (s *Supervisor) handleRPCSessionSetConfigOption(w http.ResponseWriter, r *http.Request, env rpcEnvelope, rawBody []byte) {
	var params struct {
		SessionID string `json:"sessionId"`
		ConfigID  string `json:"configId"`
		Value     string `json:"value"`
	}
	if len(env.Params) > 0 {
		_ = json.Unmarshal(env.Params, &params)
	}
	sessionID := strings.TrimSpace(params.SessionID)
	if sessionID == "" {
		if _, ok := s.authorizeHTTP(w, r, env.ID, "", false, true); !ok {
			return
		}
		writeJSONRPCError(w, http.StatusOK, env.ID, -32602, "params.sessionId is required")
		return
	}
	if _, ok := s.authorizeHTTP(w, r, env.ID, sessionID, false, true); !ok {
		return
	}

	switch params.ConfigID {
	case ConfigOptionGatewayMode, ConfigOptionProvider, ConfigOptionModel:
		var (
			mode          api.GatewayMode
			provider      string
			model         string
			clearOverride bool
		)
		val := strings.TrimSpace(params.Value)
		switch params.ConfigID {
		case ConfigOptionGatewayMode:
			parsed, err := api.ParseGatewayMode(val)
			if err != nil {
				writeJSONRPCError(w, http.StatusOK, env.ID, -32602, err.Error())
				return
			}
			mode = parsed
		case ConfigOptionProvider:
			if val == "" || strings.EqualFold(val, "auto") {
				clearOverride = true
			} else {
				provider = val
			}
		case ConfigOptionModel:
			if val == "" || strings.EqualFold(val, "default") || strings.EqualFold(val, "auto") {
				clearOverride = true
			} else {
				model = val
			}
		}
		sum, err := s.UpdateSessionRoute(sessionID, mode, provider, model, clearOverride)
		if err != nil {
			writeJSONRPCError(w, http.StatusOK, env.ID, -32003, err.Error())
			return
		}
		_, newJSON, _ := s.GetSessionHandshake(sessionID)
		writeJSONRPCResult(w, http.StatusOK, env.ID, map[string]any{
			"configOptions": s.buildConfigOptions(r.Context(), sum, newJSON),
			"_meta": map[string]any{
				"agentmesh": map[string]any{
					"session": sessionSummaryMeta(sum),
				},
			},
		})
		return
	default:
		s.handleRPCSessionForward(w, r, env, rawBody)
	}
}

func (s *Supervisor) handleRPCUsage(w http.ResponseWriter, r *http.Request, env rpcEnvelope) {
	var params struct {
		SessionID string `json:"sessionId"`
		Window    string `json:"window"`
	}
	if len(env.Params) > 0 {
		_ = json.Unmarshal(env.Params, &params)
	}
	if _, ok := s.authorizeHTTP(w, r, env.ID, strings.TrimSpace(params.SessionID), false, true); !ok {
		return
	}
	stats, err := s.GatewayUsage(r.Context(), params.Window)
	if err != nil {
		writeJSONRPCError(w, http.StatusOK, env.ID, -32000, err.Error())
		return
	}
	rawStats, err := protoJSONMarshal.Marshal(stats)
	if err != nil {
		writeJSONRPCError(w, http.StatusInternalServerError, env.ID, -32603, "internal serialization error")
		return
	}
	writeJSONRPCResult(w, http.StatusOK, env.ID, json.RawMessage(rawStats))
}

func (s *Supervisor) handleGetSSE(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sessionID := strings.TrimSpace(firstNonEmpty(q.Get("sessionId"), q.Get("session_id")))
	if sessionID == "" {
		// Authenticate before reporting 400 so unauthorized callers always see 403.
		if _, ok := s.authorizeHTTP(w, r, nil, "", false, false); !ok {
			return
		}
		http.Error(w, "sessionId query parameter is required", http.StatusBadRequest)
		return
	}
	caller, ok := s.authorizeHTTP(w, r, nil, sessionID, false, false)
	if !ok {
		return
	}

	var afterSeq uint64
	if raw := strings.TrimSpace(firstNonEmpty(q.Get("afterSeq"), q.Get("after_seq"))); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || v > math.MaxInt64 {
			http.Error(w, "invalid afterSeq parameter", http.StatusBadRequest)
			return
		}
		afterSeq = v
	} else if raw := strings.TrimSpace(r.Header.Get("Last-Event-ID")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err == nil {
			if v > math.MaxInt64 {
				http.Error(w, "invalid Last-Event-ID header", http.StatusBadRequest)
				return
			}
			afterSeq = v
		}
	}

	sseCtx := r.Context()
	var sseCancel context.CancelFunc
	if !caller.ExpiresAt.IsZero() {
		sseCtx, sseCancel = context.WithDeadline(sseCtx, caller.ExpiresAt)
		defer sseCancel()
	}

	sub, err := s.Subscribe(sessionID, afterSeq)
	if err != nil {
		http.Error(w, err.Error(), httpStatusFor(err))
		return
	}
	defer sub.Unsub()

	// Snapshot currently-pending permission IDs so replayed historical
	// permission requests that were already resolved are suppressed.
	isPermPending := func(permID string) bool {
		live, err := s.GetLiveSession(sessionID)
		if err != nil {
			return false
		}
		return live.HasPendingPermission(permID)
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	writeEvent := func(ev *Event, isReplay bool) error {
		payload, ok := formatEventAsACPJSONRPC(sessionID, ev, isReplay, isPermPending)
		if !ok {
			return nil
		}
		if _, err := fmt.Fprintf(w, "id: %d\ndata: %s\n\n", ev.Seq, payload); err != nil {
			return err
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	}

	maxReplayed := afterSeq
	replayed := sub.Replayed
	hasMore := sub.HasMore
	for {
		if sseCtx.Err() != nil || s.ctx.Err() != nil {
			return
		}
		if caller.CheckRevoked != nil {
			if err := caller.CheckRevoked(); err != nil {
				logger.Warnw("ACP SSE replay stopped: caller revoked",
					"service", s.serviceName, "session_id", sessionID, "error", err.Error())
				return
			}
		}
		prevMax := maxReplayed
		for _, ev := range replayed {
			if sseCtx.Err() != nil || s.ctx.Err() != nil {
				return
			}
			if err := writeEvent(ev, true); err != nil {
				return
			}
			if ev.Seq > maxReplayed {
				maxReplayed = ev.Seq
			}
		}
		if !hasMore || s.store == nil {
			break
		}
		if maxReplayed <= prevMax {
			logger.Warnw("ACP SSE replay cursor did not advance; stopping replay",
				"service", s.serviceName, "session_id", sessionID, "cursor", maxReplayed)
			break
		}
		var pErr error
		replayed, hasMore, pErr = s.store.EventsAfterPageForService(s.serviceName, sessionID, maxReplayed, defaultReplayLimit)
		if pErr != nil || len(replayed) == 0 {
			break
		}
	}
	if flusher != nil {
		flusher.Flush()
	}
	if sub.LiveCh == nil {
		return
	}

	ticker := time.NewTicker(sseKeepalivePeriod)
	defer ticker.Stop()
	for {
		select {
		case <-sseCtx.Done():
			return
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			if caller.CheckRevoked != nil && caller.CheckRevoked() != nil {
				return
			}
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		case ev, ok := <-sub.LiveCh:
			if !ok {
				return
			}
			if ev.Seq <= maxReplayed {
				continue
			}
			if err := writeEvent(ev, false); err != nil {
				return
			}
		}
	}
}

func (s *Supervisor) buildSessionStateResult(ctx context.Context, sum *SessionSummary, initJSON, newJSON string) map[string]any {
	res := make(map[string]any)
	if strings.TrimSpace(newJSON) != "" {
		_ = json.Unmarshal([]byte(newJSON), &res)
	}
	res["sessionId"] = sum.SessionID
	res["configOptions"] = s.buildConfigOptions(ctx, sum, newJSON)

	meta := map[string]any{
		"session": sessionSummaryMeta(sum),
	}
	if strings.TrimSpace(initJSON) != "" && json.Valid([]byte(initJSON)) {
		meta["initializeResult"] = json.RawMessage(initJSON)
	}
	existingMeta, _ := res["_meta"].(map[string]any)
	if existingMeta == nil {
		existingMeta = make(map[string]any)
	}
	existingMeta["agentmesh"] = meta
	res["_meta"] = existingMeta
	return res
}

func (s *Supervisor) buildConfigOptions(ctx context.Context, sum *SessionSummary, newJSON string) []any {
	var opts []any
	if strings.TrimSpace(newJSON) != "" {
		var parsed struct {
			ConfigOptions []any `json:"configOptions"`
		}
		if json.Unmarshal([]byte(newJSON), &parsed) == nil && len(parsed.ConfigOptions) > 0 {
			opts = append(opts, parsed.ConfigOptions...)
		}
	}

	var providers, meshModels []string
	if s.gateway != nil {
		_, providers, meshModels = s.gateway.GatewayInfo(ctx)
	}

	modeChoices := make([]map[string]any, 0, 4)
	for _, m := range []api.GatewayMode{
		api.GatewayMode_GATEWAY_MODE_OFFLINE,
		api.GatewayMode_GATEWAY_MODE_MESH,
		api.GatewayMode_GATEWAY_MODE_BOTH,
		api.GatewayMode_GATEWAY_MODE_PUBLIC,
	} {
		if s.defaultGatewayMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED && !api.ModeAllowedByLock(m, s.defaultGatewayMode) {
			continue
		}
		name := api.GatewayModeString(m)
		modeChoices = append(modeChoices, map[string]any{"value": name, "name": name})
	}
	opts = append(opts, map[string]any{
		"id":           ConfigOptionGatewayMode,
		"name":         "Gateway Mode",
		"category":     "mode",
		"type":         "select",
		"currentValue": api.GatewayModeString(sum.GatewayMode),
		"options":      modeChoices,
	})

	providerChoices := []map[string]any{{"value": "auto", "name": "Auto"}}
	for _, p := range providers {
		providerChoices = append(providerChoices, map[string]any{"value": p, "name": p})
	}
	curProv := sum.ActiveProvider
	if curProv == "" {
		curProv = "auto"
	}
	opts = append(opts, map[string]any{
		"id":           ConfigOptionProvider,
		"name":         "LLM Provider",
		"category":     "model",
		"type":         "select",
		"currentValue": curProv,
		"options":      providerChoices,
	})

	modelChoices := []map[string]any{{"value": "auto", "name": "Default"}}
	for _, m := range meshModels {
		modelChoices = append(modelChoices, map[string]any{"value": m, "name": m})
	}
	curModel := sum.ActiveModel
	if curModel == "" {
		curModel = "auto"
	}
	opts = append(opts, map[string]any{
		"id":           ConfigOptionModel,
		"name":         "Mesh Model",
		"category":     "model",
		"type":         "select",
		"currentValue": curModel,
		"options":      modelChoices,
	})
	return opts
}

func sessionSummaryMeta(sum *SessionSummary) map[string]any {
	return map[string]any{
		"sessionId":          sum.SessionID,
		"agentId":            sum.AgentID,
		"cwd":                sum.CWD,
		"title":              sum.Title,
		"status":             sum.Status.String(),
		"gatewayMode":        api.GatewayModeString(sum.GatewayMode),
		"activeProvider":     sum.ActiveProvider,
		"activeModel":        sum.ActiveModel,
		"lastSeq":            sum.LastSeq,
		"pendingPermissions": sum.PendingPermissions,
		"exitCode":           sum.ExitCode,
		"errorMessage":       sum.ErrorMessage,
		"createTime":         sum.CreateTime.UTC().Format(time.RFC3339),
		"updateTime":         sum.UpdateTime.UTC().Format(time.RFC3339),
	}
}

func formatEventAsACPJSONRPC(sessionID string, ev *Event, isReplay bool, isPermPending func(string) bool) ([]byte, bool) {
	if ev == nil {
		return nil, false
	}
	switch ev.Kind {
	case EventKindSessionUpdate:
		return rewriteSessionIDInPayload(ev.JSONRPCPayload, sessionID), true

	case EventKindUserPrompt:
		var env struct {
			Params struct {
				Prompt []json.RawMessage `json:"prompt"`
			} `json:"params"`
		}
		if err := json.Unmarshal(ev.JSONRPCPayload, &env); err != nil || len(env.Params.Prompt) == 0 {
			return nil, false
		}
		update := map[string]any{
			"sessionUpdate": "user_message_chunk",
			"content":       env.Params.Prompt[0],
		}
		if len(env.Params.Prompt) > 1 {
			update["_meta"] = map[string]any{
				"agentmesh": map[string]any{
					"prompt": env.Params.Prompt,
				},
			}
		}
		b, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"method":  "session/update",
			"params": map[string]any{
				"sessionId": sessionID,
				"update":    update,
			},
		})
		return b, err == nil

	case EventKindPermissionRequested:
		if ev.Permission == nil {
			return nil, false
		}
		if isReplay && (isPermPending == nil || !isPermPending(ev.Permission.PermissionID)) {
			return nil, false
		}
		params := make(map[string]any)
		if strings.TrimSpace(ev.Permission.RawParamsJSON) != "" {
			_ = json.Unmarshal([]byte(ev.Permission.RawParamsJSON), &params)
		}
		params["sessionId"] = sessionID
		if _, ok := params["title"]; !ok && ev.Permission.Title != "" {
			params["title"] = ev.Permission.Title
		}
		if _, ok := params["toolCall"]; !ok && ev.Permission.ToolCallJSON != "" {
			params["toolCall"] = json.RawMessage(ev.Permission.ToolCallJSON)
		}
		if _, ok := params["options"]; !ok && ev.Permission.OptionsJSON != "" {
			params["options"] = json.RawMessage(ev.Permission.OptionsJSON)
		}
		b, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      PermissionRPCIDPrefix + ev.Permission.PermissionID,
			"method":  "session/request_permission",
			"params":  params,
		})
		return b, err == nil

	case EventKindPermissionResolved:
		if isReplay || ev.Permission == nil {
			return nil, false
		}
		b, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"method":  "$/cancel_request",
			"params": map[string]any{
				"requestId": PermissionRPCIDPrefix + ev.Permission.PermissionID,
				"_meta": map[string]any{
					"agentmesh": map[string]any{
						"sessionId":    sessionID,
						"permissionId": ev.Permission.PermissionID,
						"optionId":     ev.ResolvedOptionID,
						"cancelled":    ev.ResolvedCancelled,
					},
				},
			},
		})
		return b, err == nil

	case EventKindPromptResult:
		var promptResult any
		if json.Valid(ev.JSONRPCPayload) {
			promptResult = json.RawMessage(ev.JSONRPCPayload)
		}
		b, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"method":  "session/update",
			"params": map[string]any{
				"sessionId": sessionID,
				"update": map[string]any{
					"sessionUpdate": "agentmesh_turn_complete",
					"_meta": map[string]any{
						"agentmesh": map[string]any{
							"promptResult": promptResult,
						},
					},
				},
			},
		})
		return b, err == nil

	case EventKindStatusChanged:
		b, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"method":  "session/update",
			"params": map[string]any{
				"sessionId": sessionID,
				"update": map[string]any{
					"sessionUpdate": "agentmesh_status",
					"_meta": map[string]any{
						"agentmesh": map[string]any{
							"status": ev.Status.String(),
						},
					},
				},
			},
		})
		return b, err == nil

	case EventKindStderr:
		b, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"method":  "session/update",
			"params": map[string]any{
				"sessionId": sessionID,
				"update": map[string]any{
					"sessionUpdate": "agentmesh_stderr",
					"_meta": map[string]any{
						"agentmesh": map[string]any{
							"line": ev.StderrLine,
						},
					},
				},
			},
		})
		return b, err == nil

	default:
		return nil, false
	}
}

func rewriteSessionIDInPayload(raw []byte, sessionID string) []byte {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return raw
	}
	pRaw, ok := m["params"]
	if !ok {
		return raw
	}
	var pMap map[string]json.RawMessage
	if err := json.Unmarshal(pRaw, &pMap); err != nil || pMap == nil {
		return raw
	}
	enc, _ := json.Marshal(sessionID)
	pMap["sessionId"] = enc
	updatedParams, err := json.Marshal(pMap)
	if err != nil {
		return raw
	}
	m["params"] = updatedParams
	rewritten, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return rewritten
}

func extractSessionID(rawParams json.RawMessage) string {
	if len(rawParams) == 0 {
		return ""
	}
	var p struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(rawParams, &p); err != nil {
		return ""
	}
	return strings.TrimSpace(p.SessionID)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func parseJSONRPCID(raw json.RawMessage) (jsonrpc.ID, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return jsonrpc.ID{}, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return jsonrpc.ID{}, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return jsonrpc.ID{}, false
	}
	switch tv := v.(type) {
	case string:
		id, err := jsonrpc.MakeID(tv)
		return id, err == nil
	case json.Number:
		// jsonrpc.MakeID narrows non-int64 numbers through float64->int64;
		// require exact int64 so fractional and >MaxInt64 IDs fall back to
		// verbatim json.RawMessage serialization.
		if _, err := tv.Int64(); err != nil {
			return jsonrpc.ID{}, false
		}
		id, err := jsonrpc.MakeID(tv)
		return id, err == nil
	default:
		return jsonrpc.ID{}, false
	}
}

func writeJSONRPCResult(w http.ResponseWriter, status int, id json.RawMessage, result any) {
	rawRes, err := json.Marshal(result)
	if err != nil {
		http.Error(w, "internal serialization error", http.StatusInternalServerError)
		return
	}
	if parsedID, ok := parseJSONRPCID(id); ok {
		b, err := jsonrpc.EncodeMessage(&jsonrpc.Response{
			ID:     parsedID,
			Result: rawRes,
		})
		if err != nil {
			http.Error(w, "internal serialization error", http.StatusInternalServerError)
			return
		}
		writeRawJSON(w, status, b)
		return
	}
	resp := map[string]any{
		"jsonrpc": "2.0",
		"result":  json.RawMessage(rawRes),
	}
	if len(id) > 0 && string(bytes.TrimSpace(id)) != "null" {
		resp["id"] = id
	}
	b, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, "internal serialization error", http.StatusInternalServerError)
		return
	}
	writeRawJSON(w, status, b)
}

func writeJSONRPCError(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string) {
	if parsedID, ok := parseJSONRPCID(id); ok {
		b, err := jsonrpc.EncodeMessage(&jsonrpc.Response{
			ID: parsedID,
			Error: &jsonrpc.Error{
				Code:    int64(code),
				Message: msg,
			},
		})
		if err != nil {
			http.Error(w, msg, status)
			return
		}
		writeRawJSON(w, status, b)
		return
	}
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      nil,
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	}
	if len(id) > 0 && string(bytes.TrimSpace(id)) != "null" {
		resp["id"] = id
	}
	b, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, msg, status)
		return
	}
	writeRawJSON(w, status, b)
}

func writeRawJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func rpcCodeFor(err error) int {
	switch {
	case errors.Is(err, ErrUnauthorized):
		return -32001
	case errors.Is(err, ErrWorkspaceDenied):
		return -32002
	case errors.Is(err, ErrSessionNotFound), errors.Is(err, ErrAgentNotFound):
		return -32004
	case errors.Is(err, ErrMethodNotAllowed):
		return jsonrpc.CodeMethodNotFound
	default:
		return -32000
	}
}

func httpStatusFor(err error) int {
	switch {
	case errors.Is(err, ErrUnauthorized):
		return http.StatusForbidden
	case errors.Is(err, ErrWorkspaceDenied):
		return http.StatusForbidden
	case errors.Is(err, ErrSessionNotFound), errors.Is(err, ErrAgentNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrMethodNotAllowed):
		return http.StatusForbidden
	default:
		return http.StatusBadRequest
	}
}
