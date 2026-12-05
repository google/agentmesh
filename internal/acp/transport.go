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
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	// MaxStreamFrameBytes bounds one varint-prefixed protobuf frame on /mesh/acp/1.0.0.
	MaxStreamFrameBytes = 8 * 1024 * 1024
	// HeaderPairCode carries an optional one-time pairing code over the HTTP+SSE fallback.
	HeaderPairCode = "X-AgentMesh-Pair-Code"

	maxHTTPBodyBytes         = 8 * 1024 * 1024
	maxControlHTTPBodyBytes  = 64 * 1024
	maxConcurrentStreamCalls = 16
	sseKeepalivePeriod       = 15 * time.Second
)

var (
	protoJSONMarshal = protojson.MarshalOptions{
		UseProtoNames:   true,
		EmitUnpopulated: false,
	}
	protoJSONUnmarshal = protojson.UnmarshalOptions{
		DiscardUnknown: false,
	}
)

// HandleStream serves the primary /mesh/acp/1.0.0 bidirectional protobuf stream
// after the node's WithBiscuitAuth handshake has authenticated the peer.
func (s *Supervisor) HandleStream(ctx context.Context, rw io.ReadWriter, caller CallerIdentity) {
	// Derive streamCtx from both caller ctx and supervisor lifecycle context so
	// Supervisor.Close() cancels active streams immediately, and honor effective
	// Biscuit/TAR expiration deadlines on long-lived streams.
	baseCtx, baseCancel := context.WithCancel(ctx)
	defer baseCancel()
	go func() {
		select {
		case <-s.ctx.Done():
			baseCancel()
		case <-baseCtx.Done():
		}
	}()

	var streamCtx context.Context
	var cancel context.CancelFunc
	if !caller.ExpiresAt.IsZero() {
		streamCtx, cancel = context.WithDeadline(baseCtx, caller.ExpiresAt)
	} else {
		streamCtx, cancel = context.WithCancel(baseCtx)
	}
	defer cancel()

	// Close underlying stream if streamCtx expires or supervisor shuts down while
	// blocked in reader.ReadMsg().
	if closer, ok := rw.(io.Closer); ok {
		go func() {
			<-streamCtx.Done()
			_ = closer.Close()
		}()
	}

	reader := msgio.NewVarintReaderSize(rw, MaxStreamFrameBytes)
	writer := msgio.NewVarintWriter(rw)
	var writeMu sync.Mutex

	sendFrame := func(frame *api.ACPStreamServerFrame) error {
		data, err := proto.Marshal(frame)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		return writer.WriteMsg(data)
	}

	sendErr := func(reqID, code, msg string) {
		_ = sendFrame(&api.ACPStreamServerFrame{
			RequestId: reqID,
			Payload: &api.ACPStreamServerFrame_Error{
				Error: &api.ACPError{Code: code, Message: msg},
			},
		})
	}

	var (
		subMu       sync.Mutex
		activeUnsub = map[string]context.CancelFunc{}
		callSem     = make(chan struct{}, maxConcurrentStreamCalls)
		callWG      sync.WaitGroup
	)
	defer func() {
		cancel()
		subMu.Lock()
		for _, stop := range activeUnsub {
			stop()
		}
		subMu.Unlock()
		callWG.Wait()
	}()

	startSubscription := func(sessionID string, afterSeq uint64, reqID string) {
		sub, err := s.Subscribe(sessionID, afterSeq)
		if err != nil {
			sendErr(reqID, errorCodeFor(err), err.Error())
			return
		}

		maxReplayed := afterSeq
		for _, ev := range sub.Replayed {
			if err := sendFrame(&api.ACPStreamServerFrame{
				Payload: &api.ACPStreamServerFrame_Event{Event: ev},
			}); err != nil {
				sub.Unsub()
				return
			}
			if ev.GetSeq() > maxReplayed {
				maxReplayed = ev.GetSeq()
			}
		}

		if err := sendFrame(&api.ACPStreamServerFrame{
			RequestId: reqID,
			Payload: &api.ACPStreamServerFrame_Attached{
				Attached: &api.ACPAttachAck{
					Session:              sub.Summary,
					ReplayedThroughSeq:   maxReplayed,
					HasMore:              sub.HasMore,
					InitializeResultJson: sub.InitializeResultJSON,
					SessionNewResultJson: sub.SessionNewResultJSON,
				},
			},
		}); err != nil {
			sub.Unsub()
			return
		}

		// When more historical pages exist, wait for the client to paginate
		// after_seq before starting live fan-out so no middle events are skipped.
		if sub.LiveCh == nil || sub.HasMore {
			sub.Unsub()
			return
		}

		pumpCtx, pumpCancel := context.WithCancel(streamCtx)
		subMu.Lock()
		if prev, exists := activeUnsub[sessionID]; exists {
			prev()
		}
		activeUnsub[sessionID] = func() {
			pumpCancel()
			sub.Unsub()
		}
		subMu.Unlock()

		callWG.Add(1)
		go func() {
			defer callWG.Done()
			defer sub.Unsub()
			for {
				select {
				case <-pumpCtx.Done():
					return
				case ev, ok := <-sub.LiveCh:
					if !ok {
						return
					}
					if ev.GetSeq() <= maxReplayed {
						continue
					}
					if err := sendFrame(&api.ACPStreamServerFrame{
						Payload: &api.ACPStreamServerFrame_Event{Event: ev},
					}); err != nil {
						return
					}
				}
			}
		}()
	}

	for {
		if streamCtx.Err() != nil {
			return
		}
		raw, err := reader.ReadMsg()
		if err != nil {
			return
		}
		var frame api.ACPStreamClientFrame
		uErr := proto.Unmarshal(raw, &frame)
		reader.ReleaseMsg(raw)
		if uErr != nil {
			sendErr("", "invalid_frame", "failed to decode ACPStreamClientFrame")
			return
		}

		reqID := frame.GetRequestId()
		pairCode := extractFramePairCode(&frame)
		targetSessionID, requireUnscoped := extractFrameTargetScope(&frame)
		if err := s.AuthorizeCaller(caller, pairCode, targetSessionID, requireUnscoped); err != nil {
			sendErr(reqID, "unauthorized", err.Error())
			// Fail closed: terminate stream on auth refusal rather than allowing
			// unbounded retry/guessing frames on the same connection.
			return
		}

		switch p := frame.Payload.(type) {
		case *api.ACPStreamClientFrame_Ping:
			_ = sendFrame(&api.ACPStreamServerFrame{
				RequestId: reqID,
				Payload: &api.ACPStreamServerFrame_Pong{
					Pong: &api.ACPPong{PongTime: timestamppb.New(time.Now().UTC())},
				},
			})

		case *api.ACPStreamClientFrame_GetInfo:
			info := s.ServiceInfo(streamCtx)
			_ = sendFrame(&api.ACPStreamServerFrame{
				RequestId: reqID,
				Payload:   &api.ACPStreamServerFrame_Info{Info: info},
			})

		case *api.ACPStreamClientFrame_GetUsage:
			stats, err := s.GatewayUsage(streamCtx, p.GetUsage.GetWindow())
			if err != nil {
				sendErr(reqID, errorCodeFor(err), err.Error())
				continue
			}
			_ = sendFrame(&api.ACPStreamServerFrame{
				RequestId: reqID,
				Payload:   &api.ACPStreamServerFrame_Usage{Usage: stats},
			})

		case *api.ACPStreamClientFrame_CreateSession:
			select {
			case callSem <- struct{}{}:
			default:
				sendErr(reqID, "busy", "too many concurrent requests on ACP stream")
				continue
			}
			createReq := p.CreateSession
			callWG.Add(1)
			go func(rID string, cr *api.ACPCreateSessionRequest) {
				defer callWG.Done()
				defer func() { <-callSem }()
				resp, err := s.CreateSession(streamCtx, cr)
				if err != nil {
					sendErr(rID, errorCodeFor(err), err.Error())
					return
				}
				_ = sendFrame(&api.ACPStreamServerFrame{
					RequestId: rID,
					Payload:   &api.ACPStreamServerFrame_SessionCreated{SessionCreated: resp},
				})
			}(reqID, createReq)

		case *api.ACPStreamClientFrame_Attach:
			startSubscription(p.Attach.GetSessionId(), p.Attach.GetAfterSeq(), reqID)

		case *api.ACPStreamClientFrame_Rpc:
			rpcReq := p.Rpc
			sess, err := s.GetLiveSession(rpcReq.GetSessionId())
			if err != nil {
				sendErr(reqID, errorCodeFor(err), err.Error())
				continue
			}
			select {
			case callSem <- struct{}{}:
			default:
				sendErr(reqID, "busy", "too many concurrent requests on ACP stream")
				continue
			}
			// Run RPC in a bounded goroutine so permission responses, pings, or
			// cancels can still arrive on the same stream while a prompt turn runs.
			callWG.Add(1)
			go func(rID string, r *api.ACPRPCRequest) {
				defer callWG.Done()
				defer func() { <-callSem }()
				respBytes, err := sess.SendRPC(streamCtx, r.GetJsonrpcPayload())
				resp := &api.ACPRPCResponse{
					RequestId:      r.GetRequestId(),
					SessionId:      r.GetSessionId(),
					JsonrpcPayload: respBytes,
				}
				if err != nil {
					resp.ErrorMessage = err.Error()
				}
				_ = sendFrame(&api.ACPStreamServerFrame{
					RequestId: rID,
					Payload:   &api.ACPStreamServerFrame_RpcResponse{RpcResponse: resp},
				})
			}(reqID, rpcReq)

		case *api.ACPStreamClientFrame_ResolvePermission:
			rp := p.ResolvePermission
			sess, err := s.GetLiveSession(rp.GetSessionId())
			if err != nil {
				sendErr(reqID, errorCodeFor(err), err.Error())
				continue
			}
			if err := sess.ResolvePermission(rp.GetPermissionId(), rp.GetOptionId(), rp.GetCancelled()); err != nil {
				sendErr(reqID, "permission_error", err.Error())
				continue
			}
			_ = sendFrame(&api.ACPStreamServerFrame{
				RequestId: reqID,
				Payload: &api.ACPStreamServerFrame_PermissionResolved{
					PermissionResolved: &api.ACPPermissionResolved{
						SessionId:    rp.GetSessionId(),
						PermissionId: rp.GetPermissionId(),
						OptionId:     rp.GetOptionId(),
						Cancelled:    rp.GetCancelled(),
					},
				},
			})

		case *api.ACPStreamClientFrame_CancelTurn:
			ct := p.CancelTurn
			sess, err := s.GetLiveSession(ct.GetSessionId())
			if err != nil {
				sendErr(reqID, errorCodeFor(err), err.Error())
				continue
			}
			if err := sess.CancelTurn(); err != nil {
				sendErr(reqID, "cancel_error", err.Error())
				continue
			}
			_ = sendFrame(&api.ACPStreamServerFrame{
				RequestId: reqID,
				Payload:   &api.ACPStreamServerFrame_SessionUpdated{SessionUpdated: sess.Summary()},
			})

		case *api.ACPStreamClientFrame_CloseSession:
			cs := p.CloseSession
			if err := s.CloseSession(cs.GetSessionId()); err != nil {
				sendErr(reqID, errorCodeFor(err), err.Error())
				continue
			}
			subMu.Lock()
			if stop, ok := activeUnsub[cs.GetSessionId()]; ok {
				stop()
				delete(activeUnsub, cs.GetSessionId())
			}
			subMu.Unlock()
			sum, _ := s.GetSessionSummary(cs.GetSessionId())
			_ = sendFrame(&api.ACPStreamServerFrame{
				RequestId: reqID,
				Payload:   &api.ACPStreamServerFrame_SessionUpdated{SessionUpdated: sum},
			})

		case *api.ACPStreamClientFrame_SetRoute:
			sr := p.SetRoute
			sum, err := s.UpdateSessionRoute(sr.GetSessionId(), sr.GetMode(), sr.GetActiveProvider(), sr.GetActiveModel(), sr.GetClearOverride())
			if err != nil {
				sendErr(reqID, "route_denied", err.Error())
				continue
			}
			_ = sendFrame(&api.ACPStreamServerFrame{
				RequestId: reqID,
				Payload:   &api.ACPStreamServerFrame_SessionUpdated{SessionUpdated: sum},
			})

		default:
			sendErr(reqID, "unsupported_frame", "unknown ACPStreamClientFrame payload")
		}
	}
}

func extractFramePairCode(f *api.ACPStreamClientFrame) string {
	if c := strings.TrimSpace(f.GetPairCode()); c != "" {
		return c
	}
	switch p := f.Payload.(type) {
	case *api.ACPStreamClientFrame_CreateSession:
		return p.CreateSession.GetPairCode()
	case *api.ACPStreamClientFrame_Attach:
		return p.Attach.GetPairCode()
	case *api.ACPStreamClientFrame_Rpc:
		return p.Rpc.GetPairCode()
	case *api.ACPStreamClientFrame_ResolvePermission:
		return p.ResolvePermission.GetPairCode()
	case *api.ACPStreamClientFrame_CancelTurn:
		return p.CancelTurn.GetPairCode()
	case *api.ACPStreamClientFrame_CloseSession:
		return p.CloseSession.GetPairCode()
	case *api.ACPStreamClientFrame_SetRoute:
		return p.SetRoute.GetPairCode()
	case *api.ACPStreamClientFrame_GetUsage:
		return p.GetUsage.GetPairCode()
	}
	return ""
}

func extractFrameTargetScope(f *api.ACPStreamClientFrame) (sessionID string, requireUnscoped bool) {
	switch p := f.Payload.(type) {
	case *api.ACPStreamClientFrame_CreateSession:
		return "", true
	case *api.ACPStreamClientFrame_Attach:
		return p.Attach.GetSessionId(), false
	case *api.ACPStreamClientFrame_Rpc:
		return p.Rpc.GetSessionId(), false
	case *api.ACPStreamClientFrame_ResolvePermission:
		return p.ResolvePermission.GetSessionId(), false
	case *api.ACPStreamClientFrame_CancelTurn:
		return p.CancelTurn.GetSessionId(), false
	case *api.ACPStreamClientFrame_CloseSession:
		return p.CloseSession.GetSessionId(), false
	case *api.ACPStreamClientFrame_SetRoute:
		return p.SetRoute.GetSessionId(), false
	case *api.ACPStreamClientFrame_GetUsage:
		return p.GetUsage.GetSessionId(), false
	default:
		return "", false
	}
}

// Handler returns the HTTP+SSE fallback handler mounted at /acp/<service>/...
// over /libp2p-http. Verified caller identity MUST be attached to the request
// context via WithCallerIdentity; requests lacking verified context fail closed.
func (s *Supervisor) Handler() http.Handler {
	mux := http.NewServeMux()

	authorizeHTTP := func(w http.ResponseWriter, r *http.Request, targetSessionID string, requireUnscoped bool) (CallerIdentity, bool) {
		caller, ok := CallerIdentityFromContext(r.Context())
		if !ok {
			acpAuthDecisionsTotal.WithLabelValues("deny", "missing_caller_context").Inc()
			http.Error(w, ErrUnauthorized.Error()+": missing verified caller identity", http.StatusForbidden)
			return CallerIdentity{}, false
		}
		// Never read pair_code from URL query parameters (would leak into logs).
		pairCode := strings.TrimSpace(r.Header.Get(HeaderPairCode))
		if err := s.AuthorizeCaller(caller, pairCode, targetSessionID, requireUnscoped); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return CallerIdentity{}, false
		}
		return caller, true
	}

	mux.HandleFunc("GET /acp/v1/info", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := authorizeHTTP(w, r, "", false); !ok {
			return
		}
		writeProtoJSON(w, http.StatusOK, s.ServiceInfo(r.Context()))
	})

	mux.HandleFunc("GET /acp/v1/usage", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := authorizeHTTP(w, r, r.URL.Query().Get("session_id"), false); !ok {
			return
		}
		stats, err := s.GatewayUsage(r.Context(), r.URL.Query().Get("window"))
		if err != nil {
			http.Error(w, err.Error(), httpStatusFor(err))
			return
		}
		writeProtoJSON(w, http.StatusOK, stats)
	})

	mux.HandleFunc("GET /acp/v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := authorizeHTTP(w, r, "", false); !ok {
			return
		}
		writeProtoJSON(w, http.StatusOK, &api.ACPListSessionsResponse{
			Sessions: s.ListSessions(),
		})
	})

	mux.HandleFunc("POST /acp/v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := authorizeHTTP(w, r, "", true); !ok {
			return
		}
		var req api.ACPCreateSessionRequest
		if err := readProtoJSON(w, r, &req, maxControlHTTPBodyBytes); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := s.CreateSession(r.Context(), &req)
		if err != nil {
			http.Error(w, err.Error(), httpStatusFor(err))
			return
		}
		writeProtoJSON(w, http.StatusCreated, resp)
	})

	mux.HandleFunc("GET /acp/v1/sessions/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		sessionID := r.PathValue("id")
		caller, ok := authorizeHTTP(w, r, sessionID, false)
		if !ok {
			return
		}
		var afterSeq uint64
		if raw := strings.TrimSpace(r.URL.Query().Get("after_seq")); raw != "" {
			v, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				http.Error(w, "invalid after_seq parameter", http.StatusBadRequest)
				return
			}
			afterSeq = v
		} else if raw := strings.TrimSpace(r.Header.Get("Last-Event-ID")); raw != "" {
			if v, err := strconv.ParseUint(raw, 10, 64); err == nil {
				afterSeq = v
			}
		}

		sub, err := s.Subscribe(sessionID, afterSeq)
		if err != nil {
			http.Error(w, err.Error(), httpStatusFor(err))
			return
		}
		defer sub.Unsub()

		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)

		flusher, _ := w.(http.Flusher)
		writeSSE := func(ev *api.ACPEvent) error {
			b, err := protoJSONMarshal.Marshal(ev)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "id: %d\nevent: acp_event\ndata: %s\n\n", ev.GetSeq(), b); err != nil {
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
			for _, ev := range replayed {
				if err := writeSSE(ev); err != nil {
					return
				}
				if ev.GetSeq() > maxReplayed {
					maxReplayed = ev.GetSeq()
				}
			}
			if !hasMore || s.store == nil {
				break
			}
			var pErr error
			replayed, hasMore, pErr = s.store.EventsAfterPage(sessionID, maxReplayed, defaultReplayLimit)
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

		sseCtx := r.Context()
		var sseCancel context.CancelFunc
		if !caller.ExpiresAt.IsZero() {
			sseCtx, sseCancel = context.WithDeadline(sseCtx, caller.ExpiresAt)
			defer sseCancel()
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
				if ev.GetSeq() <= maxReplayed {
					continue
				}
				if err := writeSSE(ev); err != nil {
					return
				}
			}
		}
	})

	mux.HandleFunc("POST /acp/v1/sessions/{id}/rpc", func(w http.ResponseWriter, r *http.Request) {
		sessionID := r.PathValue("id")
		if _, ok := authorizeHTTP(w, r, sessionID, false); !ok {
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxHTTPBodyBytes))
		if err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		var payload []byte
		var reqID string

		var protoReq api.ACPRPCRequest
		if err := protoJSONUnmarshal.Unmarshal(body, &protoReq); err == nil && len(protoReq.GetJsonrpcPayload()) > 0 {
			payload = protoReq.GetJsonrpcPayload()
			reqID = protoReq.GetRequestId()
		} else {
			payload = body
		}

		sess, err := s.GetLiveSession(sessionID)
		if err != nil {
			http.Error(w, err.Error(), httpStatusFor(err))
			return
		}
		respBytes, err := sess.SendRPC(r.Context(), payload)
		if err != nil {
			status := http.StatusBadGateway
			if errors.Is(err, ErrMethodNotAllowed) {
				status = http.StatusForbidden
			}
			writeProtoJSON(w, status, &api.ACPRPCResponse{
				RequestId:    reqID,
				SessionId:    sessionID,
				ErrorMessage: err.Error(),
			})
			return
		}
		writeProtoJSON(w, http.StatusOK, &api.ACPRPCResponse{
			RequestId:      reqID,
			SessionId:      sessionID,
			JsonrpcPayload: respBytes,
		})
	})

	mux.HandleFunc("POST /acp/v1/sessions/{id}/permissions/{perm_id}", func(w http.ResponseWriter, r *http.Request) {
		sessionID := r.PathValue("id")
		permID := r.PathValue("perm_id")
		if _, ok := authorizeHTTP(w, r, sessionID, false); !ok {
			return
		}
		var req api.ACPResolvePermissionRequest
		if err := readProtoJSON(w, r, &req, maxControlHTTPBodyBytes); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sess, err := s.GetLiveSession(sessionID)
		if err != nil {
			http.Error(w, err.Error(), httpStatusFor(err))
			return
		}
		if err := sess.ResolvePermission(permID, req.GetOptionId(), req.GetCancelled()); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeProtoJSON(w, http.StatusOK, &api.ACPPermissionResolved{
			SessionId:    sessionID,
			PermissionId: permID,
			OptionId:     req.GetOptionId(),
			Cancelled:    req.GetCancelled(),
		})
	})

	mux.HandleFunc("POST /acp/v1/sessions/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		sessionID := r.PathValue("id")
		if _, ok := authorizeHTTP(w, r, sessionID, false); !ok {
			return
		}
		sess, err := s.GetLiveSession(sessionID)
		if err != nil {
			http.Error(w, err.Error(), httpStatusFor(err))
			return
		}
		if err := sess.CancelTurn(); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		writeProtoJSON(w, http.StatusOK, sess.Summary())
	})

	mux.HandleFunc("POST /acp/v1/sessions/{id}/route", func(w http.ResponseWriter, r *http.Request) {
		sessionID := r.PathValue("id")
		if _, ok := authorizeHTTP(w, r, sessionID, false); !ok {
			return
		}
		var req api.ACPSetSessionRouteRequest
		if err := readProtoJSON(w, r, &req, maxControlHTTPBodyBytes); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sum, err := s.UpdateSessionRoute(sessionID, req.GetMode(), req.GetActiveProvider(), req.GetActiveModel(), req.GetClearOverride())
		if err != nil {
			http.Error(w, err.Error(), httpStatusFor(err))
			return
		}
		writeProtoJSON(w, http.StatusOK, sum)
	})

	mux.HandleFunc("DELETE /acp/v1/sessions/{id}", func(w http.ResponseWriter, r *http.Request) {
		sessionID := r.PathValue("id")
		if _, ok := authorizeHTTP(w, r, sessionID, false); !ok {
			return
		}
		if err := s.CloseSession(sessionID); err != nil {
			http.Error(w, err.Error(), httpStatusFor(err))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	return mux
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

func readProtoJSON(w http.ResponseWriter, r *http.Request, msg proto.Message, limit int64) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil
	}
	return protoJSONUnmarshal.Unmarshal(body, msg)
}

func writeProtoJSON(w http.ResponseWriter, status int, msg proto.Message) {
	b, err := protoJSONMarshal.Marshal(msg)
	if err != nil {
		http.Error(w, "internal serialization error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func errorCodeFor(err error) string {
	switch {
	case errors.Is(err, ErrUnauthorized):
		return "unauthorized"
	case errors.Is(err, ErrWorkspaceDenied):
		return "workspace_denied"
	case errors.Is(err, ErrSessionNotFound):
		return "not_found"
	case errors.Is(err, ErrAgentNotFound):
		return "agent_not_found"
	case errors.Is(err, ErrMethodNotAllowed):
		return "method_not_allowed"
	default:
		return "internal_error"
	}
}

func httpStatusFor(err error) int {
	switch {
	case errors.Is(err, ErrUnauthorized), errors.Is(err, ErrWorkspaceDenied), errors.Is(err, ErrMethodNotAllowed):
		return http.StatusForbidden
	case errors.Is(err, ErrSessionNotFound), errors.Is(err, ErrAgentNotFound):
		return http.StatusNotFound
	default:
		return http.StatusBadGateway
	}
}
