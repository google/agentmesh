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
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/usage"
)

type requestMetaContextKey struct{}

// WithRequestMeta attaches session and caller metadata to r.Context().
func WithRequestMeta(ctx context.Context, meta RequestMeta) context.Context {
	return context.WithValue(ctx, requestMetaContextKey{}, meta)
}

// RequestMetaFromContext returns any RequestMeta attached to ctx.
func RequestMetaFromContext(ctx context.Context) RequestMeta {
	if m, ok := ctx.Value(requestMetaContextKey{}).(RequestMeta); ok {
		return m
	}
	return RequestMeta{}
}

// HandleModels serves GET /v1/models (OpenAI / Anthropic) and GET /v1beta/models (Gemini).
func (g *Gateway) HandleModels(w http.ResponseWriter, r *http.Request) {
	isGemini := strings.HasPrefix(r.URL.Path, "/v1beta/")
	proto := api.GatewayProtocolOpenAIChat
	if isGemini {
		proto = api.GatewayProtocolGemini
	}
	if r.Method != http.MethodGet {
		WriteError(w, proto, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is supported")
		return
	}
	meta := RequestMetaFromContext(r.Context())
	models := g.ListVisibleModelEntries(r.Context(), meta.SessionMode)

	w.Header().Set("Content-Type", "application/json")
	if isGemini {
		type gemModel struct {
			Name        string `json:"name"`
			DisplayName string `json:"displayName"`
		}
		list := make([]gemModel, 0, len(models))
		for _, m := range models {
			list = append(list, gemModel{Name: "models/" + m.ID, DisplayName: m.ID})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"models": list})
		return
	}
	type oaiModel struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		Created int64  `json:"created"`
		OwnedBy string `json:"owned_by"`
	}
	data := make([]oaiModel, 0, len(models))
	for _, m := range models {
		data = append(data, oaiModel{ID: m.ID, Object: "model", OwnedBy: m.OwnedBy})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
}

// HandleOpenAIChat serves POST /v1/chat/completions and POST /v1/completions.
func (g *Gateway) HandleOpenAIChat(w http.ResponseWriter, r *http.Request) {
	g.handleInference(w, r, api.GatewayProtocolOpenAIChat, "", false)
}

// HandleOpenAIResponses serves POST /v1/responses and POST /responses.
func (g *Gateway) HandleOpenAIResponses(w http.ResponseWriter, r *http.Request) {
	g.handleInference(w, r, api.GatewayProtocolOpenAIResponses, "", false)
}

// HandleAnthropicMessages serves POST /v1/messages.
func (g *Gateway) HandleAnthropicMessages(w http.ResponseWriter, r *http.Request) {
	g.handleInference(w, r, api.GatewayProtocolAnthropic, "", false)
}

// HandleAnthropicCountTokens serves POST /v1/messages/count_tokens.
func (g *Gateway) HandleAnthropicCountTokens(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		WriteError(w, api.GatewayProtocolAnthropic, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is supported")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, g.maxBodyBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			WriteError(w, api.GatewayProtocolAnthropic, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds gateway limit")
			return
		}
		WriteError(w, api.GatewayProtocolAnthropic, http.StatusBadRequest, "invalid_request_error", "failed to read request body")
		return
	}
	// Deterministic byte estimate (~4 bytes/token) so Claude Code's context
	// meter works seamlessly across Anthropic, mesh, and local backends.
	est := max(1, len(body)/4)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"input_tokens": est})
}

// HandleGemini serves /v1beta/models/{model}:generateContent,
// :streamGenerateContent, :countTokens, and GET /v1beta/models.
func (g *Gateway) HandleGemini(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1beta/models" || r.URL.Path == "/v1beta/models/" {
		g.HandleModels(w, r)
		return
	}
	// Reject query-string ?key=... credentials on TCP so secrets never hit logs.
	if r.URL.Query().Get("key") != "" {
		WriteError(w, api.GatewayProtocolGemini, http.StatusBadRequest, "invalid_argument",
			"query parameter 'key' is not accepted; pass x-goog-api-key or Authorization header instead")
		return
	}
	escaped := r.URL.EscapedPath()
	if !strings.HasPrefix(escaped, "/v1beta/models/") {
		WriteError(w, api.GatewayProtocolGemini, http.StatusNotFound, "not_found", "expected /v1beta/models/{model}:{action}")
		return
	}
	restEscaped := strings.TrimPrefix(escaped, "/v1beta/models/")
	colonIdx := strings.LastIndex(restEscaped, ":")
	if colonIdx <= 0 || colonIdx == len(restEscaped)-1 {
		WriteError(w, api.GatewayProtocolGemini, http.StatusNotFound, "not_found", "expected /v1beta/models/{model}:{action}")
		return
	}
	rawModelEscaped := restEscaped[:colonIdx]
	// Reject encoded slashes or traversal before single unescape.
	if strings.Contains(strings.ToLower(rawModelEscaped), "%2f") || strings.Contains(rawModelEscaped, "..") {
		WriteError(w, api.GatewayProtocolGemini, http.StatusBadRequest, "invalid_argument", "invalid model path")
		return
	}
	rawModel, err := url.PathUnescape(rawModelEscaped)
	if err != nil || rawModel == "" {
		WriteError(w, api.GatewayProtocolGemini, http.StatusBadRequest, "invalid_argument", "invalid model path")
		return
	}
	action := restEscaped[colonIdx+1:]
	switch action {
	case "generateContent":
		g.handleInference(w, r, api.GatewayProtocolGemini, rawModel, false)
	case "streamGenerateContent":
		g.handleInference(w, r, api.GatewayProtocolGemini, rawModel, true)
	case "countTokens":
		if r.Method != http.MethodPost {
			WriteError(w, api.GatewayProtocolGemini, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is supported")
			return
		}
		body, rErr := io.ReadAll(http.MaxBytesReader(w, r.Body, g.maxBodyBytes))
		if rErr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(rErr, &maxErr) {
				WriteError(w, api.GatewayProtocolGemini, http.StatusRequestEntityTooLarge, "resource_exhausted", "request body exceeds gateway limit")
				return
			}
			WriteError(w, api.GatewayProtocolGemini, http.StatusBadRequest, "invalid_argument", "failed to read body")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"totalTokens": max(1, len(body)/4)})
	default:
		WriteError(w, api.GatewayProtocolGemini, http.StatusNotFound, "not_found", fmt.Sprintf("unsupported Gemini action %q", action))
	}
}

func (g *Gateway) handleInference(w http.ResponseWriter, r *http.Request, ingressProtocol, pathModel string, forceStream bool) {
	if r.Method != http.MethodPost {
		WriteError(w, ingressProtocol, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is supported")
		return
	}
	start := time.Now()
	meta := RequestMetaFromContext(r.Context())
	if meta.RequestID == "" {
		meta.RequestID = newRequestID()
	}
	if meta.Client == "" {
		meta.Client = inferClientName(r.UserAgent(), ingressProtocol)
	}
	w.Header().Set("X-AgentMesh-Request-Id", meta.RequestID)

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, g.maxBodyBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			WriteError(w, ingressProtocol, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds gateway limit")
			return
		}
		WriteError(w, ingressProtocol, http.StatusBadRequest, "invalid_request_error", "failed to read request body")
		return
	}

	reqModel := pathModel
	if reqModel == "" {
		var envelope struct {
			Model string `json:"model"`
		}
		if err := json.Unmarshal(body, &envelope); err == nil {
			reqModel = strings.TrimSpace(envelope.Model)
		}
	}
	if reqModel == "" {
		WriteError(w, ingressProtocol, http.StatusBadRequest, "invalid_request_error", "missing required field: model")
		return
	}

	targets, effMode, resolveErr := g.resolveCandidates(r.Context(), reqModel, meta)
	w.Header().Set("X-AgentMesh-Route-Mode", api.GatewayModeString(effMode))
	if resolveErr != nil {
		ce := asCanonicalError(resolveErr)
		decision := "error"
		if ce.StatusCode == http.StatusForbidden {
			decision = "deny"
		}
		g.emitRecord(usage.Record{
			EventTime:       start.UTC(),
			RequestID:       meta.RequestID,
			SessionID:       meta.SessionID,
			Client:          meta.Client,
			Principal:       meta.Principal,
			ActorNode:       meta.ActorNode,
			MeshRoles:       meta.MeshRoles,
			MeshTask:        meta.MeshTask,
			TrustZone:       trustZoneForMode(effMode),
			RequestedModel:  reqModel,
			IngressProtocol: ingressProtocol,
			DurationMs:      time.Since(start).Milliseconds(),
			HTTPStatus:      ce.StatusCode,
			Decision:        decision,
			ErrorCode:       ce.Code,
		})
		WriteError(w, ingressProtocol, ce.StatusCode, ce.Code, ce.Message)
		return
	}

	maxAttempts := min(3, len(targets))
	var lastErr *CanonicalError
	failovers := 0

	for i := range maxAttempts {
		target := targets[i]
		sameProtocol := ingressProtocol == target.cfg.Protocol
		// Gemini->Vertex and OpenAI->Azure require SDK auth/deployment URL transforms.
		if (ingressProtocol == api.GatewayProtocolGemini && target.cfg.Backend == api.GatewayBackendVertex) ||
			target.cfg.Backend == api.GatewayBackendAzure {
			sameProtocol = false
		}

		if sameProtocol {
			httpClient, gcpCreds, cErr := g.clientForTarget(r.Context(), target)
			if cErr != nil {
				ce := asCanonicalError(cErr)
				lastErr = ce
				g.emitRecord(usage.Record{
					EventTime:        start.UTC(),
					RequestID:        meta.RequestID,
					SessionID:        meta.SessionID,
					Client:           meta.Client,
					Principal:        meta.Principal,
					ActorNode:        meta.ActorNode,
					MeshRoles:        meta.MeshRoles,
					MeshTask:         meta.MeshTask,
					TrustZone:        target.trustZone,
					RouteKind:        target.routeKind,
					Provider:         target.name,
					RequestedModel:   reqModel,
					ServedModel:      target.model,
					IngressProtocol:  ingressProtocol,
					UpstreamProtocol: target.cfg.Protocol,
					Failovers:        failovers,
					DurationMs:       time.Since(start).Milliseconds(),
					HTTPStatus:       ce.StatusCode,
					Decision:         "error",
					ErrorCode:        ce.Code,
				})
				WriteError(w, ingressProtocol, ce.StatusCode, ce.Code, ce.Message)
				return
			}
			lastAttempt := i+1 >= maxAttempts
			res := serveNativePassthrough(r.Context(), w, r, ingressProtocol, target, body, meta.PassthroughAuth, httpClient, gcpCreds, start, lastAttempt)
			if res.retryable && !res.committed && !lastAttempt {
				failovers++
				logger.Warnw("[Gateway] passthrough upstream returned a retryable status; failing over within trust zone", "request_id", meta.RequestID, "actor_node", meta.ActorNode, "provider", target.name, "status", res.status, "trust_zone", target.trustZone)
				continue
			}
			decision := "allow"
			errCode := ""
			if res.err != nil {
				decision = "error"
				errCode = "upstream_error"
				if res.committed {
					errCode = "stream_error"
				} else {
					if res.status == 0 {
						res.status = http.StatusBadGateway
					}
					WriteError(w, ingressProtocol, res.status, errCode, scrubErrorMessage(res.err.Error()))
				}
			} else if res.status >= 400 {
				decision = "error"
				errCode = "upstream_error"
			}
			g.emitRecord(usage.Record{
				EventTime:        start.UTC(),
				RequestID:        meta.RequestID,
				SessionID:        meta.SessionID,
				Client:           meta.Client,
				Principal:        meta.Principal,
				ActorNode:        meta.ActorNode,
				MeshRoles:        meta.MeshRoles,
				MeshTask:         meta.MeshTask,
				TrustZone:        target.trustZone,
				RouteKind:        target.routeKind,
				Provider:         target.name,
				RequestedModel:   reqModel,
				ServedModel:      firstNonEmptyStr(res.servedModel, target.model),
				IngressProtocol:  ingressProtocol,
				UpstreamProtocol: target.cfg.Protocol,
				Translated:       false,
				Failovers:        failovers,
				Usage:            res.usage,
				TTFTMs:           res.ttftMs,
				DurationMs:       time.Since(start).Milliseconds(),
				HTTPStatus:       res.status,
				Decision:         decision,
				ErrorCode:        errCode,
			})
			return
		}

		// Cross-protocol translation via Canonical IR + Official Go SDKs.
		canReq, decErr := DecodeRequest(ingressProtocol, pathModel, body)
		if decErr != nil {
			ce := asCanonicalError(decErr)
			g.emitRecord(usage.Record{
				EventTime:       start.UTC(),
				RequestID:       meta.RequestID,
				SessionID:       meta.SessionID,
				Client:          meta.Client,
				Principal:       meta.Principal,
				ActorNode:       meta.ActorNode,
				MeshRoles:       meta.MeshRoles,
				MeshTask:        meta.MeshTask,
				TrustZone:       target.trustZone,
				RouteKind:       target.routeKind,
				Provider:        target.name,
				RequestedModel:  reqModel,
				IngressProtocol: ingressProtocol,
				DurationMs:      time.Since(start).Milliseconds(),
				HTTPStatus:      ce.StatusCode,
				Decision:        "error",
				ErrorCode:       ce.Code,
			})
			WriteError(w, ingressProtocol, ce.StatusCode, ce.Code, ce.Message)
			return
		}
		if forceStream {
			canReq.Stream = true
		}
		canReq.Model = target.model

		// Reconstruct stateful OpenAI Responses conversation history from
		// session+trustZone-scoped in-memory LRU when targeting a stateless upstream.
		if canReq.PreviousResponseID != "" && target.cfg.Protocol != api.GatewayProtocolOpenAIResponses {
			prevMsgs, ok := g.cache.GetResponseHistory(meta.SessionID, target.trustZone, canReq.PreviousResponseID)
			if !ok {
				g.emitRecord(usage.Record{
					EventTime:       start.UTC(),
					RequestID:       meta.RequestID,
					SessionID:       meta.SessionID,
					Client:          meta.Client,
					Principal:       meta.Principal,
					ActorNode:       meta.ActorNode,
					MeshRoles:       meta.MeshRoles,
					MeshTask:        meta.MeshTask,
					TrustZone:       target.trustZone,
					RouteKind:       target.routeKind,
					Provider:        target.name,
					RequestedModel:  reqModel,
					IngressProtocol: ingressProtocol,
					DurationMs:      time.Since(start).Milliseconds(),
					HTTPStatus:      http.StatusBadRequest,
					Decision:        "error",
					ErrorCode:       "previous_response_not_found",
				})
				WriteError(w, ingressProtocol, http.StatusBadRequest, "invalid_request_error",
					"previous_response_id not found in active session cache (expired or different trust zone); resend full conversation input")
				return
			}
			canReq.Messages = append(prevMsgs, canReq.Messages...)
			canReq.PreviousResponseID = ""
		}

		resp, stream, callErr := g.invokeTranslatedUpstream(r.Context(), target, canReq, meta)
		if callErr != nil {
			ce := asCanonicalError(callErr)
			lastErr = ce
			if ce.Retryable && i+1 < maxAttempts {
				failovers++
				logger.Warnw("[Gateway] upstream failed; failing over within trust zone", "request_id", meta.RequestID, "actor_node", meta.ActorNode, "provider", target.name, "status", ce.StatusCode, "code", ce.Code, "trust_zone", target.trustZone)
				continue
			}
			g.emitRecord(usage.Record{
				EventTime:        start.UTC(),
				RequestID:        meta.RequestID,
				SessionID:        meta.SessionID,
				Client:           meta.Client,
				Principal:        meta.Principal,
				ActorNode:        meta.ActorNode,
				MeshRoles:        meta.MeshRoles,
				MeshTask:         meta.MeshTask,
				TrustZone:        target.trustZone,
				RouteKind:        target.routeKind,
				Provider:         target.name,
				RequestedModel:   reqModel,
				ServedModel:      target.model,
				IngressProtocol:  ingressProtocol,
				UpstreamProtocol: target.cfg.Protocol,
				Translated:       true,
				Failovers:        failovers,
				DurationMs:       time.Since(start).Milliseconds(),
				HTTPStatus:       ce.StatusCode,
				Decision:         "error",
				ErrorCode:        ce.Code,
			})
			WriteError(w, ingressProtocol, ce.StatusCode, ce.Code, ce.Message)
			return
		}

		if !canReq.Stream {
			setTraceHeaders(w.Header(), target, true, ingressProtocol)
			_ = WriteResponse(w, ingressProtocol, resp)
			if ingressProtocol == api.GatewayProtocolOpenAIResponses && (canReq.Store == nil || *canReq.Store) {
				history := append(cloneMessages(canReq.Messages), Message{Role: "assistant", Content: resp.Content})
				g.cache.PutResponseHistory(meta.SessionID, target.trustZone, resp.ID, history)
			}
			dur := time.Since(start).Milliseconds()
			g.emitRecord(usage.Record{
				EventTime:        start.UTC(),
				RequestID:        meta.RequestID,
				SessionID:        meta.SessionID,
				Client:           meta.Client,
				Principal:        meta.Principal,
				ActorNode:        meta.ActorNode,
				MeshRoles:        meta.MeshRoles,
				MeshTask:         meta.MeshTask,
				TrustZone:        target.trustZone,
				RouteKind:        target.routeKind,
				Provider:         target.name,
				RequestedModel:   reqModel,
				ServedModel:      firstNonEmptyStr(resp.Model, target.model),
				IngressProtocol:  ingressProtocol,
				UpstreamProtocol: target.cfg.Protocol,
				Translated:       true,
				Failovers:        failovers,
				Usage:            resp.Usage,
				TTFTMs:           dur,
				DurationMs:       dur,
				HTTPStatus:       http.StatusOK,
				Decision:         "allow",
			})
			return
		}

		// Peek first SSE event before committing 200 OK so HTTP-200 error frames can fail over cleanly.
		wrappedStream := stream
		if stream.Next() {
			first := stream.Event()
			if first.Type == EventError && first.Err != nil {
				if first.Err.Retryable && i+1 < maxAttempts {
					_ = stream.Close()
					failovers++
					lastErr = first.Err
					continue
				}
				_ = stream.Close()
				ce := first.Err
				g.emitRecord(usage.Record{
					EventTime:        start.UTC(),
					RequestID:        meta.RequestID,
					SessionID:        meta.SessionID,
					Client:           meta.Client,
					Principal:        meta.Principal,
					ActorNode:        meta.ActorNode,
					MeshRoles:        meta.MeshRoles,
					MeshTask:         meta.MeshTask,
					TrustZone:        target.trustZone,
					RouteKind:        target.routeKind,
					Provider:         target.name,
					RequestedModel:   reqModel,
					ServedModel:      target.model,
					IngressProtocol:  ingressProtocol,
					UpstreamProtocol: target.cfg.Protocol,
					Translated:       true,
					Failovers:        failovers,
					DurationMs:       time.Since(start).Milliseconds(),
					HTTPStatus:       ce.StatusCode,
					Decision:         "error",
					ErrorCode:        ce.Code,
				})
				WriteError(w, ingressProtocol, ce.StatusCode, ce.Code, ce.Message)
				return
			}
			wrappedStream = newPeekedStream(first, stream)
		} else if sErr := stream.Err(); sErr != nil {
			_ = stream.Close()
			ce := asCanonicalError(sErr)
			lastErr = ce
			if ce.Retryable && i+1 < maxAttempts {
				failovers++
				continue
			}
			g.emitRecord(usage.Record{
				EventTime:        start.UTC(),
				RequestID:        meta.RequestID,
				SessionID:        meta.SessionID,
				Client:           meta.Client,
				Principal:        meta.Principal,
				ActorNode:        meta.ActorNode,
				MeshRoles:        meta.MeshRoles,
				MeshTask:         meta.MeshTask,
				TrustZone:        target.trustZone,
				RouteKind:        target.routeKind,
				Provider:         target.name,
				RequestedModel:   reqModel,
				ServedModel:      target.model,
				IngressProtocol:  ingressProtocol,
				UpstreamProtocol: target.cfg.Protocol,
				Translated:       true,
				Failovers:        failovers,
				DurationMs:       time.Since(start).Milliseconds(),
				HTTPStatus:       ce.StatusCode,
				Decision:         "error",
				ErrorCode:        ce.Code,
			})
			WriteError(w, ingressProtocol, ce.StatusCode, ce.Code, ce.Message)
			return
		}

		setTraceHeaders(w.Header(), target, true, ingressProtocol)
		enc := NewStreamEncoder(w, ingressProtocol, target.model)
		var (
			ttftMs    int64
			streamErr *CanonicalError
			writeErr  error
		)
		func() {
			defer func() { _ = wrappedStream.Close() }()
			for wrappedStream.Next() {
				ev := wrappedStream.Event()
				if ttftMs == 0 && (ev.TextDelta != "" || ev.ThinkingDelta != "" || ev.ToolArgDelta != "") {
					ttftMs = time.Since(start).Milliseconds()
				}
				if ev.Type == EventError && ev.Err != nil {
					streamErr = ev.Err
				}
				if wErr := enc.WriteEvent(ev); wErr != nil {
					writeErr = wErr
					break
				}
				if streamErr != nil {
					break
				}
			}
			if streamErr == nil && writeErr == nil {
				if sErr := wrappedStream.Err(); sErr != nil {
					streamErr = asCanonicalError(sErr)
					_ = enc.WriteStreamError(streamErr)
				}
			}
		}()

		decision := "allow"
		errCode := ""
		httpStatus := http.StatusOK
		if streamErr != nil {
			decision = "error"
			errCode = firstNonEmptyStr(streamErr.Code, "stream_error")
			if streamErr.StatusCode >= 400 {
				httpStatus = streamErr.StatusCode
			}
			logger.Warnw("Gateway translated stream failed", "provider", target.name, "model", target.model, "error_code", errCode, "error", streamErr.Message)
		} else if writeErr != nil {
			decision = "error"
			errCode = "client_write_error"
			logger.Debugw("Gateway stream client write interrupted", "provider", target.name, "error", writeErr)
		} else {
			if fErr := enc.Finish(); fErr != nil {
				decision = "error"
				errCode = "client_write_error"
				logger.Debugw("Gateway stream finish write failed", "provider", target.name, "error", fErr)
			}
		}

		if streamErr == nil && writeErr == nil && ingressProtocol == api.GatewayProtocolOpenAIResponses && (canReq.Store == nil || *canReq.Store) {
			if content := enc.AssistantContent(); len(content) > 0 {
				history := append(cloneMessages(canReq.Messages), Message{
					Role:    "assistant",
					Content: content,
				})
				g.cache.PutResponseHistory(meta.SessionID, target.trustZone, enc.ResponseID(), history)
			}
		}

		g.emitRecord(usage.Record{
			EventTime:        start.UTC(),
			RequestID:        meta.RequestID,
			SessionID:        meta.SessionID,
			Client:           meta.Client,
			Principal:        meta.Principal,
			ActorNode:        meta.ActorNode,
			MeshRoles:        meta.MeshRoles,
			MeshTask:         meta.MeshTask,
			TrustZone:        target.trustZone,
			RouteKind:        target.routeKind,
			Provider:         target.name,
			RequestedModel:   reqModel,
			ServedModel:      target.model,
			IngressProtocol:  ingressProtocol,
			UpstreamProtocol: target.cfg.Protocol,
			Translated:       true,
			Failovers:        failovers,
			Usage:            enc.FinalUsage(),
			TTFTMs:           ttftMs,
			DurationMs:       time.Since(start).Milliseconds(),
			HTTPStatus:       httpStatus,
			Decision:         decision,
			ErrorCode:        errCode,
		})
		return
	}

	if lastErr == nil {
		lastErr = &CanonicalError{StatusCode: http.StatusServiceUnavailable, Code: "no_available_provider", Message: "all eligible providers failed"}
	}
	g.emitRecord(usage.Record{
		EventTime:       start.UTC(),
		RequestID:       meta.RequestID,
		SessionID:       meta.SessionID,
		Client:          meta.Client,
		Principal:       meta.Principal,
		ActorNode:       meta.ActorNode,
		MeshRoles:       meta.MeshRoles,
		MeshTask:        meta.MeshTask,
		TrustZone:       trustZoneForMode(effMode),
		RequestedModel:  reqModel,
		IngressProtocol: ingressProtocol,
		Failovers:       failovers,
		DurationMs:      time.Since(start).Milliseconds(),
		HTTPStatus:      lastErr.StatusCode,
		Decision:        "error",
		ErrorCode:       lastErr.Code,
	})
	WriteError(w, ingressProtocol, lastErr.StatusCode, lastErr.Code, lastErr.Message)
}

func (g *Gateway) clientForTarget(ctx context.Context, target resolvedTarget) (*http.Client, *auth.Credentials, error) {
	if target.meshTarget != nil && target.meshTarget.Client != nil {
		return target.meshTarget.Client, nil, nil
	}
	g.mu.RLock()
	cp := g.providersByName[target.cfg.Name]
	mesh := g.mesh
	g.mu.RUnlock()

	var httpClient *http.Client
	if cp != nil && cp.httpClient != nil {
		httpClient = cp.httpClient
	} else {
		isLocal := api.IsLoopbackURL(target.baseURL)
		isPrivate := target.trustZone == api.TrustZonePrivate
		switch {
		case isLocal && isPrivate:
			httpClient = g.fallbackLocalPrivate
		case isLocal:
			httpClient = g.fallbackLocalPublic
		case isPrivate:
			httpClient = g.fallbackRemotePrivate
		default:
			httpClient = g.fallbackRemotePublic
		}
	}

	var gcpCreds *auth.Credentials
	if target.cfg.Auth == api.GatewayAuthBorderJWT {
		if target.cfg.Backend != api.GatewayBackendVertex {
			logger.Warnw("Border JWT auth requested for unsupported backend", "provider", target.cfg.Name, "backend", target.cfg.Backend)
			return nil, nil, &CanonicalError{
				StatusCode: http.StatusBadRequest,
				Code:       "border_jwt_unsupported_backend",
				Message:    fmt.Sprintf("provider %q: border_jwt auth is supported with vertex backend only", target.cfg.Name),
			}
		}
		if mesh == nil {
			logger.Warnw("Border JWT auth requested without attached mesh", "provider", target.cfg.Name)
			return nil, nil, &CanonicalError{
				StatusCode: http.StatusServiceUnavailable,
				Code:       "border_jwt_unavailable",
				Message:    fmt.Sprintf("provider %q requires border_jwt auth, but no Agent Mesh is attached", target.cfg.Name),
			}
		}
		dest := vertexBorderDestination(target.cfg)
		creds, err := mesh.BorderCredentials(ctx, dest, "")
		if err != nil {
			logger.Warnw("Border JWT credential exchange failed", "provider", target.cfg.Name, "destination", dest, "error", err)
			return nil, nil, &CanonicalError{
				StatusCode: http.StatusBadGateway,
				Code:       "border_jwt_failed",
				Message:    fmt.Sprintf("provider %q: border JWT credential exchange failed", target.cfg.Name),
			}
		}
		gcpCreds = creds
	}
	return httpClient, gcpCreds, nil
}

func vertexBorderDestination(cfg api.GatewayProviderConfig) string {
	if cfg.BaseURL != "" {
		if u, err := url.Parse(cfg.BaseURL); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	loc := strings.ToLower(strings.TrimSpace(cfg.Location))
	if loc == "" && cfg.Protocol == api.GatewayProtocolGemini {
		loc = "us-central1"
	}
	if loc != "" && loc != "global" {
		return loc + "-aiplatform.googleapis.com"
	}
	return "aiplatform.googleapis.com"
}

func (g *Gateway) invokeTranslatedUpstream(ctx context.Context, target resolvedTarget, req *CanonicalRequest, meta RequestMeta) (*CanonicalResponse, UpstreamStream, error) {
	httpClient, gcpCreds, err := g.clientForTarget(ctx, target)
	if err != nil {
		return nil, nil, err
	}
	switch target.cfg.Protocol {
	case api.GatewayProtocolAnthropic:
		client, err := buildAnthropicClient(ctx, target.cfg, target.apiKey, httpClient, gcpCreds)
		if err != nil {
			return nil, nil, err
		}
		return invokeAnthropic(ctx, client, req)
	case api.GatewayProtocolOpenAIResponses:
		client := buildOpenAIClient(target.cfg, target.apiKey, httpClient, target.baseURL)
		return invokeOpenAIResponses(ctx, client, req, target.trustZone == api.TrustZonePrivate)
	case api.GatewayProtocolGemini:
		client, err := buildGeminiClient(ctx, target.cfg, target.apiKey, httpClient, gcpCreds)
		if err != nil {
			return nil, nil, err
		}
		return invokeGemini(ctx, client, req, g.cache, meta.SessionID, target.trustZone)
	default: // openai-chat (direct, ollama, vllm, azure, mesh inference://)
		client := buildOpenAIClient(target.cfg, target.apiKey, httpClient, target.baseURL)
		return invokeOpenAIChat(ctx, client, req)
	}
}

func (g *Gateway) emitRecord(rec usage.Record) {
	if g.pricer != nil {
		g.pricer.Apply(&rec)
	}
	if g.sink != nil {
		g.sink.Record(rec)
	}
}

func asCanonicalError(err error) *CanonicalError {
	var ce *CanonicalError
	if errors.As(err, &ce) {
		return ce
	}
	return &CanonicalError{
		StatusCode: http.StatusBadGateway,
		Code:       "gateway_error",
		Message:    scrubErrorMessage(err.Error()),
	}
}

func newRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand.Read failed: " + err.Error())
	}
	return "req_" + hex.EncodeToString(b[:])
}

func inferClientName(ua, protocol string) string {
	l := strings.ToLower(ua)
	switch {
	case strings.Contains(l, "claude"):
		return "claude-code"
	case strings.Contains(l, "codex"):
		return "codex"
	case strings.Contains(l, "antigravity"), strings.Contains(l, "agy"):
		return "antigravity"
	case strings.Contains(l, "gemini"):
		return "gemini-cli"
	default:
		switch protocol {
		case api.GatewayProtocolAnthropic:
			return "anthropic-sdk"
		case api.GatewayProtocolOpenAIResponses:
			return "openai-responses-sdk"
		case api.GatewayProtocolGemini:
			return "gemini-sdk"
		default:
			return "openai-sdk"
		}
	}
}

func trustZoneForMode(m api.GatewayMode) string {
	switch m {
	case api.GatewayMode_GATEWAY_MODE_MESH:
		return api.TrustZonePrivate
	case api.GatewayMode_GATEWAY_MODE_OFFLINE:
		return api.TrustZoneOnDevice
	default:
		return api.TrustZonePublic
	}
}

func firstNonEmptyStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
