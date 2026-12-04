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
	"github.com/tidwall/gjson"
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
	models := g.ListVisibleModels(r.Context(), meta.SessionMode)

	w.Header().Set("Content-Type", "application/json")
	if isGemini {
		type gemModel struct {
			Name        string `json:"name"`
			DisplayName string `json:"displayName"`
		}
		list := make([]gemModel, 0, len(models))
		for _, id := range models {
			list = append(list, gemModel{Name: "models/" + id, DisplayName: id})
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
	for _, id := range models {
		owner := "agentmesh"
		if strings.HasPrefix(id, "mesh:") {
			owner = "mesh"
		}
		data = append(data, oaiModel{ID: id, Object: "model", OwnedBy: owner})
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
	rest := strings.TrimPrefix(r.URL.Path, "/v1beta/models/")
	colonIdx := strings.LastIndex(rest, ":")
	if colonIdx <= 0 || colonIdx == len(rest)-1 {
		WriteError(w, api.GatewayProtocolGemini, http.StatusNotFound, "not_found", "expected /v1beta/models/{model}:{action}")
		return
	}
	rawModel, err := url.PathUnescape(rest[:colonIdx])
	if err != nil || rawModel == "" {
		WriteError(w, api.GatewayProtocolGemini, http.StatusBadRequest, "invalid_argument", "invalid model path")
		return
	}
	action := rest[colonIdx+1:]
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
		reqModel = strings.TrimSpace(gjson.GetBytes(body, "model").String())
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
		// Gemini passthrough to Vertex requires SDK auth/URL transformation; use SDK path.
		if ingressProtocol == api.GatewayProtocolGemini && target.cfg.Backend == api.GatewayBackendVertex {
			sameProtocol = false
		}

		if sameProtocol {
			httpClient, gcpCreds := g.clientForTarget(r.Context(), target)
			res := serveNativePassthrough(r.Context(), w, r, ingressProtocol, target, body, meta.PassthroughAuth, httpClient, gcpCreds, start)
			if res.retryable && i+1 < maxAttempts {
				failovers++
				logger.Warnf("[Gateway] passthrough %s returned %d; failing over within %s zone", target.name, res.status, target.trustZone)
				continue
			}
			decision := "allow"
			errCode := ""
			if res.err != nil {
				decision = "error"
				errCode = "upstream_error"
				if res.status == 0 {
					res.status = http.StatusBadGateway
				}
				WriteError(w, ingressProtocol, res.status, errCode, scrubErrorMessage(res.err.Error()))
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
				logger.Warnf("[Gateway] upstream %s failed (%d %s); failing over within %s zone", target.name, ce.StatusCode, ce.Code, target.trustZone)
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
			if ingressProtocol == api.GatewayProtocolOpenAIResponses {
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
			if first.Type == EventError && first.Err != nil && first.Err.Retryable && i+1 < maxAttempts {
				_ = stream.Close()
				failovers++
				lastErr = first.Err
				continue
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
			WriteError(w, ingressProtocol, ce.StatusCode, ce.Code, ce.Message)
			return
		}

		setTraceHeaders(w.Header(), target, true, ingressProtocol)
		enc := NewStreamEncoder(w, ingressProtocol, target.model)
		var ttftMs int64
		var accumText strings.Builder
		for wrappedStream.Next() {
			ev := wrappedStream.Event()
			if ttftMs == 0 && (ev.TextDelta != "" || ev.ThinkingDelta != "" || ev.ToolArgDelta != "") {
				ttftMs = time.Since(start).Milliseconds()
			}
			if ev.TextDelta != "" {
				accumText.WriteString(ev.TextDelta)
			}
			if wErr := enc.WriteEvent(ev); wErr != nil {
				break
			}
		}
		_ = wrappedStream.Close()
		_ = enc.Finish()

		if ingressProtocol == api.GatewayProtocolOpenAIResponses && accumText.Len() > 0 {
			history := append(cloneMessages(canReq.Messages), Message{
				Role:    "assistant",
				Content: []ContentBlock{{Type: ContentText, Text: accumText.String()}},
			})
			g.cache.PutResponseHistory(meta.SessionID, target.trustZone, enc.ResponseID(), history)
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
			HTTPStatus:       http.StatusOK,
			Decision:         "allow",
		})
		return
	}

	if lastErr == nil {
		lastErr = &CanonicalError{StatusCode: http.StatusServiceUnavailable, Code: "no_available_provider", Message: "all eligible providers failed"}
	}
	WriteError(w, ingressProtocol, lastErr.StatusCode, lastErr.Code, lastErr.Message)
}

func (g *Gateway) clientForTarget(ctx context.Context, target resolvedTarget) (*http.Client, *auth.Credentials) {
	if target.meshTarget != nil && target.meshTarget.Client != nil {
		return target.meshTarget.Client, nil
	}
	g.mu.RLock()
	cp := g.providersByName[target.cfg.Name]
	mesh := g.mesh
	g.mu.RUnlock()

	var httpClient *http.Client
	if cp != nil && cp.httpClient != nil {
		httpClient = cp.httpClient
	} else {
		httpClient = HardenedHTTPClient(api.IsLoopbackURL(target.baseURL), target.trustZone == api.TrustZoneEnterprise)
	}

	var gcpCreds *auth.Credentials
	if target.cfg.Auth == api.GatewayAuthBorderJWT && mesh != nil {
		if creds, err := mesh.BorderCredentials(ctx, target.cfg.Name, ""); err == nil {
			gcpCreds = creds
		}
	}
	return httpClient, gcpCreds
}

func (g *Gateway) invokeTranslatedUpstream(ctx context.Context, target resolvedTarget, req *CanonicalRequest, meta RequestMeta) (*CanonicalResponse, UpstreamStream, error) {
	httpClient, gcpCreds := g.clientForTarget(ctx, target)
	switch target.cfg.Protocol {
	case api.GatewayProtocolAnthropic:
		client, err := buildAnthropicClient(ctx, target.cfg, target.apiKey, httpClient, gcpCreds)
		if err != nil {
			return nil, nil, err
		}
		return invokeAnthropic(ctx, client, req)
	case api.GatewayProtocolOpenAIResponses:
		client := buildOpenAIClient(target.cfg, target.apiKey, httpClient, target.baseURL)
		return invokeOpenAIResponses(ctx, client, req, target.trustZone == api.TrustZoneEnterprise)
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
	_, _ = rand.Read(b[:])
	return "req_" + hex.EncodeToString(b[:])
}

func inferClientName(ua, protocol string) string {
	l := strings.ToLower(ua)
	switch {
	case strings.Contains(l, "claude"):
		return "claude-code"
	case strings.Contains(l, "codex"):
		return "codex"
	case strings.Contains(l, "jetski"), strings.Contains(l, "antigravity"):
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
	case api.GatewayMode_GATEWAY_MODE_ENTERPRISE:
		return api.TrustZoneEnterprise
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
