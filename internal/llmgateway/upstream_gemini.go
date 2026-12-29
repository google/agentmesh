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
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"strings"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/httptransport"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/usage"
	"google.golang.org/genai"
)

// buildGeminiClient builds an official google.golang.org/genai client for
// either Gemini Developer API or GCP Vertex AI (with ADC or Border JWT creds).
func buildGeminiClient(ctx context.Context, cfg api.GatewayProviderConfig, apiKey string, httpClient *http.Client, gcpCreds *auth.Credentials) (*genai.Client, error) {
	cc := &genai.ClientConfig{
		HTTPClient: httpClient,
	}
	if cfg.Backend == api.GatewayBackendVertex {
		cc.Backend = genai.BackendVertexAI
		cc.Project = cfg.Project
		cc.Location = cfg.Location
		if cc.Location == "" {
			cc.Location = "us-central1"
		}
		creds := gcpCreds
		if creds == nil {
			if cfg.Auth == api.GatewayAuthBorderJWT {
				return nil, fmt.Errorf("provider %q: border_jwt auth requires mesh border credentials (refusing ambient ADC fallback)", cfg.Name)
			}
			var err error
			creds, err = credentials.DetectDefault(&credentials.DetectOptions{
				Scopes: []string{"https://www.googleapis.com/auth/cloud-platform"},
				Client: cloudCredentialHTTPClient(),
			})
			if err != nil {
				return nil, fmt.Errorf("vertex credentials: %w", err)
			}
		}
		cc.Credentials = creds
		if httpClient != nil {
			// google.golang.org/genai delegates OAuth2 auth to a caller-supplied
			// HTTPClient on Vertex AI. Clone first so we never stack middleware
			// on the provider's shared hardened client.
			cloned := *httpClient
			if err := httptransport.AddAuthorizationMiddleware(&cloned, creds); err != nil {
				return nil, fmt.Errorf("vertex auth middleware: %w", err)
			}
			cc.HTTPClient = &cloned
		}
		if cfg.BaseURL != "" {
			cc.HTTPOptions = genai.HTTPOptions{BaseURL: strings.TrimRight(cfg.BaseURL, "/")}
		}
	} else {
		cc.Backend = genai.BackendGeminiAPI
		cc.APIKey = apiKey
		if cc.APIKey == "" {
			cc.APIKey = "agentmesh-no-key"
			if httpClient != nil {
				cloned := *httpClient
				baseRT := cloned.Transport
				if baseRT == nil {
					baseRT = fipsmode.HTTPTransport(nil)
				}
				cloned.Transport = &stripHeaderRoundTripper{base: baseRT, header: "x-goog-api-key"}
				cc.HTTPClient = &cloned
			}
		}
		// Use v1beta on the Gemini Developer API so latest/preview models,
		// systemInstruction, tools, and thinkingConfig match native passthrough.
		cc.HTTPOptions = genai.HTTPOptions{
			APIVersion: "v1beta",
		}
		if cfg.BaseURL != "" {
			cc.HTTPOptions.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
		}
	}
	return genai.NewClient(ctx, cc)
}

func invokeGemini(ctx context.Context, client *genai.Client, req *CanonicalRequest, cache *CorrelationCache, sessionID, trustZone string) (*CanonicalResponse, UpstreamStream, error) {
	contents, genCfg := buildGeminiContentsAndConfig(req, cache, sessionID, trustZone)
	if !req.Stream {
		resp, err := client.Models.GenerateContent(ctx, req.Model, contents, genCfg)
		if err != nil {
			return nil, nil, classifyGeminiError(err)
		}
		return convertGeminiResponse(resp, req.Model, cache, sessionID, trustZone), nil, nil
	}
	seq := client.Models.GenerateContentStream(ctx, req.Model, contents, genCfg)
	next, stop := iter.Pull2(seq)
	return nil, &geminiStream{
		next:      next,
		stop:      stop,
		model:     req.Model,
		cache:     cache,
		sessionID: sessionID,
		trustZone: trustZone,
	}, nil
}

func buildGeminiContentsAndConfig(req *CanonicalRequest, cache *CorrelationCache, sessionID, trustZone string) ([]*genai.Content, *genai.GenerateContentConfig) {
	genCfg := &genai.GenerateContentConfig{}
	if len(req.System) > 0 {
		genCfg.SystemInstruction = &genai.Content{
			Parts: []*genai.Part{genai.NewPartFromText(joinTextBlocks(req.System))},
		}
	}
	if req.MaxTokens != nil && *req.MaxTokens > 0 {
		genCfg.MaxOutputTokens = int32(*req.MaxTokens)
	}
	if req.Temperature != nil {
		v := float32(*req.Temperature)
		genCfg.Temperature = &v
	}
	if req.TopP != nil {
		v := float32(*req.TopP)
		genCfg.TopP = &v
	}
	if len(req.StopSequences) > 0 {
		genCfg.StopSequences = req.StopSequences
	}
	if r := req.Reasoning; r != nil {
		budget := r.BudgetToken
		if budget == 0 && r.Effort != "" {
			// An OpenAI client says how hard to think, not for how long.
			// Resolve it through the budgets buildAnthropicParams already
			// maps effort to, so the two mean the same thing here.
			if budget = budgetForEffort(r.Effort); budget == 0 {
				// An effort the table does not name. Leave the size to the
				// model rather than read it as a request for no thinking.
				budget = -1
			}
		}
		switch {
		case budget > 0:
			b := int32(budget)
			genCfg.ThinkingConfig = &genai.ThinkingConfig{IncludeThoughts: true, ThinkingBudget: &b}
		case budget == 0:
			// A Gemini client turns thinking off by asking for a budget of
			// zero. Leaving ThinkingConfig unset does not say that: the
			// model then applies its own default, which on 2.5 Flash is to
			// think, and bills the caller for thoughts it declined.
			off := int32(0)
			genCfg.ThinkingConfig = &genai.ThinkingConfig{ThinkingBudget: &off}
		default:
			// A negative budget leaves the size to the model, which is what
			// an unset ThinkingConfig already asks for.
		}
	}

	if len(req.Tools) > 0 {
		decls := make([]*genai.FunctionDeclaration, 0, len(req.Tools))
		for _, t := range req.Tools {
			fd := &genai.FunctionDeclaration{
				Name:        t.Name,
				Description: t.Description,
			}
			if len(t.InputSchema) > 0 {
				var schema any
				if err := json.Unmarshal(t.InputSchema, &schema); err == nil {
					fd.ParametersJsonSchema = sanitizeGeminiSchema(schema)
				}
			}
			decls = append(decls, fd)
		}
		genCfg.Tools = []*genai.Tool{{FunctionDeclarations: decls}}
	}
	switch req.ToolChoice.Mode {
	case "auto":
		genCfg.ToolConfig = &genai.ToolConfig{FunctionCallingConfig: &genai.FunctionCallingConfig{Mode: genai.FunctionCallingConfigModeAuto}}
	case "none":
		genCfg.ToolConfig = &genai.ToolConfig{FunctionCallingConfig: &genai.FunctionCallingConfig{Mode: genai.FunctionCallingConfigModeNone}}
	case "required":
		genCfg.ToolConfig = &genai.ToolConfig{FunctionCallingConfig: &genai.FunctionCallingConfig{Mode: genai.FunctionCallingConfigModeAny}}
	case "tool":
		if req.ToolChoice.Name != "" {
			genCfg.ToolConfig = &genai.ToolConfig{FunctionCallingConfig: &genai.FunctionCallingConfig{
				Mode:                 genai.FunctionCallingConfigModeAny,
				AllowedFunctionNames: []string{req.ToolChoice.Name},
			}}
		}
	}
	if req.ResponseFormat != nil {
		switch req.ResponseFormat.Type {
		case "json_object":
			genCfg.ResponseMIMEType = "application/json"
		case "json_schema":
			genCfg.ResponseMIMEType = "application/json"
			if len(req.ResponseFormat.Schema) > 0 {
				var schema any
				if err := json.Unmarshal(req.ResponseFormat.Schema, &schema); err == nil {
					genCfg.ResponseJsonSchema = sanitizeGeminiSchema(schema)
				}
			}
		}
	}

	// Track toolCallID -> toolName so tool_result blocks that omit Name still map cleanly.
	toolNames := map[string]string{}
	contents := make([]*genai.Content, 0, len(req.Messages))
	for _, m := range req.Messages {
		role := "user"
		if m.Role == "assistant" {
			role = "model"
		}
		var parts []*genai.Part
		for _, b := range m.Content {
			switch b.Type {
			case ContentText:
				if b.Text != "" {
					parts = append(parts, genai.NewPartFromText(b.Text))
				}
			case ContentImage:
				parts = append(parts, genai.NewPartFromBytes(b.ImageData, fallbackMediaType(b.MediaType)))
			case ContentToolUse:
				toolNames[b.ToolID] = b.ToolName
				var args map[string]any
				_ = json.Unmarshal(b.ToolInput, &args)
				if args == nil {
					args = map[string]any{}
				}
				part := &genai.Part{
					FunctionCall: &genai.FunctionCall{
						ID:   b.ToolID,
						Name: b.ToolName,
						Args: args,
					},
				}
				// Re-attach Gemini 3+ thoughtSignature from block or session LRU cache.
				if len(b.ThoughtSignature) > 0 {
					part.ThoughtSignature = b.ThoughtSignature
				} else if sig, ok := cache.GetThoughtSignature(sessionID, trustZone, b.ToolID); ok {
					part.ThoughtSignature = sig
				}
				parts = append(parts, part)
			case ContentToolResult:
				name := b.ToolName
				if name == "" {
					name = toolNames[b.ToolID]
				}
				if name == "" {
					name = "tool"
				}
				var respObj map[string]any
				if err := json.Unmarshal([]byte(b.Text), &respObj); err != nil || respObj == nil {
					respObj = map[string]any{"result": b.Text}
				}
				parts = append(parts, &genai.Part{
					FunctionResponse: &genai.FunctionResponse{
						ID:       b.ToolID,
						Name:     name,
						Response: respObj,
					},
				})
			}
		}
		if len(parts) > 0 {
			// Gemini requires alternating user/model turns; merge consecutive same-role
			// turns (such as parallel OpenAI role="tool" results) into one turn.
			if n := len(contents); n > 0 && contents[n-1].Role == role {
				contents[n-1].Parts = append(contents[n-1].Parts, parts...)
			} else {
				contents = append(contents, &genai.Content{Role: role, Parts: parts})
			}
		}
	}
	return contents, genCfg
}

// sanitizeGeminiSchema removes JSON Schema keywords that Gemini rejects ($schema, additionalProperties).
func sanitizeGeminiSchema(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if k == "$schema" || k == "additionalProperties" {
				continue
			}
			out[k] = sanitizeGeminiSchema(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = sanitizeGeminiSchema(item)
		}
		return out
	default:
		return v
	}
}

func convertGeminiResponse(resp *genai.GenerateContentResponse, reqModel string, cache *CorrelationCache, sessionID, trustZone string) *CanonicalResponse {
	model := resp.ModelVersion
	if model == "" {
		model = reqModel
	}
	out := &CanonicalResponse{
		ID:         fallbackID("", "gem"),
		Model:      model,
		StopReason: StopEndTurn,
	}
	if resp.UsageMetadata != nil {
		out.Usage = convertGeminiUsage(resp.UsageMetadata)
	}
	callIdx := 0
	if len(resp.Candidates) > 0 && resp.Candidates[0] != nil {
		sawToolCall := false
		cand := resp.Candidates[0]
		out.StopReason = mapGeminiFinishReason(cand.FinishReason)
		if cand.Content != nil {
			for _, p := range cand.Content.Parts {
				if p == nil {
					continue
				}
				switch {
				case p.Thought && p.Text != "":
					out.Content = append(out.Content, ContentBlock{
						Type:             ContentThinking,
						Thinking:         p.Text,
						ThoughtSignature: p.ThoughtSignature,
					})
				case p.Text != "":
					out.Content = append(out.Content, ContentBlock{Type: ContentText, Text: p.Text})
				case p.FunctionCall != nil:
					callIdx++
					id := p.FunctionCall.ID
					if id == "" {
						id = fmt.Sprintf("call_%d", callIdx)
					}
					if len(p.ThoughtSignature) > 0 {
						cache.PutThoughtSignature(sessionID, trustZone, id, p.ThoughtSignature)
					}
					args, _ := json.Marshal(p.FunctionCall.Args)
					if len(args) == 0 || string(args) == "null" {
						args = json.RawMessage(`{}`)
					}
					out.Content = append(out.Content, ContentBlock{
						Type:             ContentToolUse,
						ToolID:           id,
						ToolName:         p.FunctionCall.Name,
						ToolInput:        args,
						ThoughtSignature: p.ThoughtSignature,
					})
					sawToolCall = true
				}
			}
		}
		// A function call means the turn ended so a tool could run, which
		// Gemini itself reports as a plain STOP. Only say so when the finish
		// reason was that ordinary end of turn: when the model was cut off
		// (MAX_TOKENS) or blocked (SAFETY and the rest), that outcome is what
		// the caller has to see. Overwriting it would hand a client a
		// tool_use stop for a call whose arguments were never finished.
		if sawToolCall && out.StopReason == StopEndTurn {
			out.StopReason = StopToolUse
		}
	} else if geminiPromptBlocked(resp) {
		out.StopReason = StopContentFilter
	}
	return out
}

// geminiPromptBlocked reports whether Gemini refused the prompt itself. It then
// returns no candidate, so there is no finishReason to map and the refusal is
// only in promptFeedback.
func geminiPromptBlocked(resp *genai.GenerateContentResponse) bool {
	return resp.PromptFeedback != nil && resp.PromptFeedback.BlockReason != ""
}

func convertGeminiUsage(u *genai.GenerateContentResponseUsageMetadata) usage.TokenUsage {
	if u == nil {
		return usage.TokenUsage{}
	}
	in := int64(u.PromptTokenCount)
	cached := int64(u.CachedContentTokenCount)
	if cached > 0 && cached <= in {
		in -= cached
	}
	res := usage.TokenUsage{
		InputTokens:     in,
		OutputTokens:    int64(u.CandidatesTokenCount),
		CacheReadTokens: cached,
		ReasoningTokens: int64(u.ThoughtsTokenCount),
	}
	res.Sanitize()
	return res
}

type geminiStream struct {
	next        func() (*genai.GenerateContentResponse, error, bool)
	stop        func()
	model       string
	cache       *CorrelationCache
	sessionID   string
	trustZone   string
	started     bool
	callIdx     int
	pending     []StreamEvent
	current     StreamEvent
	finishedErr error
}

func (s *geminiStream) Next() bool {
	if len(s.pending) > 0 {
		s.current = s.pending[0]
		s.pending = s.pending[1:]
		return true
	}
	for {
		resp, err, ok := s.next()
		if !ok {
			return false
		}
		if err != nil {
			s.finishedErr = classifyGeminiError(err)
			if s.stop != nil {
				s.stop()
			}
			return false
		}
		if resp == nil {
			continue
		}
		if resp.ModelVersion != "" {
			s.model = resp.ModelVersion
		}
		if !s.started {
			s.started = true
			s.pending = append(s.pending, StreamEvent{
				Type:       EventMessageStart,
				ResponseID: fallbackID("", "gem"),
				Model:      s.model,
			})
		}
		if len(resp.Candidates) > 0 && resp.Candidates[0] != nil {
			cand := resp.Candidates[0]
			if cand.Content != nil {
				for _, p := range cand.Content.Parts {
					if p == nil {
						continue
					}
					switch {
					case p.Thought && p.Text != "":
						s.pending = append(s.pending, StreamEvent{
							Type:             EventDelta,
							Model:            s.model,
							BlockIndex:       0,
							BlockType:        ContentThinking,
							ThinkingDelta:    p.Text,
							ThoughtSignature: p.ThoughtSignature,
						})
					case p.Text != "":
						s.pending = append(s.pending, StreamEvent{
							Type:       EventDelta,
							Model:      s.model,
							BlockIndex: 0,
							BlockType:  ContentText,
							TextDelta:  p.Text,
						})
					case p.FunctionCall != nil:
						s.callIdx++
						id := p.FunctionCall.ID
						if id == "" {
							id = fmt.Sprintf("call_%d", s.callIdx)
						}
						if len(p.ThoughtSignature) > 0 {
							s.cache.PutThoughtSignature(s.sessionID, s.trustZone, id, p.ThoughtSignature)
						}
						args, _ := json.Marshal(p.FunctionCall.Args)
						if len(args) == 0 || string(args) == "null" {
							args = json.RawMessage(`{}`)
						}
						idx := s.callIdx
						s.pending = append(s.pending,
							StreamEvent{
								Type:             EventBlockStart,
								Model:            s.model,
								BlockIndex:       idx,
								BlockType:        ContentToolUse,
								ToolID:           id,
								ToolName:         p.FunctionCall.Name,
								ThoughtSignature: p.ThoughtSignature,
							},
							StreamEvent{
								Type:         EventDelta,
								Model:        s.model,
								BlockIndex:   idx,
								BlockType:    ContentToolUse,
								ToolID:       id,
								ToolName:     p.FunctionCall.Name,
								ToolArgDelta: string(args),
							},
							StreamEvent{
								Type:       EventBlockStop,
								Model:      s.model,
								BlockIndex: idx,
								BlockType:  ContentToolUse,
							},
						)
					}
				}
			}
			if cand.FinishReason != "" && cand.FinishReason != genai.FinishReasonUnspecified {
				stop := mapGeminiFinishReason(cand.FinishReason)
				// Same rule as the unary path: a tool call only renames an
				// ordinary end of turn, never a cut-off or blocked one.
				if s.callIdx > 0 && stop == StopEndTurn {
					stop = StopToolUse
				}
				s.pending = append(s.pending, StreamEvent{
					Type:       EventMessageDelta,
					Model:      s.model,
					StopReason: stop,
				})
			}
		} else if geminiPromptBlocked(resp) {
			s.pending = append(s.pending, StreamEvent{
				Type:       EventMessageDelta,
				Model:      s.model,
				StopReason: StopContentFilter,
			})
		}
		if resp.UsageMetadata != nil {
			u := convertGeminiUsage(resp.UsageMetadata)
			s.pending = append(s.pending, StreamEvent{
				Type:  EventUsage,
				Model: s.model,
				Usage: &u,
			})
		}
		if len(s.pending) > 0 {
			s.current = s.pending[0]
			s.pending = s.pending[1:]
			return true
		}
	}
}

func (s *geminiStream) Event() StreamEvent { return s.current }
func (s *geminiStream) Err() error         { return s.finishedErr }
func (s *geminiStream) Close() error {
	if s.stop != nil {
		s.stop()
	}
	return nil
}

func mapGeminiFinishReason(r genai.FinishReason) StopReason {
	switch r {
	case genai.FinishReasonMaxTokens:
		return StopMaxTokens
	case genai.FinishReasonContinuation:
		// CONTINUATION is MAX_TOKENS with a way back: the response hit the
		// per-request token limit and Gemini returns a continuation_token to
		// resume it. Either way the turn is cut short rather than finished,
		// which is what StopMaxTokens says to the other dialects. The gateway
		// does not carry the continuation token, so a client told "end_turn"
		// here would treat a half-written answer as the whole of it.
		return StopMaxTokens
	case genai.FinishReasonTooManyToolCalls:
		// The server-side tool loop stopped before the model returned a final
		// answer, so the turn is cut short rather than finished. That is the
		// truncation the IR models as StopMaxTokens and the other dialects
		// spell "length" (OpenAI) and max_tokens (Anthropic), the same
		// reasoning as CONTINUATION above.
		return StopMaxTokens
	case genai.FinishReasonSafety, genai.FinishReasonRecitation,
		genai.FinishReasonBlocklist, genai.FinishReasonProhibitedContent,
		genai.FinishReasonSPII, genai.FinishReasonModelArmor,
		genai.FinishReasonImageSafety, genai.FinishReasonImageProhibitedContent,
		genai.FinishReasonImageRecitation, genai.FinishReasonLanguage:
		// Each of these is Gemini refusing to return what it generated: a
		// blocklist term, prohibited content, sensitive personal information,
		// a Model Armor block, the image equivalents of safety, prohibited
		// content and recitation, or LANGUAGE, which the API documents as
		// content "flagged for using an unsupported language". They are the
		// same termination the IR already models for SAFETY and RECITATION,
		// and that the other dialects spell "content_filter" (OpenAI) and
		// "refusal" (Anthropic). Leaving them in the default arm tells a
		// cross-protocol client the answer completed normally, which is the
		// defect fixed for Anthropic in #1021.
		return StopContentFilter
	case genai.FinishReasonStop:
		// A turn that finished normally, named here so the default arm is
		// left holding only values this gateway does not know.
		return StopEndTurn
	default:
		// See the note in mapAnthropicStopReason: an unmapped value defaults
		// to a finished turn, so it has to leave a trace or the next new
		// finishReason is found by reading the SDK rather than from here.
		if r != "" && r != genai.FinishReasonUnspecified {
			logger.Warnw("[Gateway] unmapped Gemini finishReason; treating the turn as finished", "finish_reason", string(r))
		}
		return StopEndTurn
	}
}

func classifyGeminiError(err error) error {
	var apiErr genai.APIError
	if errors.As(err, &apiErr) {
		status := apiErr.Code
		if status < 400 || status > 599 {
			status = http.StatusBadGateway
		}
		return &CanonicalError{
			StatusCode: status,
			Code:       strings.ToLower(apiErr.Status),
			Message:    scrubErrorMessage(apiErr.Message),
			Retryable:  IsRetryableStatus(status),
		}
	}
	retryable := !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
	return &CanonicalError{
		StatusCode: http.StatusBadGateway,
		Code:       "upstream_error",
		Message:    scrubErrorMessage(err.Error()),
		Retryable:  retryable,
	}
}

type stripHeaderRoundTripper struct {
	base   http.RoundTripper
	header string
}

func (s *stripHeaderRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	cloned.Header.Del(s.header)
	return s.base.RoundTrip(cloned)
}
