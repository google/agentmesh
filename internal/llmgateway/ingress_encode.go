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
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/usage"
	"google.golang.org/genai"
)

// WriteError emits an error payload shaped for the client's ingress wire dialect.
func WriteError(w http.ResponseWriter, protocol string, status int, code, msg string) {
	if status < 400 || status > 599 {
		status = http.StatusBadGateway
	}
	if code == "" {
		code = "gateway_error"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	var body any
	switch protocol {
	case api.GatewayProtocolAnthropic:
		body = map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    anthropicErrorType(status, code),
				"message": msg,
			},
		}
	case api.GatewayProtocolGemini:
		body = map[string]any{
			"error": map[string]any{
				"code":    status,
				"message": msg,
				"status":  geminiErrorStatus(status),
			},
		}
	default: // openai-chat & openai-responses
		body = map[string]any{
			"error": map[string]any{
				"message": msg,
				"type":    code,
				"code":    code,
			},
		}
	}
	_ = json.NewEncoder(w).Encode(body)
}

func anthropicErrorType(status int, code string) string {
	switch status {
	case http.StatusBadRequest:
		return "invalid_request_error"
	case http.StatusUnauthorized:
		return "authentication_error"
	case http.StatusForbidden:
		return "permission_error"
	case http.StatusNotFound:
		return "not_found_error"
	case http.StatusTooManyRequests:
		return "rate_limit_error"
	case http.StatusServiceUnavailable:
		return "overloaded_error"
	default:
		if code != "" {
			return code
		}
		return "api_error"
	}
}

func geminiErrorStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "INVALID_ARGUMENT"
	case http.StatusUnauthorized:
		return "UNAUTHENTICATED"
	case http.StatusForbidden:
		return "PERMISSION_DENIED"
	case http.StatusNotFound:
		return "NOT_FOUND"
	case http.StatusTooManyRequests:
		return "RESOURCE_EXHAUSTED"
	case http.StatusServiceUnavailable:
		return "UNAVAILABLE"
	default:
		return "INTERNAL"
	}
}

// WriteResponse writes a non-streaming CanonicalResponse in the ingress wire dialect.
func WriteResponse(w http.ResponseWriter, protocol string, resp *CanonicalResponse) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	switch protocol {
	case api.GatewayProtocolAnthropic:
		return json.NewEncoder(w).Encode(encodeAnthropicResponse(resp))
	case api.GatewayProtocolOpenAIResponses:
		return json.NewEncoder(w).Encode(encodeOpenAIResponsesResponse(resp))
	case api.GatewayProtocolGemini:
		return json.NewEncoder(w).Encode(encodeGeminiResponse(resp))
	default:
		return json.NewEncoder(w).Encode(encodeOpenAIChatResponse(resp))
	}
}

func encodeOpenAIChatResponse(resp *CanonicalResponse) map[string]any {
	var textParts []string
	var thinkingParts []string
	var toolCalls []map[string]any
	for _, b := range resp.Content {
		switch b.Type {
		case ContentText:
			textParts = append(textParts, b.Text)
		case ContentThinking:
			thinkingParts = append(thinkingParts, b.Thinking)
		case ContentToolUse:
			args := string(b.ToolInput)
			if args == "" {
				args = "{}"
			}
			toolCalls = append(toolCalls, map[string]any{
				"id":   b.ToolID,
				"type": "function",
				"function": map[string]any{
					"name":      b.ToolName,
					"arguments": args,
				},
			})
		}
	}
	msg := map[string]any{"role": "assistant"}
	if len(textParts) > 0 {
		msg["content"] = strings.Join(textParts, "")
	} else {
		msg["content"] = nil
	}
	if len(thinkingParts) > 0 {
		msg["reasoning_content"] = strings.Join(thinkingParts, "")
	}
	if len(toolCalls) > 0 {
		msg["tool_calls"] = toolCalls
	}
	return map[string]any{
		"id":      fallbackID(resp.ID, "chatcmpl"),
		"object":  "chat.completion",
		"created": time.Now().Unix(),
		"model":   resp.Model,
		"choices": []map[string]any{{
			"index":         0,
			"message":       msg,
			"finish_reason": openAIFinishReason(resp.StopReason),
		}},
		"usage": encodeOpenAIChatUsage(resp.Usage),
	}
}

func encodeOpenAIResponsesResponse(resp *CanonicalResponse) map[string]any {
	id := fallbackID(resp.ID, "resp")
	var output []map[string]any
	var textBlocks []map[string]any
	for _, b := range resp.Content {
		switch b.Type {
		case ContentThinking:
			output = append(output, map[string]any{
				"id":      "rs_" + id,
				"type":    "reasoning",
				"summary": []map[string]any{{"type": "summary_text", "text": b.Thinking}},
			})
		case ContentText:
			textBlocks = append(textBlocks, map[string]any{
				"type":        "output_text",
				"text":        b.Text,
				"annotations": []any{},
			})
		case ContentToolUse:
			args := string(b.ToolInput)
			if args == "" {
				args = "{}"
			}
			output = append(output, map[string]any{
				"id":        "fc_" + b.ToolID,
				"type":      "function_call",
				"status":    "completed",
				"call_id":   b.ToolID,
				"name":      b.ToolName,
				"arguments": args,
			})
		}
	}
	if len(textBlocks) > 0 {
		output = append(output, map[string]any{
			"id":      "msg_" + id,
			"type":    "message",
			"status":  "completed",
			"role":    "assistant",
			"content": textBlocks,
		})
	}
	status, incompleteDetails := openAIResponsesStatus(resp.StopReason)
	out := map[string]any{
		"id":         id,
		"object":     "response",
		"created_at": time.Now().Unix(),
		"status":     status,
		"model":      resp.Model,
		"output":     output,
		"usage":      encodeOpenAIResponsesUsage(resp.Usage),
	}
	if incompleteDetails != nil {
		out["incomplete_details"] = incompleteDetails
	}
	return out
}

func openAIResponsesStatus(stop StopReason) (string, map[string]any) {
	switch stop {
	case StopMaxTokens:
		return "incomplete", map[string]any{"reason": "max_output_tokens"}
	case StopContentFilter:
		return "incomplete", map[string]any{"reason": "content_filter"}
	default:
		return "completed", nil
	}
}

func encodeAnthropicResponse(resp *CanonicalResponse) map[string]any {
	content := make([]map[string]any, 0, len(resp.Content))
	for _, b := range resp.Content {
		switch b.Type {
		case ContentThinking:
			blk := map[string]any{"type": "thinking", "thinking": b.Thinking}
			if b.Signature != "" {
				blk["signature"] = b.Signature
			}
			content = append(content, blk)
		case ContentText:
			content = append(content, map[string]any{"type": "text", "text": b.Text})
		case ContentToolUse:
			var inp any
			if err := json.Unmarshal(b.ToolInput, &inp); err != nil || inp == nil {
				inp = map[string]any{}
			}
			content = append(content, map[string]any{
				"type":  "tool_use",
				"id":    b.ToolID,
				"name":  b.ToolName,
				"input": inp,
			})
		}
	}
	return map[string]any{
		"id":            fallbackID(resp.ID, "msg"),
		"type":          "message",
		"role":          "assistant",
		"model":         resp.Model,
		"content":       content,
		"stop_reason":   anthropicStopReason(resp.StopReason),
		"stop_sequence": nil,
		"usage": map[string]any{
			"input_tokens":                resp.Usage.InputTokens,
			"output_tokens":               resp.Usage.OutputTokens + resp.Usage.ReasoningTokens,
			"cache_read_input_tokens":     resp.Usage.CacheReadTokens,
			"cache_creation_input_tokens": resp.Usage.CacheCreationTokens,
		},
	}
}

func encodeGeminiResponse(resp *CanonicalResponse) *genai.GenerateContentResponse {
	parts := make([]*genai.Part, 0, len(resp.Content))
	for _, b := range resp.Content {
		switch b.Type {
		case ContentThinking:
			parts = append(parts, &genai.Part{Text: b.Thinking, Thought: true, ThoughtSignature: b.ThoughtSignature})
		case ContentText:
			parts = append(parts, &genai.Part{Text: b.Text})
		case ContentToolUse:
			var args map[string]any
			_ = json.Unmarshal(b.ToolInput, &args)
			if args == nil {
				args = map[string]any{}
			}
			parts = append(parts, &genai.Part{
				FunctionCall:     &genai.FunctionCall{ID: b.ToolID, Name: b.ToolName, Args: args},
				ThoughtSignature: b.ThoughtSignature,
			})
		}
	}
	return &genai.GenerateContentResponse{
		ModelVersion: resp.Model,
		Candidates: []*genai.Candidate{{
			Index:        0,
			Content:      &genai.Content{Role: "model", Parts: parts},
			FinishReason: geminiFinishReason(resp.StopReason),
		}},
		UsageMetadata: &genai.GenerateContentResponseUsageMetadata{
			PromptTokenCount:        int32(resp.Usage.InputTokens + resp.Usage.CacheReadTokens + resp.Usage.CacheCreationTokens),
			CandidatesTokenCount:    int32(resp.Usage.OutputTokens),
			CachedContentTokenCount: int32(resp.Usage.CacheReadTokens),
			ThoughtsTokenCount:      int32(resp.Usage.ReasoningTokens),
			TotalTokenCount:         int32(resp.Usage.Total()),
		},
	}
}

// --- Streaming SSE Encoders (HTTP/1.1 + HTTP/2 h2c safe) ---

// StreamEncoder encodes Canonical StreamEvents to an HTTP SSE ResponseWriter.
type StreamEncoder struct {
	w        http.ResponseWriter
	rc       *http.ResponseController
	protocol string
	respID   string
	model    string

	started                  bool
	finished                 bool
	seq                      int64
	hasOpenedBlock           bool
	activeBlockOpen          bool
	activeBlockIndex         int
	activeUpstreamBlockIndex int
	activeBlockType          ContentType
	lastUsage                usage.TokenUsage
	lastStopReason           StopReason

	// For OpenAI Responses completion item tracking and Gemini tool flushing.
	accumText        strings.Builder
	toolCalls        map[int]*accumToolCall
	toolOrder        []int
	textItemID       string
	textOutputIndex  int
	nextOutputIndex  int
	chatToolSlot     map[int]int
	nextChatToolSlot int
}

type accumToolCall struct {
	id               string
	name             string
	outputIndex      int
	thoughtSignature []byte
	emitted          bool
	args             strings.Builder
}

// NewStreamEncoder builds an SSE encoder for the given ingress protocol.
func NewStreamEncoder(w http.ResponseWriter, protocol, model string) *StreamEncoder {
	return &StreamEncoder{
		w:               w,
		rc:              http.NewResponseController(w),
		protocol:        protocol,
		respID:          fallbackID("", prefixForProtocol(protocol)),
		model:           model,
		toolCalls:       map[int]*accumToolCall{},
		chatToolSlot:    map[int]int{},
		textOutputIndex: -1,
	}
}

func (e *StreamEncoder) ensureHeaders() {
	if e.started {
		return
	}
	e.started = true
	// Deliberately omit HTTP/1.1-only "Connection: keep-alive" so h2c works cleanly.
	e.w.Header().Set("Content-Type", "text/event-stream")
	e.w.Header().Set("Cache-Control", "no-cache")
	e.w.WriteHeader(http.StatusOK)
	_ = e.rc.Flush()
}

func (e *StreamEncoder) writeSSE(eventName string, payload any) error {
	e.ensureHeaders()
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if eventName != "" {
		if _, err := fmt.Fprintf(e.w, "event: %s\ndata: %s\n\n", eventName, data); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(e.w, "data: %s\n\n", data); err != nil {
			return err
		}
	}
	_ = e.rc.Flush()
	return nil
}

// WriteEvent writes one normalized StreamEvent in the ingress protocol's SSE syntax.
func (e *StreamEncoder) WriteEvent(ev StreamEvent) error {
	if ev.ResponseID != "" {
		e.respID = ev.ResponseID
	}
	if ev.Model != "" {
		e.model = ev.Model
	}
	if ev.Usage != nil {
		mergeUsage(&e.lastUsage, *ev.Usage)
	}
	if ev.StopReason != "" {
		e.lastStopReason = ev.StopReason
	}

	switch e.protocol {
	case api.GatewayProtocolAnthropic:
		return e.writeAnthropicEvent(ev)
	case api.GatewayProtocolOpenAIResponses:
		return e.writeOpenAIResponsesEvent(ev)
	case api.GatewayProtocolGemini:
		return e.writeGeminiEvent(ev)
	default:
		return e.writeOpenAIChatEvent(ev)
	}
}

// Finish emits any terminal SSE frame required by the ingress dialect.
func (e *StreamEncoder) Finish() error {
	if e.finished {
		return nil
	}
	e.finished = true
	if !e.started {
		e.ensureHeaders()
	}
	switch e.protocol {
	case api.GatewayProtocolAnthropic:
		if e.activeBlockOpen {
			_ = e.writeSSE("content_block_stop", map[string]any{"type": "content_block_stop", "index": e.activeBlockIndex})
			e.activeBlockOpen = false
		}
		_ = e.writeSSE("message_delta", map[string]any{
			"type": "message_delta",
			"delta": map[string]any{
				"stop_reason":   anthropicStopReason(e.lastStopReason),
				"stop_sequence": nil,
			},
			"usage": map[string]any{
				"output_tokens":               e.lastUsage.OutputTokens + e.lastUsage.ReasoningTokens,
				"input_tokens":                e.lastUsage.InputTokens,
				"cache_read_input_tokens":     e.lastUsage.CacheReadTokens,
				"cache_creation_input_tokens": e.lastUsage.CacheCreationTokens,
			},
		})
		return e.writeSSE("message_stop", map[string]any{"type": "message_stop"})
	case api.GatewayProtocolOpenAIResponses:
		return e.finishOpenAIResponses()
	case api.GatewayProtocolGemini:
		// Flush any accumulated tool calls whose upstream never emitted EventBlockStop
		// (for example OpenAI Chat or Mesh inference:// streams).
		var pendingParts []*genai.Part
		for _, idx := range e.toolOrder {
			tc := e.toolCalls[idx]
			if tc == nil || tc.emitted {
				continue
			}
			tc.emitted = true
			var args map[string]any
			_ = json.Unmarshal([]byte(tc.args.String()), &args)
			if args == nil {
				args = map[string]any{}
			}
			part := &genai.Part{
				FunctionCall:     &genai.FunctionCall{ID: tc.id, Name: tc.name, Args: args},
				ThoughtSignature: tc.thoughtSignature,
			}
			pendingParts = append(pendingParts, part)
		}
		if len(pendingParts) > 0 {
			if err := e.writeSSE("", &genai.GenerateContentResponse{
				ModelVersion: e.model,
				Candidates: []*genai.Candidate{{
					Index:   0,
					Content: &genai.Content{Role: "model", Parts: pendingParts},
				}},
			}); err != nil {
				return err
			}
		}
		return e.writeSSE("", &genai.GenerateContentResponse{
			ModelVersion: e.model,
			Candidates: []*genai.Candidate{{
				Index:        0,
				FinishReason: geminiFinishReason(e.lastStopReason),
			}},
			UsageMetadata: &genai.GenerateContentResponseUsageMetadata{
				PromptTokenCount:        int32(e.lastUsage.InputTokens + e.lastUsage.CacheReadTokens + e.lastUsage.CacheCreationTokens),
				CandidatesTokenCount:    int32(e.lastUsage.OutputTokens),
				CachedContentTokenCount: int32(e.lastUsage.CacheReadTokens),
				ThoughtsTokenCount:      int32(e.lastUsage.ReasoningTokens),
				TotalTokenCount:         int32(e.lastUsage.Total()),
			},
		})
	default: // openai-chat
		_ = e.writeSSE("", map[string]any{
			"id":      e.respID,
			"object":  "chat.completion.chunk",
			"created": time.Now().Unix(),
			"model":   e.model,
			"choices": []map[string]any{{
				"index":         0,
				"delta":         map[string]any{},
				"finish_reason": openAIFinishReason(e.lastStopReason),
			}},
			"usage": encodeOpenAIChatUsage(e.lastUsage),
		})
		_, err := fmt.Fprint(e.w, "data: [DONE]\n\n")
		_ = e.rc.Flush()
		return err
	}
}

// ResponseID returns the response ID used in emitted frames.
func (e *StreamEncoder) ResponseID() string { return e.respID }

// FinalUsage returns the accumulated TokenUsage seen across the stream.
func (e *StreamEncoder) FinalUsage() usage.TokenUsage { return e.lastUsage }

// WriteStreamError writes a protocol-native SSE error event after headers have
// been committed so mid-stream upstream failures are never disguised as clean completions.
func (e *StreamEncoder) WriteStreamError(ce *CanonicalError) error {
	if ce == nil {
		return nil
	}
	e.finished = true
	return e.WriteEvent(StreamEvent{Type: EventError, Err: ce})
}

// AssistantContent reconstructs the assistant message content (text + tool calls)
// accumulated during streaming for stateful OpenAI Responses previous_response_id caching.
func (e *StreamEncoder) AssistantContent() []ContentBlock {
	var blocks []ContentBlock
	if txt := e.accumText.String(); txt != "" {
		blocks = append(blocks, ContentBlock{Type: ContentText, Text: txt})
	}
	for _, idx := range e.toolOrder {
		tc := e.toolCalls[idx]
		if tc == nil {
			continue
		}
		rawArgs := json.RawMessage(tc.args.String())
		if len(rawArgs) == 0 || !json.Valid(rawArgs) {
			rawArgs = json.RawMessage(`{}`)
		}
		blocks = append(blocks, ContentBlock{
			Type:             ContentToolUse,
			ToolID:           tc.id,
			ToolName:         tc.name,
			ToolInput:        rawArgs,
			ThoughtSignature: tc.thoughtSignature,
		})
	}
	return blocks
}

func (e *StreamEncoder) openAIChatToolIndex(blockIndex int) int {
	if slot, ok := e.chatToolSlot[blockIndex]; ok {
		return slot
	}
	slot := e.nextChatToolSlot
	e.nextChatToolSlot++
	e.chatToolSlot[blockIndex] = slot
	return slot
}

func (e *StreamEncoder) writeOpenAIChatEvent(ev StreamEvent) error {
	switch ev.Type {
	case EventMessageStart:
		return e.writeSSE("", map[string]any{
			"id":      e.respID,
			"object":  "chat.completion.chunk",
			"created": time.Now().Unix(),
			"model":   e.model,
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant"}}},
		})
	case EventBlockStart:
		if ev.BlockType == ContentToolUse {
			slot := e.openAIChatToolIndex(ev.BlockIndex)
			return e.writeSSE("", map[string]any{
				"id":      e.respID,
				"object":  "chat.completion.chunk",
				"created": time.Now().Unix(),
				"model":   e.model,
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"tool_calls": []map[string]any{{
							"index": slot,
							"id":    ev.ToolID,
							"type":  "function",
							"function": map[string]any{
								"name":      ev.ToolName,
								"arguments": "",
							},
						}},
					},
				}},
			})
		}
	case EventDelta:
		delta := map[string]any{}
		if ev.TextDelta != "" {
			delta["content"] = ev.TextDelta
		}
		if ev.ThinkingDelta != "" {
			delta["reasoning_content"] = ev.ThinkingDelta
		}
		if ev.ToolArgDelta != "" {
			slot := e.openAIChatToolIndex(ev.BlockIndex)
			delta["tool_calls"] = []map[string]any{{
				"index":    slot,
				"function": map[string]any{"arguments": ev.ToolArgDelta},
			}}
		}
		if len(delta) == 0 {
			return nil
		}
		return e.writeSSE("", map[string]any{
			"id":      e.respID,
			"object":  "chat.completion.chunk",
			"created": time.Now().Unix(),
			"model":   e.model,
			"choices": []map[string]any{{"index": 0, "delta": delta}},
		})
	case EventError:
		if ev.Err != nil {
			return e.writeSSE("", map[string]any{"error": map[string]any{"message": ev.Err.Message, "code": ev.Err.Code}})
		}
	}
	return nil
}

func (e *StreamEncoder) writeAnthropicEvent(ev StreamEvent) error {
	switch ev.Type {
	case EventMessageStart:
		return e.writeSSE("message_start", map[string]any{
			"type": "message_start",
			"message": map[string]any{
				"id":      e.respID,
				"type":    "message",
				"role":    "assistant",
				"model":   e.model,
				"content": []any{},
				"usage": map[string]any{
					"input_tokens":                e.lastUsage.InputTokens,
					"output_tokens":               0,
					"cache_read_input_tokens":     e.lastUsage.CacheReadTokens,
					"cache_creation_input_tokens": e.lastUsage.CacheCreationTokens,
				},
			},
		})
	case EventBlockStart:
		if !e.started {
			_ = e.writeAnthropicEvent(StreamEvent{Type: EventMessageStart})
		}
		if e.activeBlockOpen {
			_ = e.writeSSE("content_block_stop", map[string]any{"type": "content_block_stop", "index": e.activeBlockIndex})
		}
		idx := ev.BlockIndex
		if e.hasOpenedBlock && idx <= e.activeBlockIndex {
			idx = e.activeBlockIndex + 1
		}
		e.hasOpenedBlock = true
		e.activeBlockOpen = true
		e.activeBlockIndex = idx
		e.activeUpstreamBlockIndex = ev.BlockIndex
		e.activeBlockType = ev.BlockType
		var cb map[string]any
		switch ev.BlockType {
		case ContentThinking:
			cb = map[string]any{"type": "thinking", "thinking": ""}
		case ContentToolUse:
			cb = map[string]any{"type": "tool_use", "id": ev.ToolID, "name": ev.ToolName, "input": map[string]any{}}
		default:
			cb = map[string]any{"type": "text", "text": ""}
		}
		return e.writeSSE("content_block_start", map[string]any{
			"type":          "content_block_start",
			"index":         idx,
			"content_block": cb,
		})
	case EventDelta:
		if !e.started {
			_ = e.writeAnthropicEvent(StreamEvent{Type: EventMessageStart})
		}
		wantType := ContentText
		if ev.ThinkingDelta != "" || ev.SignatureDelta != "" {
			wantType = ContentThinking
		} else if ev.ToolArgDelta != "" {
			wantType = ContentToolUse
		}
		if !e.activeBlockOpen || e.activeBlockType != wantType || (ev.BlockIndex != e.activeUpstreamBlockIndex && wantType == ContentToolUse) {
			_ = e.writeAnthropicEvent(StreamEvent{Type: EventBlockStart, BlockIndex: ev.BlockIndex, BlockType: wantType, ToolID: ev.ToolID, ToolName: ev.ToolName})
		}
		switch wantType {
		case ContentThinking:
			if ev.SignatureDelta != "" {
				return e.writeSSE("content_block_delta", map[string]any{
					"type":  "content_block_delta",
					"index": e.activeBlockIndex,
					"delta": map[string]any{"type": "signature_delta", "signature": ev.SignatureDelta},
				})
			}
			return e.writeSSE("content_block_delta", map[string]any{
				"type":  "content_block_delta",
				"index": e.activeBlockIndex,
				"delta": map[string]any{"type": "thinking_delta", "thinking": ev.ThinkingDelta},
			})
		case ContentToolUse:
			return e.writeSSE("content_block_delta", map[string]any{
				"type":  "content_block_delta",
				"index": e.activeBlockIndex,
				"delta": map[string]any{"type": "input_json_delta", "partial_json": ev.ToolArgDelta},
			})
		default:
			if ev.TextDelta == "" {
				return nil
			}
			return e.writeSSE("content_block_delta", map[string]any{
				"type":  "content_block_delta",
				"index": e.activeBlockIndex,
				"delta": map[string]any{"type": "text_delta", "text": ev.TextDelta},
			})
		}
	case EventBlockStop:
		if e.activeBlockOpen {
			e.activeBlockOpen = false
			return e.writeSSE("content_block_stop", map[string]any{"type": "content_block_stop", "index": e.activeBlockIndex})
		}
	case EventError:
		if ev.Err != nil {
			return e.writeSSE("error", map[string]any{
				"type":  "error",
				"error": map[string]any{"type": anthropicErrorType(ev.Err.StatusCode, ev.Err.Code), "message": ev.Err.Message},
			})
		}
	}
	return nil
}

func (e *StreamEncoder) writeOpenAIResponsesEvent(ev StreamEvent) error {
	nextSeq := func() int64 {
		v := e.seq
		e.seq++
		return v
	}
	switch ev.Type {
	case EventMessageStart:
		return e.writeSSE("response.created", map[string]any{
			"type":            "response.created",
			"sequence_number": nextSeq(),
			"response": map[string]any{
				"id":         e.respID,
				"object":     "response",
				"created_at": time.Now().Unix(),
				"status":     "in_progress",
				"model":      e.model,
				"output":     []any{},
			},
		})
	case EventBlockStart:
		if !e.started {
			_ = e.writeOpenAIResponsesEvent(StreamEvent{Type: EventMessageStart})
		}
		if ev.BlockType == ContentToolUse {
			tc, exists := e.toolCalls[ev.BlockIndex]
			if !exists {
				outIdx := e.nextOutputIndex
				e.nextOutputIndex++
				tc = &accumToolCall{id: fallbackID(ev.ToolID, "call"), name: ev.ToolName, outputIndex: outIdx, thoughtSignature: ev.ThoughtSignature}
				e.toolCalls[ev.BlockIndex] = tc
				e.toolOrder = append(e.toolOrder, ev.BlockIndex)
			}
			return e.writeSSE("response.output_item.added", map[string]any{
				"type":            "response.output_item.added",
				"sequence_number": nextSeq(),
				"output_index":    tc.outputIndex,
				"item": map[string]any{
					"id":        "fc_" + tc.id,
					"type":      "function_call",
					"status":    "in_progress",
					"call_id":   tc.id,
					"name":      tc.name,
					"arguments": "",
				},
			})
		}
	case EventDelta:
		if !e.started {
			_ = e.writeOpenAIResponsesEvent(StreamEvent{Type: EventMessageStart})
		}
		if ev.ThinkingDelta != "" {
			return e.writeSSE("response.reasoning_summary_text.delta", map[string]any{
				"type":            "response.reasoning_summary_text.delta",
				"sequence_number": nextSeq(),
				"output_index":    0,
				"summary_index":   0,
				"delta":           ev.ThinkingDelta,
			})
		}
		if ev.ToolArgDelta != "" {
			tc, ok := e.toolCalls[ev.BlockIndex]
			if !ok {
				outIdx := e.nextOutputIndex
				e.nextOutputIndex++
				tc = &accumToolCall{id: fallbackID(ev.ToolID, "call"), name: ev.ToolName, outputIndex: outIdx, thoughtSignature: ev.ThoughtSignature}
				e.toolCalls[ev.BlockIndex] = tc
				e.toolOrder = append(e.toolOrder, ev.BlockIndex)
			}
			tc.args.WriteString(ev.ToolArgDelta)
			return e.writeSSE("response.function_call_arguments.delta", map[string]any{
				"type":            "response.function_call_arguments.delta",
				"sequence_number": nextSeq(),
				"item_id":         "fc_" + tc.id,
				"output_index":    tc.outputIndex,
				"delta":           ev.ToolArgDelta,
			})
		}
		if ev.TextDelta != "" {
			if e.textItemID == "" {
				e.textItemID = "msg_" + e.respID
				e.textOutputIndex = e.nextOutputIndex
				e.nextOutputIndex++
				_ = e.writeSSE("response.output_item.added", map[string]any{
					"type":            "response.output_item.added",
					"sequence_number": nextSeq(),
					"output_index":    e.textOutputIndex,
					"item": map[string]any{
						"id":      e.textItemID,
						"type":    "message",
						"status":  "in_progress",
						"role":    "assistant",
						"content": []any{},
					},
				})
				_ = e.writeSSE("response.content_part.added", map[string]any{
					"type":            "response.content_part.added",
					"sequence_number": nextSeq(),
					"item_id":         e.textItemID,
					"output_index":    e.textOutputIndex,
					"content_index":   0,
					"part":            map[string]any{"type": "output_text", "text": "", "annotations": []any{}},
				})
			}
			e.accumText.WriteString(ev.TextDelta)
			return e.writeSSE("response.output_text.delta", map[string]any{
				"type":            "response.output_text.delta",
				"sequence_number": nextSeq(),
				"item_id":         e.textItemID,
				"output_index":    e.textOutputIndex,
				"content_index":   0,
				"delta":           ev.TextDelta,
			})
		}
	case EventError:
		if ev.Err != nil {
			return e.writeSSE("error", map[string]any{
				"type":            "error",
				"sequence_number": nextSeq(),
				"code":            ev.Err.Code,
				"message":         ev.Err.Message,
			})
		}
	}
	return nil
}

func (e *StreamEncoder) finishOpenAIResponses() error {
	var output []map[string]any
	if txt := e.accumText.String(); txt != "" {
		itemID := fallbackID(e.textItemID, "msg")
		outIdx := e.textOutputIndex
		if outIdx < 0 {
			outIdx = 0
		}
		_ = e.writeSSE("response.output_text.done", map[string]any{
			"type":            "response.output_text.done",
			"sequence_number": e.seq,
			"item_id":         itemID,
			"output_index":    outIdx,
			"content_index":   0,
			"text":            txt,
		})
		e.seq++
		part := map[string]any{"type": "output_text", "text": txt, "annotations": []any{}}
		_ = e.writeSSE("response.content_part.done", map[string]any{
			"type":            "response.content_part.done",
			"sequence_number": e.seq,
			"item_id":         itemID,
			"output_index":    outIdx,
			"content_index":   0,
			"part":            part,
		})
		e.seq++
		msgItem := map[string]any{
			"id":      itemID,
			"type":    "message",
			"status":  "completed",
			"role":    "assistant",
			"content": []map[string]any{part},
		}
		_ = e.writeSSE("response.output_item.done", map[string]any{
			"type":            "response.output_item.done",
			"sequence_number": e.seq,
			"output_index":    outIdx,
			"item":            msgItem,
		})
		e.seq++
		output = append(output, msgItem)
	}
	for _, idx := range e.toolOrder {
		tc := e.toolCalls[idx]
		args := tc.args.String()
		if args == "" {
			args = "{}"
		}
		_ = e.writeSSE("response.function_call_arguments.done", map[string]any{
			"type":            "response.function_call_arguments.done",
			"sequence_number": e.seq,
			"item_id":         "fc_" + tc.id,
			"output_index":    tc.outputIndex,
			"arguments":       args,
		})
		e.seq++
		item := map[string]any{
			"id":        "fc_" + tc.id,
			"type":      "function_call",
			"status":    "completed",
			"call_id":   tc.id,
			"name":      tc.name,
			"arguments": args,
		}
		_ = e.writeSSE("response.output_item.done", map[string]any{
			"type":            "response.output_item.done",
			"sequence_number": e.seq,
			"output_index":    tc.outputIndex,
			"item":            item,
		})
		e.seq++
		output = append(output, item)
	}
	status, incompleteDetails := openAIResponsesStatus(e.lastStopReason)
	eventName := "response.completed"
	if status == "incomplete" {
		eventName = "response.incomplete"
	}
	respObj := map[string]any{
		"id":         e.respID,
		"object":     "response",
		"created_at": time.Now().Unix(),
		"status":     status,
		"model":      e.model,
		"output":     output,
		"usage":      encodeOpenAIResponsesUsage(e.lastUsage),
	}
	if incompleteDetails != nil {
		respObj["incomplete_details"] = incompleteDetails
	}
	return e.writeSSE(eventName, map[string]any{
		"type":            eventName,
		"sequence_number": e.seq,
		"response":        respObj,
	})
}

func (e *StreamEncoder) writeGeminiEvent(ev StreamEvent) error {
	switch ev.Type {
	case EventDelta:
		var parts []*genai.Part
		if ev.ThinkingDelta != "" {
			parts = append(parts, &genai.Part{Text: ev.ThinkingDelta, Thought: true, ThoughtSignature: ev.ThoughtSignature})
		}
		if ev.TextDelta != "" {
			parts = append(parts, &genai.Part{Text: ev.TextDelta})
		}
		if ev.ToolArgDelta != "" {
			tc, ok := e.toolCalls[ev.BlockIndex]
			if !ok {
				tc = &accumToolCall{id: ev.ToolID, name: ev.ToolName, thoughtSignature: ev.ThoughtSignature}
				e.toolCalls[ev.BlockIndex] = tc
				e.toolOrder = append(e.toolOrder, ev.BlockIndex)
			}
			if len(ev.ThoughtSignature) > 0 {
				tc.thoughtSignature = ev.ThoughtSignature
			}
			tc.args.WriteString(ev.ToolArgDelta)
		}
		if len(parts) == 0 {
			return nil
		}
		return e.writeSSE("", &genai.GenerateContentResponse{
			ModelVersion: e.model,
			Candidates: []*genai.Candidate{{
				Index:   0,
				Content: &genai.Content{Role: "model", Parts: parts},
			}},
		})
	case EventBlockStart:
		if ev.BlockType == ContentToolUse {
			if _, exists := e.toolCalls[ev.BlockIndex]; !exists {
				e.toolCalls[ev.BlockIndex] = &accumToolCall{id: ev.ToolID, name: ev.ToolName, thoughtSignature: ev.ThoughtSignature}
				e.toolOrder = append(e.toolOrder, ev.BlockIndex)
			}
		}
	case EventBlockStop:
		if tc, ok := e.toolCalls[ev.BlockIndex]; ok && !tc.emitted {
			tc.emitted = true
			var args map[string]any
			_ = json.Unmarshal([]byte(tc.args.String()), &args)
			if args == nil {
				args = map[string]any{}
			}
			return e.writeSSE("", &genai.GenerateContentResponse{
				ModelVersion: e.model,
				Candidates: []*genai.Candidate{{
					Index: 0,
					Content: &genai.Content{
						Role: "model",
						Parts: []*genai.Part{{
							FunctionCall:     &genai.FunctionCall{ID: tc.id, Name: tc.name, Args: args},
							ThoughtSignature: tc.thoughtSignature,
						}},
					},
				}},
			})
		}
	case EventError:
		if ev.Err != nil {
			return e.writeSSE("", map[string]any{
				"error": map[string]any{
					"code":    ev.Err.StatusCode,
					"message": ev.Err.Message,
					"status":  geminiErrorStatus(ev.Err.StatusCode),
				},
			})
		}
	}
	return nil
}

// --- helpers ---

func encodeOpenAIChatUsage(u usage.TokenUsage) map[string]any {
	// InputTokens excludes every cached category (see the Anthropic reader),
	// so the prompt total OpenAI reports as prompt_tokens must add both cache
	// reads and cache writes back.
	prompt := u.InputTokens + u.CacheReadTokens + u.CacheCreationTokens
	completion := u.OutputTokens + u.ReasoningTokens
	return map[string]any{
		"prompt_tokens":     prompt,
		"completion_tokens": completion,
		"total_tokens":      prompt + completion,
		"prompt_tokens_details": map[string]any{
			"cached_tokens": u.CacheReadTokens,
		},
		"completion_tokens_details": map[string]any{
			"reasoning_tokens": u.ReasoningTokens,
		},
	}
}

func encodeOpenAIResponsesUsage(u usage.TokenUsage) map[string]any {
	in := u.InputTokens + u.CacheReadTokens + u.CacheCreationTokens
	out := u.OutputTokens + u.ReasoningTokens
	return map[string]any{
		"input_tokens":  in,
		"output_tokens": out,
		"total_tokens":  in + out,
		"input_tokens_details": map[string]any{
			"cached_tokens": u.CacheReadTokens,
		},
		"output_tokens_details": map[string]any{
			"reasoning_tokens": u.ReasoningTokens,
		},
	}
}

func openAIFinishReason(r StopReason) string {
	switch r {
	case StopMaxTokens:
		return "length"
	case StopToolUse:
		return "tool_calls"
	case StopContentFilter:
		return "content_filter"
	default:
		return "stop"
	}
}

func anthropicStopReason(r StopReason) string {
	switch r {
	case StopMaxTokens:
		return "max_tokens"
	case StopToolUse:
		return "tool_use"
	case StopContentFilter:
		// "refusal" is the Anthropic Messages value for a policy stop, so an
		// Anthropic-protocol client sees a filtered upstream answer as one
		// instead of as a completed turn.
		return "refusal"
	default:
		return "end_turn"
	}
}

func geminiFinishReason(r StopReason) genai.FinishReason {
	switch r {
	case StopMaxTokens:
		return genai.FinishReasonMaxTokens
	case StopContentFilter:
		return genai.FinishReasonSafety
	default:
		return genai.FinishReasonStop
	}
}

func prefixForProtocol(p string) string {
	switch p {
	case api.GatewayProtocolAnthropic:
		return "msg"
	case api.GatewayProtocolOpenAIResponses:
		return "resp"
	case api.GatewayProtocolGemini:
		return "gem"
	default:
		return "chatcmpl"
	}
}

func fallbackID(id, prefix string) string {
	if id != "" {
		return id
	}
	return fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano())
}

func mergeUsage(dst *usage.TokenUsage, src usage.TokenUsage) {
	if src.InputTokens > 0 {
		dst.InputTokens = src.InputTokens
	}
	if src.OutputTokens > 0 {
		dst.OutputTokens = src.OutputTokens
	}
	if src.CacheReadTokens > 0 {
		dst.CacheReadTokens = src.CacheReadTokens
	}
	if src.CacheCreationTokens > 0 {
		dst.CacheCreationTokens = src.CacheCreationTokens
	}
	if src.ReasoningTokens > 0 {
		dst.ReasoningTokens = src.ReasoningTokens
	}
}
