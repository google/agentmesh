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

package usage

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"sync"

	"github.com/google/agentmesh/api"
)

const maxTapBufferBytes = 4 << 20 // 4 MiB cap for non-SSE JSON body sniffing

// StreamTap wraps an HTTP response body with zero extra goroutines and zero
// io.Pipe blocking. It scans SSE lines incrementally inside Read() (or buffers
// up to maxTapBufferBytes for plain JSON) and invokes onFirstToken on the first
// generated token delta and onDone exactly once on EOF or Close.
type StreamTap struct {
	body         io.ReadCloser
	protocol     string
	isSSE        bool
	onFirstToken func()
	onDone       func(model string, u TokenUsage)

	firstOnce sync.Once
	doneOnce  sync.Once

	mu      sync.Mutex
	buf     bytes.Buffer
	sseData strings.Builder
	model   string
	usage   TokenUsage
	over    bool
}

// NewStreamTap creates an inline usage-extracting ReadCloser around body.
func NewStreamTap(body io.ReadCloser, protocol string, isSSE bool, onFirstToken func(), onDone func(model string, u TokenUsage)) *StreamTap {
	return &StreamTap{
		body:         body,
		protocol:     protocol,
		isSSE:        isSSE,
		onFirstToken: onFirstToken,
		onDone:       onDone,
	}
}

func (t *StreamTap) Read(p []byte) (int, error) {
	if t == nil || t.body == nil {
		return 0, io.EOF
	}
	n, err := t.body.Read(p)
	if n > 0 {
		t.consume(p[:n])
	}
	if err != nil {
		t.finish()
	}
	return n, err
}

func (t *StreamTap) Close() error {
	if t == nil {
		return nil
	}
	var err error
	if t.body != nil {
		err = t.body.Close()
	}
	t.finish()
	return err
}

func (t *StreamTap) markFirstToken() {
	if t.onFirstToken != nil {
		t.firstOnce.Do(t.onFirstToken)
	}
}

func (t *StreamTap) consume(chunk []byte) {
	var firstToken bool
	t.mu.Lock()
	if !t.isSSE {
		if !t.over {
			if t.buf.Len()+len(chunk) > maxTapBufferBytes {
				t.over = true
				t.buf = bytes.Buffer{}
			} else {
				_, _ = t.buf.Write(chunk)
			}
		}
		t.mu.Unlock()
		return
	}

	_, _ = t.buf.Write(chunk)
	for {
		data := t.buf.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			// Guard against an unbounded single line without newlines.
			if t.buf.Len() > maxTapBufferBytes {
				t.buf = bytes.Buffer{}
				t.sseData.Reset()
				t.over = true
			}
			break
		}
		line := string(bytes.TrimRight(data[:idx], "\r"))
		t.buf.Next(idx + 1)
		if t.consumeSSELineLocked(line) {
			firstToken = true
		}
	}
	t.mu.Unlock()
	if firstToken {
		t.markFirstToken()
	}
}

func (t *StreamTap) finish() {
	t.doneOnce.Do(func() {
		var (
			firstToken bool
			overCap    bool
			model      string
			u          TokenUsage
		)
		t.mu.Lock()
		if t.isSSE {
			if t.buf.Len() > 0 {
				if t.consumeSSELineLocked(string(bytes.TrimRight(t.buf.Bytes(), "\r\n"))) {
					firstToken = true
				}
				t.buf = bytes.Buffer{}
			}
			if t.flushSSEEventLocked() {
				firstToken = true
			}
		} else if !t.over && t.buf.Len() > 0 {
			m, parsed := ExtractJSONUsage(t.protocol, t.buf.Bytes())
			if m != "" {
				t.model = m
			}
			t.usage = parsed
			if parsed.OutputTokens > 0 || parsed.ReasoningTokens > 0 {
				firstToken = true
			}
			t.buf = bytes.Buffer{}
		}
		model = t.model
		u = t.usage
		// The cap discarded bytes and nothing was recovered from what was
		// left, so this request is about to be recorded with zero tokens.
		// Say so, otherwise a gap in the metering cannot be told apart from a
		// response that genuinely reported nothing. An SSE stream that
		// overflowed on one event but still parsed usage from a later one
		// lost nothing worth reporting, hence the second condition.
		overCap = t.over && u == (TokenUsage{})
		t.mu.Unlock()

		if overCap {
			gatewayUsageUnparsedTotal.WithLabelValues(t.protocol, "body_over_cap").Inc()
			logger.Warnw("[Usage] response body outgrew the usage sniffing cap; recording zero tokens",
				"protocol", t.protocol, "cap_bytes", maxTapBufferBytes)
		}
		if firstToken {
			t.markFirstToken()
		}
		if t.onDone != nil {
			t.onDone(model, u)
		}
	})
}

// consumeSSELineLocked buffers multi-line SSE data: lines and dispatches on
// blank event boundaries or immediately when a single data: line is complete JSON.
func (t *StreamTap) consumeSSELineLocked(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return t.flushSSEEventLocked()
	}
	if !strings.HasPrefix(trimmed, "data:") {
		return false
	}
	payload := strings.TrimSpace(strings.TrimPrefix(trimmed, "data:"))
	if payload == "" || payload == "[DONE]" {
		return false
	}
	if t.sseData.Len()+len(payload)+1 > maxTapBufferBytes {
		t.sseData.Reset()
		t.over = true
		return false
	}
	wasEmpty := t.sseData.Len() == 0
	if !wasEmpty {
		t.sseData.WriteByte('\n')
	}
	t.sseData.WriteString(payload)
	// Fast path: most LLM SSE events carry a complete JSON object on one data: line.
	// Multi-line data: events wait for the blank line to avoid O(n^2) re-validation.
	if wasEmpty && json.Valid([]byte(t.sseData.String())) {
		return t.flushSSEEventLocked()
	}
	return false
}

func (t *StreamTap) flushSSEEventLocked() bool {
	if t.sseData.Len() == 0 {
		return false
	}
	payload := strings.TrimSpace(t.sseData.String())
	t.sseData.Reset()
	if payload == "" || payload == "[DONE]" {
		return false
	}
	raw := []byte(payload)
	if !json.Valid(raw) {
		return false
	}
	switch t.protocol {
	case api.GatewayProtocolAnthropic:
		return t.processAnthropicEventLocked(raw)
	case api.GatewayProtocolOpenAIResponses:
		return t.processOpenAIResponsesEventLocked(raw)
	case api.GatewayProtocolGemini:
		return t.processGeminiEventLocked(raw)
	default: // openai-chat
		return t.processOpenAIChatEventLocked(raw)
	}
}

type openAIChatUsageJSON struct {
	PromptTokens        int64 `json:"prompt_tokens"`
	CompletionTokens    int64 `json:"completion_tokens"`
	PromptTokensDetails *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	CompletionTokensDetails *struct {
		ReasoningTokens int64 `json:"reasoning_tokens"`
	} `json:"completion_tokens_details"`
}

type openAIChatEventJSON struct {
	Model   string `json:"model"`
	Choices []struct {
		Text  string `json:"text"`
		Delta struct {
			Content          string            `json:"content"`
			ReasoningContent string            `json:"reasoning_content"`
			ToolCalls        []json.RawMessage `json:"tool_calls"`
		} `json:"delta"`
	} `json:"choices"`
	Usage *openAIChatUsageJSON `json:"usage"`
}

func (t *StreamTap) processOpenAIChatEventLocked(raw []byte) bool {
	var ev openAIChatEventJSON
	if err := json.Unmarshal(raw, &ev); err != nil {
		return false
	}
	if ev.Model != "" {
		t.model = ev.Model
	}
	firstToken := false
	if len(ev.Choices) > 0 {
		c := ev.Choices[0]
		if c.Delta.Content != "" || c.Delta.ReasoningContent != "" || len(c.Delta.ToolCalls) > 0 || c.Text != "" {
			firstToken = true
		}
	}
	if ev.Usage != nil {
		applyOpenAIChatUsage(ev.Usage, &t.usage)
	}
	return firstToken
}

type openAIResponsesUsageJSON struct {
	InputTokens        int64 `json:"input_tokens"`
	OutputTokens       int64 `json:"output_tokens"`
	InputTokensDetails *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"input_tokens_details"`
	OutputTokensDetails *struct {
		ReasoningTokens int64 `json:"reasoning_tokens"`
	} `json:"output_tokens_details"`
}

type openAIResponsesEventJSON struct {
	Type     string `json:"type"`
	Response *struct {
		Model string                    `json:"model"`
		Usage *openAIResponsesUsageJSON `json:"usage"`
	} `json:"response"`
}

func (t *StreamTap) processOpenAIResponsesEventLocked(raw []byte) bool {
	var ev openAIResponsesEventJSON
	if err := json.Unmarshal(raw, &ev); err != nil {
		return false
	}
	switch ev.Type {
	case "response.created", "response.in_progress":
		if ev.Response != nil && ev.Response.Model != "" {
			t.model = ev.Response.Model
		}
	case "response.output_text.delta", "response.reasoning_summary_text.delta",
		"response.function_call_arguments.delta", "response.output_item.added":
		return true
	case "response.completed", "response.incomplete", "response.failed":
		if ev.Response != nil {
			if ev.Response.Model != "" {
				t.model = ev.Response.Model
			}
			if ev.Response.Usage != nil {
				applyOpenAIResponsesUsage(ev.Response.Usage, &t.usage)
			}
		}
	}
	return false
}

type anthropicUsageJSON struct {
	InputTokens              int64 `json:"input_tokens"`
	OutputTokens             int64 `json:"output_tokens"`
	CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
	CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
}

type anthropicEventJSON struct {
	Type    string `json:"type"`
	Message *struct {
		Model string              `json:"model"`
		Usage *anthropicUsageJSON `json:"usage"`
	} `json:"message"`
	Usage *anthropicUsageJSON `json:"usage"`
}

func (t *StreamTap) processAnthropicEventLocked(raw []byte) bool {
	var ev anthropicEventJSON
	if err := json.Unmarshal(raw, &ev); err != nil {
		return false
	}
	switch ev.Type {
	case "message_start":
		if ev.Message != nil {
			if ev.Message.Model != "" {
				t.model = ev.Message.Model
			}
			if u := ev.Message.Usage; u != nil {
				t.usage.InputTokens = nonNegative(u.InputTokens)
				t.usage.CacheReadTokens = nonNegative(u.CacheReadInputTokens)
				t.usage.CacheCreationTokens = nonNegative(u.CacheCreationInputTokens)
				if out := nonNegative(u.OutputTokens); out > 0 {
					t.usage.OutputTokens = out
				}
			}
		}
	case "content_block_delta":
		return true
	case "message_delta":
		if u := ev.Usage; u != nil {
			if out := nonNegative(u.OutputTokens); out > 0 {
				t.usage.OutputTokens = out
			}
			if in := nonNegative(u.InputTokens); in > 0 {
				t.usage.InputTokens = in
			}
			if cr := nonNegative(u.CacheReadInputTokens); cr > 0 {
				t.usage.CacheReadTokens = cr
			}
			if cc := nonNegative(u.CacheCreationInputTokens); cc > 0 {
				t.usage.CacheCreationTokens = cc
			}
		}
	}
	return false
}

type geminiUsageJSON struct {
	PromptTokenCount        int64 `json:"promptTokenCount"`
	CachedContentTokenCount int64 `json:"cachedContentTokenCount"`
	CandidatesTokenCount    int64 `json:"candidatesTokenCount"`
	ThoughtsTokenCount      int64 `json:"thoughtsTokenCount"`
}

type geminiEventJSON struct {
	ModelVersion string `json:"modelVersion"`
	Candidates   []struct {
		Content struct {
			Parts []json.RawMessage `json:"parts"`
		} `json:"content"`
	} `json:"candidates"`
	UsageMetadata *geminiUsageJSON `json:"usageMetadata"`
}

func (t *StreamTap) processGeminiEventLocked(raw []byte) bool {
	var ev geminiEventJSON
	if err := json.Unmarshal(raw, &ev); err != nil {
		return false
	}
	if ev.ModelVersion != "" {
		t.model = ev.ModelVersion
	}
	firstToken := len(ev.Candidates) > 0 && len(ev.Candidates[0].Content.Parts) > 0
	if ev.UsageMetadata != nil {
		applyGeminiUsage(ev.UsageMetadata, &t.usage)
	}
	return firstToken
}

// ExtractJSONUsage parses token usage and model ID from a complete non-SSE JSON response.
func ExtractJSONUsage(protocol string, body []byte) (string, TokenUsage) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return "", TokenUsage{}
	}
	var u TokenUsage
	switch protocol {
	case api.GatewayProtocolAnthropic:
		var doc struct {
			Model string              `json:"model"`
			Usage *anthropicUsageJSON `json:"usage"`
		}
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return "", TokenUsage{}
		}
		if doc.Usage != nil {
			u.InputTokens = nonNegative(doc.Usage.InputTokens)
			u.OutputTokens = nonNegative(doc.Usage.OutputTokens)
			u.CacheReadTokens = nonNegative(doc.Usage.CacheReadInputTokens)
			u.CacheCreationTokens = nonNegative(doc.Usage.CacheCreationInputTokens)
		}
		return doc.Model, u
	case api.GatewayProtocolOpenAIResponses:
		var doc struct {
			Model string                    `json:"model"`
			Usage *openAIResponsesUsageJSON `json:"usage"`
		}
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return "", TokenUsage{}
		}
		if doc.Usage != nil {
			applyOpenAIResponsesUsage(doc.Usage, &u)
		}
		return doc.Model, u
	case api.GatewayProtocolGemini:
		// Gemini :streamGenerateContent without ?alt=sse returns a JSON array of chunks.
		if trimmed[0] == '[' {
			var chunks []geminiEventJSON
			if err := json.Unmarshal(trimmed, &chunks); err != nil {
				return "", TokenUsage{}
			}
			var model string
			for i := range chunks {
				if chunks[i].ModelVersion != "" {
					model = chunks[i].ModelVersion
				}
				if chunks[i].UsageMetadata != nil {
					applyGeminiUsage(chunks[i].UsageMetadata, &u)
				}
			}
			return model, u
		}
		var doc geminiEventJSON
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return "", TokenUsage{}
		}
		if doc.UsageMetadata != nil {
			applyGeminiUsage(doc.UsageMetadata, &u)
		}
		return doc.ModelVersion, u
	default: // openai-chat
		var doc struct {
			Model string               `json:"model"`
			Usage *openAIChatUsageJSON `json:"usage"`
		}
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return "", TokenUsage{}
		}
		if doc.Usage != nil {
			applyOpenAIChatUsage(doc.Usage, &u)
		}
		return doc.Model, u
	}
}

func applyOpenAIChatUsage(u *openAIChatUsageJSON, out *TokenUsage) {
	prompt := nonNegative(u.PromptTokens)
	var cached int64
	if u.PromptTokensDetails != nil {
		cached = nonNegative(u.PromptTokensDetails.CachedTokens)
	}
	completion := nonNegative(u.CompletionTokens)
	var reasoning int64
	if u.CompletionTokensDetails != nil {
		reasoning = nonNegative(u.CompletionTokensDetails.ReasoningTokens)
	}
	if cached > 0 && cached <= prompt {
		out.InputTokens = prompt - cached
		out.CacheReadTokens = cached
	} else {
		out.InputTokens = prompt
		out.CacheReadTokens = cached
	}
	if reasoning > 0 && reasoning <= completion {
		out.OutputTokens = completion - reasoning
		out.ReasoningTokens = reasoning
	} else {
		out.OutputTokens = completion
		out.ReasoningTokens = reasoning
	}
}

func applyOpenAIResponsesUsage(u *openAIResponsesUsageJSON, out *TokenUsage) {
	in := nonNegative(u.InputTokens)
	var cached int64
	if u.InputTokensDetails != nil {
		cached = nonNegative(u.InputTokensDetails.CachedTokens)
	}
	output := nonNegative(u.OutputTokens)
	var reasoning int64
	if u.OutputTokensDetails != nil {
		reasoning = nonNegative(u.OutputTokensDetails.ReasoningTokens)
	}
	if cached > 0 && cached <= in {
		out.InputTokens = in - cached
		out.CacheReadTokens = cached
	} else {
		out.InputTokens = in
		out.CacheReadTokens = cached
	}
	if reasoning > 0 && reasoning <= output {
		out.OutputTokens = output - reasoning
		out.ReasoningTokens = reasoning
	} else {
		out.OutputTokens = output
		out.ReasoningTokens = reasoning
	}
}

func applyGeminiUsage(u *geminiUsageJSON, out *TokenUsage) {
	prompt := nonNegative(u.PromptTokenCount)
	cached := nonNegative(u.CachedContentTokenCount)
	if cached > 0 && cached <= prompt {
		out.InputTokens = prompt - cached
		out.CacheReadTokens = cached
	} else {
		out.InputTokens = prompt
		out.CacheReadTokens = cached
	}
	out.OutputTokens = nonNegative(u.CandidatesTokenCount)
	out.ReasoningTokens = nonNegative(u.ThoughtsTokenCount)
}

func nonNegative(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}
