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
	"io"
	"strings"
	"sync"

	"github.com/google/agentmesh/api"
	"github.com/tidwall/gjson"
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

	buf   bytes.Buffer
	model string
	usage TokenUsage
	over  bool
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
	err := t.body.Close()
	t.finish()
	return err
}

func (t *StreamTap) markFirstToken() {
	if t.onFirstToken != nil {
		t.firstOnce.Do(t.onFirstToken)
	}
}

func (t *StreamTap) consume(chunk []byte) {
	if !t.isSSE {
		if t.over {
			return
		}
		if t.buf.Len()+len(chunk) > maxTapBufferBytes {
			t.over = true
			t.buf.Reset()
			return
		}
		_, _ = t.buf.Write(chunk)
		return
	}

	_, _ = t.buf.Write(chunk)
	for {
		data := t.buf.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			// Guard against an unbounded single line without newlines.
			if t.buf.Len() > maxTapBufferBytes {
				t.buf.Reset()
			}
			return
		}
		line := string(bytes.TrimRight(data[:idx], "\r"))
		t.buf.Next(idx + 1)
		t.processSSELine(line)
	}
}

func (t *StreamTap) finish() {
	t.doneOnce.Do(func() {
		if t.isSSE {
			if t.buf.Len() > 0 {
				t.processSSELine(string(bytes.TrimRight(t.buf.Bytes(), "\r\n")))
				t.buf.Reset()
			}
		} else if !t.over && t.buf.Len() > 0 {
			m, u := ExtractJSONUsage(t.protocol, t.buf.Bytes())
			if m != "" {
				t.model = m
			}
			t.usage = u
			t.markFirstToken()
			t.buf.Reset()
		}
		if t.onDone != nil {
			t.onDone(t.model, t.usage)
		}
	})
}

func (t *StreamTap) processSSELine(line string) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "data:") {
		return
	}
	payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
	if payload == "" || payload == "[DONE]" {
		return
	}
	if !gjson.Valid(payload) {
		return
	}
	res := gjson.Parse(payload)

	switch t.protocol {
	case api.GatewayProtocolAnthropic:
		t.processAnthropicEvent(res)
	case api.GatewayProtocolOpenAIResponses:
		t.processOpenAIResponsesEvent(res)
	case api.GatewayProtocolGemini:
		t.processGeminiEvent(res)
	default: // openai-chat
		t.processOpenAIChatEvent(res)
	}
}

func (t *StreamTap) processOpenAIChatEvent(res gjson.Result) {
	if m := res.Get("model").String(); m != "" {
		t.model = m
	}
	if res.Get("choices.0.delta.content").String() != "" ||
		res.Get("choices.0.delta.reasoning_content").String() != "" ||
		res.Get("choices.0.delta.tool_calls").Exists() ||
		res.Get("choices.0.text").String() != "" {
		t.markFirstToken()
	}
	if u := res.Get("usage"); u.Exists() && u.IsObject() {
		extractOpenAIChatUsageResult(u, &t.usage)
	}
}

func (t *StreamTap) processOpenAIResponsesEvent(res gjson.Result) {
	evType := res.Get("type").String()
	switch evType {
	case "response.created", "response.in_progress":
		if m := res.Get("response.model").String(); m != "" {
			t.model = m
		}
	case "response.output_text.delta", "response.reasoning_summary_text.delta",
		"response.function_call_arguments.delta", "response.output_item.added":
		t.markFirstToken()
	case "response.completed", "response.incomplete":
		if m := res.Get("response.model").String(); m != "" {
			t.model = m
		}
		if u := res.Get("response.usage"); u.Exists() && u.IsObject() {
			extractOpenAIResponsesUsageResult(u, &t.usage)
		}
	}
}

func (t *StreamTap) processAnthropicEvent(res gjson.Result) {
	evType := res.Get("type").String()
	switch evType {
	case "message_start":
		if m := res.Get("message.model").String(); m != "" {
			t.model = m
		}
		if u := res.Get("message.usage"); u.Exists() && u.IsObject() {
			t.usage.InputTokens = u.Get("input_tokens").Int()
			t.usage.CacheReadTokens = u.Get("cache_read_input_tokens").Int()
			t.usage.CacheCreationTokens = u.Get("cache_creation_input_tokens").Int()
			if out := u.Get("output_tokens").Int(); out > 0 {
				t.usage.OutputTokens = out
			}
		}
	case "content_block_delta":
		t.markFirstToken()
	case "message_delta":
		if u := res.Get("usage"); u.Exists() && u.IsObject() {
			if out := u.Get("output_tokens").Int(); out > 0 {
				t.usage.OutputTokens = out
			}
			if in := u.Get("input_tokens").Int(); in > 0 {
				t.usage.InputTokens = in
			}
			if cr := u.Get("cache_read_input_tokens").Int(); cr > 0 {
				t.usage.CacheReadTokens = cr
			}
			if cc := u.Get("cache_creation_input_tokens").Int(); cc > 0 {
				t.usage.CacheCreationTokens = cc
			}
		}
	}
}

func (t *StreamTap) processGeminiEvent(res gjson.Result) {
	if m := res.Get("modelVersion").String(); m != "" {
		t.model = m
	}
	if res.Get("candidates.0.content.parts.0").Exists() {
		t.markFirstToken()
	}
	if u := res.Get("usageMetadata"); u.Exists() && u.IsObject() {
		extractGeminiUsageResult(u, &t.usage)
	}
}

// ExtractJSONUsage parses token usage and model ID from a complete non-SSE JSON response.
func ExtractJSONUsage(protocol string, body []byte) (string, TokenUsage) {
	if !gjson.ValidBytes(body) {
		return "", TokenUsage{}
	}
	res := gjson.ParseBytes(body)
	var u TokenUsage
	switch protocol {
	case api.GatewayProtocolAnthropic:
		if ur := res.Get("usage"); ur.Exists() {
			u.InputTokens = ur.Get("input_tokens").Int()
			u.OutputTokens = ur.Get("output_tokens").Int()
			u.CacheReadTokens = ur.Get("cache_read_input_tokens").Int()
			u.CacheCreationTokens = ur.Get("cache_creation_input_tokens").Int()
		}
		return res.Get("model").String(), u
	case api.GatewayProtocolOpenAIResponses:
		if ur := res.Get("usage"); ur.Exists() {
			extractOpenAIResponsesUsageResult(ur, &u)
		}
		return res.Get("model").String(), u
	case api.GatewayProtocolGemini:
		if ur := res.Get("usageMetadata"); ur.Exists() {
			extractGeminiUsageResult(ur, &u)
		}
		return res.Get("modelVersion").String(), u
	default: // openai-chat
		if ur := res.Get("usage"); ur.Exists() {
			extractOpenAIChatUsageResult(ur, &u)
		}
		return res.Get("model").String(), u
	}
}

func extractOpenAIChatUsageResult(u gjson.Result, out *TokenUsage) {
	prompt := u.Get("prompt_tokens").Int()
	cached := u.Get("prompt_tokens_details.cached_tokens").Int()
	completion := u.Get("completion_tokens").Int()
	reasoning := u.Get("completion_tokens_details.reasoning_tokens").Int()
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

func extractOpenAIResponsesUsageResult(u gjson.Result, out *TokenUsage) {
	in := u.Get("input_tokens").Int()
	cached := u.Get("input_tokens_details.cached_tokens").Int()
	output := u.Get("output_tokens").Int()
	reasoning := u.Get("output_tokens_details.reasoning_tokens").Int()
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

func extractGeminiUsageResult(u gjson.Result, out *TokenUsage) {
	prompt := u.Get("promptTokenCount").Int()
	cached := u.Get("cachedContentTokenCount").Int()
	if cached > 0 && cached <= prompt {
		out.InputTokens = prompt - cached
		out.CacheReadTokens = cached
	} else {
		out.InputTokens = prompt
		out.CacheReadTokens = cached
	}
	out.OutputTokens = u.Get("candidatesTokenCount").Int()
	out.ReasoningTokens = u.Get("thoughtsTokenCount").Int()
}
