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

// Package llmgateway implements Agent Mesh's local-first multi-protocol LLM
// gateway: zero-loss same-protocol passthrough plus hub-and-spoke 4x4 wire
// translation across OpenAI Chat Completions, OpenAI Responses, Anthropic
// Messages, and Google Gemini GenAI using official vendor Go SDKs.
package llmgateway

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/google/agentmesh/internal/usage"
)

// ContentType identifies the semantic kind of a ContentBlock in the Canonical IR.
type ContentType string

const (
	ContentText       ContentType = "text"
	ContentThinking   ContentType = "thinking"
	ContentImage      ContentType = "image"
	ContentToolUse    ContentType = "tool_use"
	ContentToolResult ContentType = "tool_result"
)

// StopReason normalizes completion termination reasons across all four dialects.
type StopReason string

const (
	StopEndTurn       StopReason = "end_turn"
	StopMaxTokens     StopReason = "max_tokens"
	StopToolUse       StopReason = "tool_use"
	StopContentFilter StopReason = "content_filter"
	StopError         StopReason = "error"
)

// CanonicalRequest is the hub-and-spoke internal representation used when
// translating between different ingress and upstream wire protocols.
type CanonicalRequest struct {
	Model              string
	Stream             bool
	System             []ContentBlock
	Messages           []Message
	Tools              []ToolDefinition
	ToolChoice         ToolChoice
	MaxTokens          *int
	Temperature        *float64
	TopP               *float64
	StopSequences      []string
	Reasoning          *ReasoningConfig
	ResponseFormat     *ResponseFormat
	PreviousResponseID string
	Store              *bool
}

// Message represents one conversation turn in the Canonical IR.
type Message struct {
	Role    string // "user" | "assistant" | "tool"
	Content []ContentBlock
}

// ContentBlock represents one structured item inside a Message or System prompt.
type ContentBlock struct {
	Type             ContentType
	Text             string
	Thinking         string
	Signature        string // Anthropic thinking signature or Gemini thoughtSignature (base64)
	ThoughtSignature []byte // raw Gemini 3+ thoughtSignature bytes
	MediaType        string // e.g. "image/png"
	ImageData        []byte // inline image bytes (remote HTTP ImageURLs are rejected for SSRF safety)
	ToolID           string
	ToolName         string
	ToolInput        json.RawMessage
	IsError          bool
	Parts            []ContentBlock // nested tool_result content
}

// ToolDefinition declares a function tool callable by the model.
type ToolDefinition struct {
	Name        string
	Description string
	InputSchema json.RawMessage
}

// ToolChoice specifies tool calling constraints.
type ToolChoice struct {
	Mode string // "" | "auto" | "none" | "required" | "tool"
	Name string
}

// ReasoningConfig conveys extended thinking / reasoning effort across dialects.
type ReasoningConfig struct {
	Effort string // low | medium | high
	// BudgetToken is the thinking budget the caller asked for, in tokens.
	//
	// Nil means the caller named no budget at all. Zero means the caller
	// asked for no thinking, which is a different request and has to stay
	// distinguishable from the first: a Gemini client turns thinking off
	// with thinkingBudget: 0, and read as "unnamed" that request is lost.
	// A negative budget asks the model to pick the size itself.
	BudgetToken *int
}

// ResponseFormat requests structured JSON output.
type ResponseFormat struct {
	Type       string // text | json_object | json_schema
	SchemaName string
	Schema     json.RawMessage
}

// CanonicalResponse is a complete non-streaming model answer in the Canonical IR.
type CanonicalResponse struct {
	ID         string
	Model      string
	Content    []ContentBlock
	StopReason StopReason
	Usage      usage.TokenUsage
}

// StreamEventType classifies one normalized streaming event.
type StreamEventType string

const (
	EventMessageStart StreamEventType = "message_start"
	EventBlockStart   StreamEventType = "block_start"
	EventDelta        StreamEventType = "delta"
	EventBlockStop    StreamEventType = "block_stop"
	EventUsage        StreamEventType = "usage"
	EventMessageDelta StreamEventType = "message_delta"
	EventMessageStop  StreamEventType = "message_stop"
	EventError        StreamEventType = "error"
)

// StreamEvent is one normalized streaming unit emitted by upstream adapters and
// consumed by ingress SSE encoders.
type StreamEvent struct {
	Type             StreamEventType
	ResponseID       string
	Model            string
	BlockIndex       int
	BlockType        ContentType
	TextDelta        string
	ThinkingDelta    string
	SignatureDelta   string
	ThoughtSignature []byte
	ToolID           string
	ToolName         string
	ToolArgDelta     string
	StopReason       StopReason
	Usage            *usage.TokenUsage
	Err              *CanonicalError
}

// CanonicalError captures an upstream or gateway error with HTTP status and
// retryability classification for safe failover before response commit.
type CanonicalError struct {
	StatusCode int
	Code       string
	Message    string
	Retryable  bool
}

func (e *CanonicalError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("gateway error (%d %s): %s", e.StatusCode, e.Code, e.Message)
}

// IsRetryableStatus reports HTTP statuses safe to fail over before committing
// response headers (never crossing trust zones).
func IsRetryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

// UpstreamStream iterates normalized StreamEvents from an upstream SDK call.
type UpstreamStream interface {
	Next() bool
	Event() StreamEvent
	Err() error
	Close() error
}

// peekedStream replays one pre-read event before delegating to the underlying
// UpstreamStream. Used by the router to catch HTTP-200 SSE error frames before
// committing response headers to the client.
type peekedStream struct {
	first    StreamEvent
	hasFirst bool
	inner    UpstreamStream
	current  StreamEvent
}

func newPeekedStream(first StreamEvent, inner UpstreamStream) *peekedStream {
	return &peekedStream{first: first, hasFirst: true, inner: inner}
}

func (p *peekedStream) Next() bool {
	if p.hasFirst {
		p.hasFirst = false
		p.current = p.first
		return true
	}
	if !p.inner.Next() {
		return false
	}
	p.current = p.inner.Event()
	return true
}

func (p *peekedStream) Event() StreamEvent { return p.current }
func (p *peekedStream) Err() error         { return p.inner.Err() }
func (p *peekedStream) Close() error       { return p.inner.Close() }
