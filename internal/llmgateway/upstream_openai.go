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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/usage"
	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/azure"
	"github.com/openai/openai-go/v3/option"
	"github.com/openai/openai-go/v3/packages/ssestream"
	"github.com/openai/openai-go/v3/responses"
	"github.com/openai/openai-go/v3/shared"
)

// buildOpenAIClient creates an official openai-go/v3 client with retries
// disabled (Agent Mesh router owns failover), explicit non-ambient credentials,
// and our hardened HTTP client.
func buildOpenAIClient(cfg api.GatewayProviderConfig, apiKey string, httpClient *http.Client, baseURLOverride string) openai.Client {
	opts := []option.RequestOption{
		option.WithHTTPClient(httpClient),
		option.WithMaxRetries(0),
	}
	baseURL := strings.TrimRight(baseURLOverride, "/")
	if baseURL == "" {
		baseURL = strings.TrimRight(cfg.BaseURL, "/")
	}
	if cfg.Backend == api.GatewayBackendAzure {
		apiVer := cfg.AzureAPIVersion
		if apiVer == "" {
			apiVer = "2024-10-21"
		}
		opts = append(opts, azure.WithEndpoint(baseURL, apiVer))
		if apiKey != "" {
			opts = append(opts, azure.WithAPIKey(apiKey))
		}
	} else {
		if baseURL != "" {
			if !strings.HasSuffix(baseURL, "/v1") {
				baseURL += "/v1"
			}
			opts = append(opts, option.WithBaseURL(baseURL))
		}
		// Always pass explicit API key (even placeholder when auth=none for Ollama)
		// so openai.NewClient never silently reads ambient os.Getenv("OPENAI_API_KEY").
		if apiKey != "" {
			opts = append(opts, option.WithAPIKey(apiKey))
		} else {
			opts = append(opts, option.WithAPIKey("agentmesh-no-key"), option.WithHeaderDel("Authorization"))
		}
	}
	return openai.NewClient(opts...)
}

func invokeOpenAIChat(ctx context.Context, client openai.Client, req *CanonicalRequest) (*CanonicalResponse, UpstreamStream, error) {
	params := buildOpenAIChatParams(req)
	if !req.Stream {
		resp, err := client.Chat.Completions.New(ctx, params)
		if err != nil {
			return nil, nil, classifyOpenAIError(err)
		}
		return convertOpenAIChatResponse(resp), nil, nil
	}
	params.StreamOptions = openai.ChatCompletionStreamOptionsParam{IncludeUsage: openai.Bool(true)}
	stream := client.Chat.Completions.NewStreaming(ctx, params)
	return nil, &openAIChatStream{stream: stream, model: req.Model}, nil
}

func buildOpenAIChatParams(req *CanonicalRequest) openai.ChatCompletionNewParams {
	msgs := make([]openai.ChatCompletionMessageParamUnion, 0, len(req.Messages)+1)
	if len(req.System) > 0 {
		msgs = append(msgs, openai.SystemMessage(joinTextBlocks(req.System)))
	}
	for _, m := range req.Messages {
		switch m.Role {
		case "assistant":
			var txt strings.Builder
			var toolCalls []openai.ChatCompletionMessageToolCallUnionParam
			for _, b := range m.Content {
				switch b.Type {
				case ContentText:
					txt.WriteString(b.Text)
				case ContentToolUse:
					args := string(b.ToolInput)
					if args == "" {
						args = "{}"
					}
					toolCalls = append(toolCalls, openai.ChatCompletionMessageToolCallUnionParam{
						OfFunction: &openai.ChatCompletionMessageFunctionToolCallParam{
							ID: b.ToolID,
							Function: openai.ChatCompletionMessageFunctionToolCallFunctionParam{
								Name:      b.ToolName,
								Arguments: args,
							},
						},
					})
				}
			}
			asst := &openai.ChatCompletionAssistantMessageParam{ToolCalls: toolCalls}
			if txt.Len() > 0 {
				asst.Content = openai.ChatCompletionAssistantMessageParamContentUnion{
					OfString: openai.String(txt.String()),
				}
			}
			msgs = append(msgs, openai.ChatCompletionMessageParamUnion{OfAssistant: asst})
		case "tool":
			for _, b := range m.Content {
				if b.Type == ContentToolResult {
					msgs = append(msgs, openai.ToolMessage(b.Text, b.ToolID))
				}
			}
		default:
			// User message may contain tool_results (from Anthropic) plus text/images.
			var parts []openai.ChatCompletionContentPartUnionParam
			for _, b := range m.Content {
				switch b.Type {
				case ContentToolResult:
					msgs = append(msgs, openai.ToolMessage(b.Text, b.ToolID))
				case ContentText:
					parts = append(parts, openai.TextContentPart(b.Text))
				case ContentImage:
					uri := fmt.Sprintf("data:%s;base64,%s", fallbackMediaType(b.MediaType), base64.StdEncoding.EncodeToString(b.ImageData))
					parts = append(parts, openai.ImageContentPart(openai.ChatCompletionContentPartImageImageURLParam{URL: uri}))
				}
			}
			if len(parts) == 1 && parts[0].OfText != nil {
				msgs = append(msgs, openai.UserMessage(parts[0].OfText.Text))
			} else if len(parts) > 0 {
				msgs = append(msgs, openai.UserMessage(parts))
			}
		}
	}

	params := openai.ChatCompletionNewParams{
		Model:    shared.ChatModel(req.Model),
		Messages: msgs,
	}
	if req.MaxTokens != nil && *req.MaxTokens > 0 {
		params.MaxCompletionTokens = openai.Int(int64(*req.MaxTokens))
	}
	if req.Temperature != nil {
		params.Temperature = openai.Float(*req.Temperature)
	}
	if req.TopP != nil {
		params.TopP = openai.Float(*req.TopP)
	}
	if len(req.StopSequences) > 0 {
		params.Stop = openai.ChatCompletionNewParamsStopUnion{OfStringArray: req.StopSequences}
	}
	if req.Reasoning != nil && req.Reasoning.Effort != "" {
		params.ReasoningEffort = shared.ReasoningEffort(req.Reasoning.Effort)
	}
	for _, t := range req.Tools {
		var fnParams shared.FunctionParameters
		if len(t.InputSchema) > 0 {
			_ = json.Unmarshal(t.InputSchema, &fnParams)
		}
		params.Tools = append(params.Tools, openai.ChatCompletionFunctionTool(shared.FunctionDefinitionParam{
			Name:        t.Name,
			Description: openai.String(t.Description),
			Parameters:  fnParams,
		}))
	}
	return params
}

func convertOpenAIChatResponse(resp *openai.ChatCompletion) *CanonicalResponse {
	out := &CanonicalResponse{
		ID:    resp.ID,
		Model: resp.Model,
		Usage: convertOpenAIChatUsage(resp.Usage),
	}
	if len(resp.Choices) > 0 {
		ch := resp.Choices[0]
		if ch.Message.Content != "" {
			out.Content = append(out.Content, ContentBlock{Type: ContentText, Text: ch.Message.Content})
		}
		for _, tc := range ch.Message.ToolCalls {
			args := json.RawMessage(tc.Function.Arguments)
			if len(args) == 0 || !json.Valid(args) {
				args = json.RawMessage(`{}`)
			}
			out.Content = append(out.Content, ContentBlock{
				Type:      ContentToolUse,
				ToolID:    tc.ID,
				ToolName:  tc.Function.Name,
				ToolInput: args,
			})
		}
		out.StopReason = mapOpenAIFinishReason(ch.FinishReason)
	}
	return out
}

func convertOpenAIChatUsage(u openai.CompletionUsage) usage.TokenUsage {
	cached := u.PromptTokensDetails.CachedTokens
	reasoning := u.CompletionTokensDetails.ReasoningTokens
	in := u.PromptTokens
	if cached > 0 && cached <= in {
		in -= cached
	}
	out := u.CompletionTokens
	if reasoning > 0 && reasoning <= out {
		out -= reasoning
	}
	return usage.TokenUsage{
		InputTokens:     in,
		OutputTokens:    out,
		CacheReadTokens: cached,
		ReasoningTokens: reasoning,
	}
}

type openAIChatStream struct {
	stream      *ssestream.Stream[openai.ChatCompletionChunk]
	model       string
	started     bool
	pending     []StreamEvent
	current     StreamEvent
	seenTools   map[int64]bool
	finishedErr error
}

func (s *openAIChatStream) Next() bool {
	if len(s.pending) > 0 {
		s.current = s.pending[0]
		s.pending = s.pending[1:]
		return true
	}
	for s.stream.Next() {
		ch := s.stream.Current()
		if ch.Model != "" {
			s.model = ch.Model
		}
		if !s.started {
			s.started = true
			s.pending = append(s.pending, StreamEvent{
				Type:       EventMessageStart,
				ResponseID: ch.ID,
				Model:      s.model,
			})
		}
		if len(ch.Choices) > 0 {
			c := ch.Choices[0]
			if c.Delta.Content != "" {
				s.pending = append(s.pending, StreamEvent{
					Type:       EventDelta,
					Model:      s.model,
					BlockIndex: 0,
					BlockType:  ContentText,
					TextDelta:  c.Delta.Content,
				})
			}
			for _, tc := range c.Delta.ToolCalls {
				if s.seenTools == nil {
					s.seenTools = map[int64]bool{}
				}
				if tc.ID != "" && !s.seenTools[tc.Index] {
					s.seenTools[tc.Index] = true
					s.pending = append(s.pending, StreamEvent{
						Type:       EventBlockStart,
						Model:      s.model,
						BlockIndex: int(tc.Index) + 1,
						BlockType:  ContentToolUse,
						ToolID:     tc.ID,
						ToolName:   tc.Function.Name,
					})
				}
				if tc.Function.Arguments != "" {
					s.pending = append(s.pending, StreamEvent{
						Type:         EventDelta,
						Model:        s.model,
						BlockIndex:   int(tc.Index) + 1,
						BlockType:    ContentToolUse,
						ToolID:       tc.ID,
						ToolName:     tc.Function.Name,
						ToolArgDelta: tc.Function.Arguments,
					})
				}
			}
			if c.FinishReason != "" {
				s.pending = append(s.pending, StreamEvent{
					Type:       EventMessageDelta,
					Model:      s.model,
					StopReason: mapOpenAIFinishReason(c.FinishReason),
				})
			}
		}
		if ch.Usage.PromptTokens > 0 || ch.Usage.CompletionTokens > 0 {
			u := convertOpenAIChatUsage(ch.Usage)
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
	if err := s.stream.Err(); err != nil {
		s.finishedErr = classifyOpenAIError(err)
	}
	return false
}

func (s *openAIChatStream) Event() StreamEvent { return s.current }
func (s *openAIChatStream) Err() error         { return s.finishedErr }
func (s *openAIChatStream) Close() error       { return s.stream.Close() }

// --- OpenAI Responses API Upstream ---

func invokeOpenAIResponses(ctx context.Context, client openai.Client, req *CanonicalRequest, enterpriseZone bool) (*CanonicalResponse, UpstreamStream, error) {
	params := buildOpenAIResponsesParams(req, enterpriseZone)
	if !req.Stream {
		resp, err := client.Responses.New(ctx, params)
		if err != nil {
			return nil, nil, classifyOpenAIError(err)
		}
		return convertOpenAIResponsesResponse(resp), nil, nil
	}
	stream := client.Responses.NewStreaming(ctx, params)
	return nil, &openAIResponsesStream{stream: stream, model: req.Model}, nil
}

func buildOpenAIResponsesParams(req *CanonicalRequest, enterpriseZone bool) responses.ResponseNewParams {
	items := make(responses.ResponseInputParam, 0, len(req.Messages))
	for _, m := range req.Messages {
		for _, b := range m.Content {
			switch b.Type {
			case ContentText:
				role := responses.EasyInputMessageRoleUser
				if m.Role == "assistant" {
					role = responses.EasyInputMessageRoleAssistant
				}
				items = append(items, responses.ResponseInputItemParamOfMessage(b.Text, role))
			case ContentToolUse:
				args := string(b.ToolInput)
				if args == "" {
					args = "{}"
				}
				items = append(items, responses.ResponseInputItemParamOfFunctionCall(args, b.ToolID, b.ToolName))
			case ContentToolResult:
				outItem := responses.ResponseInputItemParamOfFunctionCallOutput(b.Text)
				if outItem.OfFunctionCallOutput != nil {
					outItem.OfFunctionCallOutput.CallID = openai.String(b.ToolID)
				}
				items = append(items, outItem)
			}
		}
	}

	params := responses.ResponseNewParams{
		Model: shared.ResponsesModel(req.Model),
		Input: responses.ResponseNewParamsInputUnion{OfInputItemList: items},
	}
	if len(req.System) > 0 {
		params.Instructions = openai.String(joinTextBlocks(req.System))
	}
	if req.MaxTokens != nil && *req.MaxTokens > 0 {
		params.MaxOutputTokens = openai.Int(int64(*req.MaxTokens))
	}
	if req.Temperature != nil {
		params.Temperature = openai.Float(*req.Temperature)
	}
	if req.TopP != nil {
		params.TopP = openai.Float(*req.TopP)
	}
	if req.PreviousResponseID != "" {
		params.PreviousResponseID = openai.String(req.PreviousResponseID)
	}
	// Enterprise safety: default store=false to avoid 30-day server-side retention.
	if enterpriseZone {
		params.Store = openai.Bool(false)
	} else if req.Store != nil {
		params.Store = openai.Bool(*req.Store)
	}
	if req.Reasoning != nil && req.Reasoning.Effort != "" {
		params.Reasoning = shared.ReasoningParam{Effort: shared.ReasoningEffort(req.Reasoning.Effort)}
	}
	for _, t := range req.Tools {
		var fnParams map[string]any
		if len(t.InputSchema) > 0 {
			_ = json.Unmarshal(t.InputSchema, &fnParams)
		}
		params.Tools = append(params.Tools, responses.ToolUnionParam{
			OfFunction: &responses.FunctionToolParam{
				Name:        t.Name,
				Description: openai.String(t.Description),
				Parameters:  fnParams,
			},
		})
	}
	return params
}

func convertOpenAIResponsesResponse(resp *responses.Response) *CanonicalResponse {
	out := &CanonicalResponse{
		ID:         resp.ID,
		Model:      string(resp.Model),
		StopReason: StopEndTurn,
		Usage:      convertOpenAIResponsesUsage(resp.Usage),
	}
	for _, item := range resp.Output {
		switch item.Type {
		case "message":
			for _, c := range item.Content {
				if c.Type == "output_text" && c.Text != "" {
					out.Content = append(out.Content, ContentBlock{Type: ContentText, Text: c.Text})
				}
			}
		case "reasoning":
			for _, s := range item.Summary {
				if s.Text != "" {
					out.Content = append(out.Content, ContentBlock{Type: ContentThinking, Thinking: s.Text})
				}
			}
		case "function_call":
			args := json.RawMessage(item.Arguments.OfString)
			if len(args) == 0 || !json.Valid(args) {
				args = json.RawMessage(`{}`)
			}
			out.Content = append(out.Content, ContentBlock{
				Type:      ContentToolUse,
				ToolID:    item.CallID,
				ToolName:  item.Name,
				ToolInput: args,
			})
			out.StopReason = StopToolUse
		}
	}
	return out
}

func convertOpenAIResponsesUsage(u responses.ResponseUsage) usage.TokenUsage {
	cached := u.InputTokensDetails.CachedTokens
	reasoning := u.OutputTokensDetails.ReasoningTokens
	in := u.InputTokens
	if cached > 0 && cached <= in {
		in -= cached
	}
	out := u.OutputTokens
	if reasoning > 0 && reasoning <= out {
		out -= reasoning
	}
	return usage.TokenUsage{
		InputTokens:     in,
		OutputTokens:    out,
		CacheReadTokens: cached,
		ReasoningTokens: reasoning,
	}
}

type openAIResponsesStream struct {
	stream      *ssestream.Stream[responses.ResponseStreamEventUnion]
	model       string
	current     StreamEvent
	finishedErr error
}

func (s *openAIResponsesStream) Next() bool {
	for s.stream.Next() {
		ev := s.stream.Current()
		switch ev.Type {
		case "response.created":
			if ev.Response.Model != "" {
				s.model = string(ev.Response.Model)
			}
			s.current = StreamEvent{
				Type:       EventMessageStart,
				ResponseID: ev.Response.ID,
				Model:      s.model,
			}
			return true
		case "response.output_item.added":
			if ev.Item.Type == "function_call" {
				s.current = StreamEvent{
					Type:       EventBlockStart,
					Model:      s.model,
					BlockIndex: int(ev.OutputIndex),
					BlockType:  ContentToolUse,
					ToolID:     ev.Item.CallID,
					ToolName:   ev.Item.Name,
				}
				return true
			}
		case "response.output_text.delta":
			s.current = StreamEvent{
				Type:       EventDelta,
				Model:      s.model,
				BlockIndex: int(ev.OutputIndex),
				BlockType:  ContentText,
				TextDelta:  ev.Delta,
			}
			return true
		case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
			s.current = StreamEvent{
				Type:          EventDelta,
				Model:         s.model,
				BlockIndex:    int(ev.OutputIndex),
				BlockType:     ContentThinking,
				ThinkingDelta: ev.Delta,
			}
			return true
		case "response.function_call_arguments.delta":
			s.current = StreamEvent{
				Type:         EventDelta,
				Model:        s.model,
				BlockIndex:   int(ev.OutputIndex),
				BlockType:    ContentToolUse,
				ToolArgDelta: ev.Delta,
			}
			return true
		case "response.output_item.done":
			if ev.Item.Type == "function_call" {
				s.current = StreamEvent{
					Type:       EventBlockStop,
					Model:      s.model,
					BlockIndex: int(ev.OutputIndex),
					BlockType:  ContentToolUse,
				}
				return true
			}
		case "response.completed", "response.incomplete":
			u := convertOpenAIResponsesUsage(ev.Response.Usage)
			stop := StopEndTurn
			for _, item := range ev.Response.Output {
				if item.Type == "function_call" {
					stop = StopToolUse
				}
			}
			if ev.Type == "response.incomplete" {
				stop = StopMaxTokens
			}
			s.current = StreamEvent{
				Type:       EventUsage,
				ResponseID: ev.Response.ID,
				Model:      s.model,
				StopReason: stop,
				Usage:      &u,
			}
			return true
		case "error":
			s.current = StreamEvent{
				Type: EventError,
				Err: &CanonicalError{
					StatusCode: http.StatusBadGateway,
					Code:       ev.Code,
					Message:    ev.Message,
					Retryable:  ev.Code == "rate_limit_exceeded" || ev.Code == "server_error",
				},
			}
			return true
		}
	}
	if err := s.stream.Err(); err != nil {
		s.finishedErr = classifyOpenAIError(err)
	}
	return false
}

func (s *openAIResponsesStream) Event() StreamEvent { return s.current }
func (s *openAIResponsesStream) Err() error         { return s.finishedErr }
func (s *openAIResponsesStream) Close() error       { return s.stream.Close() }

func mapOpenAIFinishReason(r string) StopReason {
	switch r {
	case "length":
		return StopMaxTokens
	case "tool_calls", "function_call":
		return StopToolUse
	case "content_filter":
		return StopContentFilter
	default:
		return StopEndTurn
	}
}

func classifyOpenAIError(err error) error {
	var apiErr *openai.Error
	if errors.As(err, &apiErr) {
		code := apiErr.Code
		if code == "" {
			code = apiErr.Type
		}
		return &CanonicalError{
			StatusCode: apiErr.StatusCode,
			Code:       code,
			Message:    scrubErrorMessage(apiErr.Message),
			Retryable:  IsRetryableStatus(apiErr.StatusCode),
		}
	}
	return &CanonicalError{
		StatusCode: http.StatusBadGateway,
		Code:       "upstream_error",
		Message:    scrubErrorMessage(err.Error()),
		Retryable:  true,
	}
}

func fallbackMediaType(m string) string {
	if m == "" {
		return "image/png"
	}
	return m
}

func scrubErrorMessage(msg string) string {
	if len(msg) > 512 {
		msg = msg[:512] + "..."
	}
	return msg
}
