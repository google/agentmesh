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
	"regexp"
	"strings"
	"unicode/utf8"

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
		// Prevent ambient OPENAI_ORG_ID / OPENAI_PROJECT_ID env vars from leaking
		// across providers (for example Ollama, OpenRouter, or mesh peers).
		option.WithHeaderDel("OpenAI-Organization"),
		option.WithHeaderDel("OpenAI-Project"),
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
	// Construct Chat and Responses services directly instead of openai.NewClient,
	// which reads ambient OPENAI_CUSTOM_HEADERS / OPENAI_BASE_URL / OPENAI_API_KEY.
	return openai.Client{
		Options:   opts,
		Chat:      openai.NewChatService(opts...),
		Responses: responses.NewResponseService(opts...),
	}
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
	switch req.ToolChoice.Mode {
	case "auto", "none", "required":
		params.ToolChoice = openai.ChatCompletionToolChoiceOptionUnionParam{OfAuto: openai.String(req.ToolChoice.Mode)}
	case "tool":
		if req.ToolChoice.Name != "" {
			params.ToolChoice = openai.ToolChoiceOptionFunctionToolChoice(openai.ChatCompletionNamedToolChoiceFunctionParam{Name: req.ToolChoice.Name})
		}
	}
	if req.ResponseFormat != nil {
		switch req.ResponseFormat.Type {
		case "json_object":
			params.ResponseFormat = openai.ChatCompletionNewParamsResponseFormatUnion{
				OfJSONObject: &shared.ResponseFormatJSONObjectParam{},
			}
		case "json_schema":
			var schemaObj any
			if len(req.ResponseFormat.Schema) > 0 {
				_ = json.Unmarshal(req.ResponseFormat.Schema, &schemaObj)
			}
			name := req.ResponseFormat.SchemaName
			if name == "" {
				name = "response"
			}
			params.ResponseFormat = openai.ChatCompletionNewParamsResponseFormatUnion{
				OfJSONSchema: &shared.ResponseFormatJSONSchemaParam{
					JSONSchema: shared.ResponseFormatJSONSchemaJSONSchemaParam{
						Name:   name,
						Schema: schemaObj,
					},
				},
			}
		}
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
		if reasoning := extractReasoningContent(ch.Message.RawJSON()); reasoning != "" {
			out.Content = append(out.Content, ContentBlock{Type: ContentThinking, Thinking: reasoning})
		}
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
		// A forced named tool call finishes with an ordinary "stop".
		if ch.FinishReason == "stop" && len(ch.Message.ToolCalls) > 0 {
			out.StopReason = StopToolUse
		}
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
	res := usage.TokenUsage{
		InputTokens:     in,
		OutputTokens:    out,
		CacheReadTokens: cached,
		ReasoningTokens: reasoning,
	}
	res.Sanitize()
	return res
}

type openAIChatStream struct {
	stream      *ssestream.Stream[openai.ChatCompletionChunk]
	model       string
	started     bool
	pending     []StreamEvent
	current     StreamEvent
	seenTools   map[int64]bool
	toolOrder   []int64
	toolsClosed bool
	finishedErr error
}

func (s *openAIChatStream) closeOpenTools() {
	if s.toolsClosed || len(s.toolOrder) == 0 {
		return
	}
	s.toolsClosed = true
	for _, idx := range s.toolOrder {
		s.pending = append(s.pending, StreamEvent{
			Type:       EventBlockStop,
			Model:      s.model,
			BlockIndex: int(idx) + 1,
			BlockType:  ContentToolUse,
		})
	}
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
			if reasoning := extractReasoningContent(c.Delta.RawJSON()); reasoning != "" {
				s.pending = append(s.pending, StreamEvent{
					Type:          EventDelta,
					Model:         s.model,
					BlockIndex:    0,
					BlockType:     ContentThinking,
					ThinkingDelta: reasoning,
				})
			}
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
				if !s.seenTools[tc.Index] && (tc.ID != "" || tc.Function.Name != "" || tc.Function.Arguments != "") {
					s.seenTools[tc.Index] = true
					s.toolOrder = append(s.toolOrder, tc.Index)
					toolID := tc.ID
					if toolID == "" {
						toolID = fmt.Sprintf("call_%d", tc.Index+1)
					}
					s.pending = append(s.pending, StreamEvent{
						Type:       EventBlockStart,
						Model:      s.model,
						BlockIndex: int(tc.Index) + 1,
						BlockType:  ContentToolUse,
						ToolID:     toolID,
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
				s.closeOpenTools()
				stop := mapOpenAIFinishReason(c.FinishReason)
				if c.FinishReason == "stop" && len(s.toolOrder) > 0 {
					stop = StopToolUse
				}
				s.pending = append(s.pending, StreamEvent{
					Type:       EventMessageDelta,
					Model:      s.model,
					StopReason: stop,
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
		return false
	}
	s.closeOpenTools()
	if len(s.pending) > 0 {
		s.current = s.pending[0]
		s.pending = s.pending[1:]
		return true
	}
	return false
}

func extractReasoningContent(raw string) string {
	if raw == "" || !strings.Contains(raw, "reasoning_content") {
		return ""
	}
	var doc struct {
		ReasoningContent string `json:"reasoning_content"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return ""
	}
	return doc.ReasoningContent
}

func (s *openAIChatStream) Event() StreamEvent { return s.current }
func (s *openAIChatStream) Err() error         { return s.finishedErr }
func (s *openAIChatStream) Close() error       { return s.stream.Close() }

// --- OpenAI Responses API Upstream ---

func invokeOpenAIResponses(ctx context.Context, client openai.Client, req *CanonicalRequest, privateZone bool) (*CanonicalResponse, UpstreamStream, error) {
	params := buildOpenAIResponsesParams(req, privateZone)
	if !req.Stream {
		resp, err := client.Responses.New(ctx, params)
		if err != nil {
			return nil, nil, classifyOpenAIError(err)
		}
		if cerr := openAIResponsesStatusError(resp); cerr != nil {
			return nil, nil, cerr
		}
		return convertOpenAIResponsesResponse(resp), nil, nil
	}
	stream := client.Responses.NewStreaming(ctx, params)
	return nil, &openAIResponsesStream{stream: stream, model: req.Model}, nil
}

func buildOpenAIResponsesParams(req *CanonicalRequest, privateZone bool) responses.ResponseNewParams {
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
			case ContentImage:
				uri := fmt.Sprintf("data:%s;base64,%s", fallbackMediaType(b.MediaType), base64.StdEncoding.EncodeToString(b.ImageData))
				imgPart := responses.ResponseInputContentUnionParam{
					OfInputImage: &responses.ResponseInputImageParam{
						Detail:   responses.ResponseInputImageDetailAuto,
						ImageURL: openai.String(uri),
					},
				}
				items = append(items, responses.ResponseInputItemParamOfMessage(
					responses.ResponseInputMessageContentListParam{imgPart},
					responses.EasyInputMessageRoleUser,
				))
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
	// Private-zone safety: default store=false to avoid 30-day server-side retention.
	if privateZone {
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
	switch req.ToolChoice.Mode {
	case "auto":
		params.ToolChoice = responses.ResponseNewParamsToolChoiceUnion{OfToolChoiceMode: openai.Opt(responses.ToolChoiceOptionsAuto)}
	case "none":
		params.ToolChoice = responses.ResponseNewParamsToolChoiceUnion{OfToolChoiceMode: openai.Opt(responses.ToolChoiceOptionsNone)}
	case "required":
		params.ToolChoice = responses.ResponseNewParamsToolChoiceUnion{OfToolChoiceMode: openai.Opt(responses.ToolChoiceOptionsRequired)}
	case "tool":
		if req.ToolChoice.Name != "" {
			params.ToolChoice = responses.ResponseNewParamsToolChoiceUnion{
				OfFunctionTool: &responses.ToolChoiceFunctionParam{Name: req.ToolChoice.Name},
			}
		}
	}
	// The Responses API spells a structured-output request text.format. The
	// Chat builder has always sent its own spelling (:204), so without this a
	// client asking for a schema kept working until routing picked a Responses
	// upstream, and then got prose back with a 200.
	if req.ResponseFormat != nil {
		switch req.ResponseFormat.Type {
		case "json_object":
			params.Text = responses.ResponseTextConfigParam{
				Format: responses.ResponseFormatTextConfigUnionParam{
					OfJSONObject: &shared.ResponseFormatJSONObjectParam{},
				},
			}
		case "json_schema":
			// The API requires the schema, so a json_schema format built
			// without one is a 400 this gateway wrote itself. Each arm below
			// would have produced exactly that, so it reports and leaves the
			// request unconstrained -- the same answer the caller got before
			// this was carried at all, now with a line saying why.
			var schemaObj map[string]any
			var err error
			if len(req.ResponseFormat.Schema) > 0 {
				err = json.Unmarshal(req.ResponseFormat.Schema, &schemaObj)
			}
			if len(req.ResponseFormat.Schema) == 0 {
				logger.Warnw("[Gateway] json_schema response format carries no schema; sending the Responses request unconstrained", "model", req.Model, "schema_name", req.ResponseFormat.SchemaName)
			} else if err != nil {
				// A bare array or string is valid JSON and still lands here,
				// so the line faults it for not being an object. The error
				// says where it is malformed, which is what an operator needs.
				logger.Warnw("[Gateway] json_schema response format is not a JSON object; sending the Responses request unconstrained", "model", req.Model, "schema_name", req.ResponseFormat.SchemaName, "error", err)
			} else if len(schemaObj) == 0 {
				// null parses without error into a nil map and {} into an
				// empty one. Neither constrains anything.
				logger.Warnw("[Gateway] json_schema response format carries an empty schema; sending the Responses request unconstrained", "model", req.Model, "schema_name", req.ResponseFormat.SchemaName)
			} else {
				// The API requires a name and the other dialects do not all
				// carry one, so an unnamed schema gets the same default the
				// Chat builder uses rather than a rejected request.
				name := req.ResponseFormat.SchemaName
				if name == "" {
					name = "response"
				}
				params.Text = responses.ResponseTextConfigParam{
					Format: responses.ResponseFormatTextConfigUnionParam{
						OfJSONSchema: &responses.ResponseFormatTextJSONSchemaConfigParam{
							Name:   name,
							Schema: schemaObj,
						},
					},
				}
			}
		}
	}
	return params
}

// openAIResponsesStatusError reports a Responses answer whose status says it
// is not an answer.
//
// The call that carried it succeeded, so the SDK returns no error and
// classifyOpenAIError never sees it; without this check the document reaches
// convertOpenAIResponsesResponse, which reads a stop reason only from
// "incomplete" and so hands a failed or cancelled answer to the client as an
// ordinary finished turn with no content: HTTP 200 and finish_reason "stop".
// The streaming reader has always reported a failure, on its "response.failed"
// event, and this is the same report for the path that does not stream.
//
// Only a status this gateway knows is not an answer is reported as one. A
// status a later API adds is logged and passed through, because calling an
// answer a gateway failure is worse than the empty turn this fixes, and an
// answer that does not say its status is left alone: the field is a document's
// to state, not this gateway's to require.
func openAIResponsesStatusError(resp *responses.Response) *CanonicalError {
	switch resp.Status {
	case responses.ResponseStatusCompleted, responses.ResponseStatusIncomplete, "":
		return nil
	case responses.ResponseStatusFailed:
		// Built the way the "response.failed" stream event builds it, so one
		// upstream failure reads the same whether or not it streamed.
		code := firstNonEmptyStr(string(resp.Error.Code), "upstream_error")
		return &CanonicalError{
			StatusCode: http.StatusBadGateway,
			Code:       code,
			Message:    scrubErrorMessage(firstNonEmptyStr(resp.Error.Message, "upstream response failed")),
			Retryable:  code == "server_error" || code == "rate_limit_exceeded",
		}
	case responses.ResponseStatusCancelled, responses.ResponseStatusQueued, responses.ResponseStatusInProgress:
		// Generation was stopped or has not finished. There is no error to
		// quote and nothing to retry: a new attempt would be a new request,
		// not another look at this one.
		return &CanonicalError{
			StatusCode: http.StatusBadGateway,
			Code:       "upstream_response_" + string(resp.Status),
			Message:    fmt.Sprintf("upstream response did not finish (status %q)", string(resp.Status)),
			Retryable:  false,
		}
	default:
		logger.Warnw("[Gateway] unrecognized OpenAI Responses status; passing the answer through",
			"response_id", resp.ID, "status", string(resp.Status))
		return nil
	}
}

func convertOpenAIResponsesResponse(resp *responses.Response) *CanonicalResponse {
	stop := StopEndTurn
	incomplete := resp.Status == responses.ResponseStatusIncomplete
	if incomplete {
		stop = mapOpenAIResponsesIncomplete(resp.IncompleteDetails.Reason, resp.ID)
	}
	out := &CanonicalResponse{
		ID:         resp.ID,
		Model:      string(resp.Model),
		StopReason: stop,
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
			// An answer that was cut short is cut short whatever it managed
			// to emit first, so an incomplete status outranks a tool call
			// here, as it already does on the streaming path.
			if !incomplete {
				out.StopReason = StopToolUse
			}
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
	res := usage.TokenUsage{
		InputTokens:     in,
		OutputTokens:    out,
		CacheReadTokens: cached,
		ReasoningTokens: reasoning,
	}
	res.Sanitize()
	return res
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
				stop = mapOpenAIResponsesIncomplete(ev.Response.IncompleteDetails.Reason, ev.Response.ID)
			}
			s.current = StreamEvent{
				Type:       EventUsage,
				ResponseID: ev.Response.ID,
				Model:      s.model,
				StopReason: stop,
				Usage:      &u,
			}
			return true
		case "response.failed":
			code := firstNonEmptyStr(string(ev.Response.Error.Code), "upstream_error")
			msg := scrubErrorMessage(firstNonEmptyStr(ev.Response.Error.Message, "upstream response failed"))
			s.current = StreamEvent{
				Type: EventError,
				Err: &CanonicalError{
					StatusCode: http.StatusBadGateway,
					Code:       code,
					Message:    msg,
					Retryable:  code == "server_error" || code == "rate_limit_exceeded",
				},
			}
			return true
		case "error":
			s.current = StreamEvent{
				Type: EventError,
				Err: &CanonicalError{
					StatusCode: http.StatusBadGateway,
					Code:       ev.Code,
					Message:    scrubErrorMessage(ev.Message),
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

// mapOpenAIResponsesIncomplete maps a Responses answer's
// incomplete_details.reason onto the IR.
//
// content_filter is the one reason that is not a truncation: generation was
// stopped by policy, which the other dialects spell "content_filter" (OpenAI
// chat), "refusal" (Anthropic) and SAFETY (Gemini), and which this gateway
// already writes back on the way out (openAIResponsesStatus). Reading it as
// StopMaxTokens tells a client to retry with a larger budget for an answer
// that will be refused again.
//
// Everything else is the answer being cut short: max_output_tokens and
// max_messages plainly, and steered too, where generation stopped at a safe
// boundary and a successor response carries the rest. That is the shape of
// Gemini's CONTINUATION, which #1059 mapped to StopMaxTokens. An unrecognized
// reason is read the same way, since an incomplete answer is cut short
// whatever stopped it, and StopEndTurn would call it finished.
// responseID is carried only so an unrecognized reason can be traced back to
// the answer it came from; the mapping itself does not depend on it.
func mapOpenAIResponsesIncomplete(reason string, responseID string) StopReason {
	switch reason {
	case "content_filter":
		return StopContentFilter
	case "max_output_tokens", "max_messages", "steered", "":
		// The reasons the Responses API documents apart from
		// content_filter, and the empty one an answer carrying no
		// incomplete_details leaves here.
		return StopMaxTokens
	default:
		logger.Warnw("[Gateway] unrecognized OpenAI Responses incomplete reason; reporting the answer as cut short",
			"reason", reason, "response_id", responseID)
		return StopMaxTokens
	}
}

func mapOpenAIFinishReason(r string) StopReason {
	switch r {
	case "length":
		return StopMaxTokens
	case "tool_calls", "function_call":
		return StopToolUse
	case "content_filter":
		return StopContentFilter
	case "stop":
		// A turn that finished normally, named here so the default arm is
		// left holding only values this gateway does not know.
		return StopEndTurn
	default:
		// See the note in mapAnthropicStopReason: an unmapped value defaults
		// to a finished turn, so it has to leave a trace or the next new
		// finish_reason is found by reading the SDK rather than from here.
		if r != "" {
			logger.Warnw("[Gateway] unmapped OpenAI finish_reason; treating the turn as finished", "finish_reason", r)
		}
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
	retryable := !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
	return &CanonicalError{
		StatusCode: http.StatusBadGateway,
		Code:       "upstream_error",
		Message:    scrubErrorMessage(err.Error()),
		Retryable:  retryable,
	}
}

func fallbackMediaType(m string) string {
	if m == "" {
		return "image/png"
	}
	return m
}

var secretRedactionRe = regexp.MustCompile(`(?i)(bearer\s+[a-z0-9._\-+/=]+|sk-[a-z0-9_\-]{8,}|AIza[0-9A-Za-z\-_]{16,}|ya29\.[0-9A-Za-z_\-.]+|amw_(?:llm|proxy)_[a-z0-9]+|[?&](?:key|api_key|token)=[^&\s"']+)`)

func scrubErrorMessage(msg string) string {
	msg = secretRedactionRe.ReplaceAllString(msg, "[redacted]")
	if len(msg) > 512 {
		cut := 512
		for cut > 0 && !utf8.RuneStart(msg[cut]) {
			cut--
		}
		msg = msg[:cut] + "..."
	}
	return msg
}
