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
	"net/http"
	"strings"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/oauth2adapt"
	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/bedrock"
	"github.com/anthropics/anthropic-sdk-go/option"
	"github.com/anthropics/anthropic-sdk-go/packages/ssestream"
	"github.com/anthropics/anthropic-sdk-go/vertex"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/usage"
	"golang.org/x/oauth2/google"
)

// buildAnthropicClient creates an official anthropic-sdk-go client supporting
// direct Anthropic, GCP Vertex AI Claude, and AWS Bedrock Claude. Retries are
// disabled so Agent Mesh's router owns failover, and ambient ANTHROPIC_API_KEY
// is never loaded implicitly.
func buildAnthropicClient(ctx context.Context, cfg api.GatewayProviderConfig, apiKey string, httpClient *http.Client, gcpCreds *auth.Credentials) (anthropic.Client, error) {
	opts := []option.RequestOption{
		option.WithHTTPClient(httpClient),
		option.WithMaxRetries(0),
	}
	switch cfg.Backend {
	case api.GatewayBackendVertex:
		region := cfg.Location
		if region == "" {
			region = "global"
		}
		if gcpCreds != nil {
			gCreds := &google.Credentials{
				ProjectID:   cfg.Project,
				TokenSource: oauth2adapt.TokenSourceFromTokenProvider(gcpCreds.TokenProvider),
			}
			opts = append(opts, vertex.WithCredentials(ctx, region, cfg.Project, gCreds))
		} else {
			opts = append(opts, vertex.WithGoogleAuth(ctx, region, cfg.Project))
		}
	case api.GatewayBackendBedrock:
		var awsOpts []func(*config.LoadOptions) error
		if cfg.AWSRegion != "" {
			awsOpts = append(awsOpts, config.WithRegion(cfg.AWSRegion))
		}
		if cfg.AWSProfile != "" {
			awsOpts = append(awsOpts, config.WithSharedConfigProfile(cfg.AWSProfile))
		}
		opts = append(opts, bedrock.WithLoadDefaultConfig(ctx, awsOpts...))
	default:
		if cfg.BaseURL != "" {
			opts = append(opts, option.WithBaseURL(strings.TrimRight(cfg.BaseURL, "/")))
		}
		if apiKey != "" {
			opts = append(opts, option.WithAPIKey(apiKey))
		} else {
			opts = append(opts, option.WithAPIKey("agentmesh-no-key"), option.WithHeaderDel("X-Api-Key"))
		}
	}
	return anthropic.NewClient(opts...), nil
}

func invokeAnthropic(ctx context.Context, client anthropic.Client, req *CanonicalRequest) (*CanonicalResponse, UpstreamStream, error) {
	params := buildAnthropicParams(req)
	if !req.Stream {
		msg, err := client.Messages.New(ctx, params)
		if err != nil {
			return nil, nil, classifyAnthropicError(err)
		}
		return convertAnthropicResponse(msg), nil, nil
	}
	stream := client.Messages.NewStreaming(ctx, params)
	return nil, &anthropicStream{stream: stream, model: req.Model}, nil
}

func buildAnthropicParams(req *CanonicalRequest) anthropic.MessageNewParams {
	maxTok := int64(4096)
	if req.MaxTokens != nil && *req.MaxTokens > 0 {
		maxTok = int64(*req.MaxTokens)
	}
	params := anthropic.MessageNewParams{
		Model:     anthropic.Model(req.Model),
		MaxTokens: maxTok,
	}
	if len(req.System) > 0 {
		for _, b := range req.System {
			if b.Text != "" {
				params.System = append(params.System, anthropic.TextBlockParam{Text: b.Text})
			}
		}
	}
	if req.Temperature != nil {
		params.Temperature = anthropic.Float(*req.Temperature)
	}
	if req.TopP != nil {
		params.TopP = anthropic.Float(*req.TopP)
	}
	if len(req.StopSequences) > 0 {
		params.StopSequences = req.StopSequences
	}
	if req.Reasoning != nil && req.Reasoning.BudgetToken > 0 {
		params.Thinking = anthropic.ThinkingConfigParamOfEnabled(int64(req.Reasoning.BudgetToken))
	}

	for _, m := range req.Messages {
		role := anthropic.MessageParamRoleUser
		if m.Role == "assistant" {
			role = anthropic.MessageParamRoleAssistant
		}
		var blocks []anthropic.ContentBlockParamUnion
		for _, b := range m.Content {
			switch b.Type {
			case ContentText:
				if b.Text != "" {
					blocks = append(blocks, anthropic.NewTextBlock(b.Text))
				}
			case ContentThinking:
				// Only pass thinking back to Anthropic when it carries a valid signature.
				if b.Thinking != "" && b.Signature != "" {
					blocks = append(blocks, anthropic.NewThinkingBlock(b.Signature, b.Thinking))
				}
			case ContentImage:
				blocks = append(blocks, anthropic.NewImageBlockBase64(
					fallbackMediaType(b.MediaType),
					base64.StdEncoding.EncodeToString(b.ImageData),
				))
			case ContentToolUse:
				var inp any
				if err := json.Unmarshal(b.ToolInput, &inp); err != nil || inp == nil {
					inp = map[string]any{}
				}
				blocks = append(blocks, anthropic.NewToolUseBlock(b.ToolID, inp, b.ToolName))
			case ContentToolResult:
				blocks = append(blocks, anthropic.NewToolResultBlock(b.ToolID, b.Text, b.IsError))
			}
		}
		if len(blocks) == 0 {
			continue
		}
		// Anthropic requires alternating user/assistant turns; merge consecutive same-role messages.
		if n := len(params.Messages); n > 0 && params.Messages[n-1].Role == role {
			params.Messages[n-1].Content = append(params.Messages[n-1].Content, blocks...)
		} else {
			params.Messages = append(params.Messages, anthropic.MessageParam{Role: role, Content: blocks})
		}
	}

	for _, t := range req.Tools {
		schema := anthropic.ToolInputSchemaParam{}
		if len(t.InputSchema) > 0 {
			var parsed struct {
				Properties any      `json:"properties"`
				Required   []string `json:"required"`
			}
			if err := json.Unmarshal(t.InputSchema, &parsed); err == nil {
				schema.Properties = parsed.Properties
				schema.Required = parsed.Required
			}
		}
		tp := anthropic.ToolParam{
			Name:        t.Name,
			InputSchema: schema,
		}
		if t.Description != "" {
			tp.Description = anthropic.String(t.Description)
		}
		params.Tools = append(params.Tools, anthropic.ToolUnionParam{OfTool: &tp})
	}
	return params
}

func convertAnthropicResponse(msg *anthropic.Message) *CanonicalResponse {
	out := &CanonicalResponse{
		ID:         msg.ID,
		Model:      string(msg.Model),
		StopReason: mapAnthropicStopReason(string(msg.StopReason)),
		Usage: usage.TokenUsage{
			InputTokens:         msg.Usage.InputTokens,
			OutputTokens:        msg.Usage.OutputTokens,
			CacheReadTokens:     msg.Usage.CacheReadInputTokens,
			CacheCreationTokens: msg.Usage.CacheCreationInputTokens,
		},
	}
	for _, b := range msg.Content {
		switch blk := b.AsAny().(type) {
		case anthropic.TextBlock:
			out.Content = append(out.Content, ContentBlock{Type: ContentText, Text: blk.Text})
		case anthropic.ThinkingBlock:
			out.Content = append(out.Content, ContentBlock{Type: ContentThinking, Thinking: blk.Thinking, Signature: blk.Signature})
		case anthropic.ToolUseBlock:
			inp := blk.Input
			if len(inp) == 0 {
				inp = json.RawMessage(`{}`)
			}
			out.Content = append(out.Content, ContentBlock{
				Type:      ContentToolUse,
				ToolID:    blk.ID,
				ToolName:  blk.Name,
				ToolInput: inp,
			})
		}
	}
	return out
}

type anthropicStream struct {
	stream      *ssestream.Stream[anthropic.MessageStreamEventUnion]
	model       string
	current     StreamEvent
	finishedErr error
}

func (s *anthropicStream) Next() bool {
	for s.stream.Next() {
		ev := s.stream.Current()
		switch v := ev.AsAny().(type) {
		case anthropic.MessageStartEvent:
			if v.Message.Model != "" {
				s.model = string(v.Message.Model)
			}
			u := usage.TokenUsage{
				InputTokens:         v.Message.Usage.InputTokens,
				OutputTokens:        v.Message.Usage.OutputTokens,
				CacheReadTokens:     v.Message.Usage.CacheReadInputTokens,
				CacheCreationTokens: v.Message.Usage.CacheCreationInputTokens,
			}
			s.current = StreamEvent{
				Type:       EventMessageStart,
				ResponseID: v.Message.ID,
				Model:      s.model,
				Usage:      &u,
			}
			return true
		case anthropic.ContentBlockStartEvent:
			se := StreamEvent{
				Type:       EventBlockStart,
				Model:      s.model,
				BlockIndex: int(v.Index),
			}
			switch cb := v.ContentBlock.AsAny().(type) {
			case anthropic.ThinkingBlock:
				se.BlockType = ContentThinking
			case anthropic.ToolUseBlock:
				se.BlockType = ContentToolUse
				se.ToolID = cb.ID
				se.ToolName = cb.Name
			default:
				se.BlockType = ContentText
			}
			s.current = se
			return true
		case anthropic.ContentBlockDeltaEvent:
			se := StreamEvent{
				Type:       EventDelta,
				Model:      s.model,
				BlockIndex: int(v.Index),
			}
			switch d := v.Delta.AsAny().(type) {
			case anthropic.TextDelta:
				se.BlockType = ContentText
				se.TextDelta = d.Text
			case anthropic.ThinkingDelta:
				se.BlockType = ContentThinking
				se.ThinkingDelta = d.Thinking
			case anthropic.SignatureDelta:
				se.BlockType = ContentThinking
				se.SignatureDelta = d.Signature
			case anthropic.InputJSONDelta:
				se.BlockType = ContentToolUse
				se.ToolArgDelta = d.PartialJSON
			default:
				continue
			}
			s.current = se
			return true
		case anthropic.ContentBlockStopEvent:
			s.current = StreamEvent{
				Type:       EventBlockStop,
				Model:      s.model,
				BlockIndex: int(v.Index),
			}
			return true
		case anthropic.MessageDeltaEvent:
			u := usage.TokenUsage{
				OutputTokens:        v.Usage.OutputTokens,
				InputTokens:         v.Usage.InputTokens,
				CacheReadTokens:     v.Usage.CacheReadInputTokens,
				CacheCreationTokens: v.Usage.CacheCreationInputTokens,
			}
			s.current = StreamEvent{
				Type:       EventMessageDelta,
				Model:      s.model,
				StopReason: mapAnthropicStopReason(string(v.Delta.StopReason)),
				Usage:      &u,
			}
			return true
		case anthropic.MessageStopEvent:
			s.current = StreamEvent{Type: EventMessageStop, Model: s.model}
			return true
		}
	}
	if err := s.stream.Err(); err != nil {
		s.finishedErr = classifyAnthropicError(err)
	}
	return false
}

func (s *anthropicStream) Event() StreamEvent { return s.current }
func (s *anthropicStream) Err() error         { return s.finishedErr }
func (s *anthropicStream) Close() error       { return s.stream.Close() }

func mapAnthropicStopReason(r string) StopReason {
	switch r {
	case "max_tokens":
		return StopMaxTokens
	case "tool_use":
		return StopToolUse
	default:
		return StopEndTurn
	}
}

func classifyAnthropicError(err error) error {
	var apiErr *anthropic.Error
	if errors.As(err, &apiErr) {
		return &CanonicalError{
			StatusCode: apiErr.StatusCode,
			Code:       anthropicErrorType(apiErr.StatusCode, ""),
			Message:    scrubErrorMessage(apiErr.Error()),
			Retryable:  IsRetryableStatus(apiErr.StatusCode) || apiErr.StatusCode == 529,
		}
	}
	return &CanonicalError{
		StatusCode: http.StatusBadGateway,
		Code:       "upstream_error",
		Message:    scrubErrorMessage(err.Error()),
		Retryable:  true,
	}
}
