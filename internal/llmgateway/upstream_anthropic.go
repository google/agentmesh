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

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/oauth2adapt"
	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/bedrock"
	"github.com/anthropics/anthropic-sdk-go/option"
	"github.com/anthropics/anthropic-sdk-go/packages/ssestream"
	"github.com/anthropics/anthropic-sdk-go/vertex"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/usage"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// buildAnthropicClient creates an official anthropic-sdk-go client supporting
// direct Anthropic, GCP Vertex AI Claude, and AWS Bedrock Claude. Retries are
// disabled so Agent Mesh's router owns failover, and ambient ANTHROPIC_API_KEY
// is never loaded implicitly.
func buildAnthropicClient(ctx context.Context, cfg api.GatewayProviderConfig, apiKey string, httpClient *http.Client, gcpCreds *auth.Credentials) (anthropic.Client, error) {
	opts := []option.RequestOption{
		option.WithoutEnvironmentDefaults(),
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
			if cfg.Auth == api.GatewayAuthBorderJWT {
				return anthropic.Client{}, fmt.Errorf("provider %q: border_jwt auth requires mesh border credentials (refusing ambient ADC fallback)", cfg.Name)
			}
			credCtx := context.WithValue(ctx, oauth2.HTTPClient, cloudCredentialHTTPClient())
			gCreds, err := google.FindDefaultCredentials(credCtx, "https://www.googleapis.com/auth/cloud-platform")
			if err != nil {
				return anthropic.Client{}, fmt.Errorf("vertex default credentials: %w", err)
			}
			opts = append(opts, vertex.WithCredentials(credCtx, region, cfg.Project, gCreds))
		}
	case api.GatewayBackendBedrock:
		if cfg.Auth == api.GatewayAuthBorderJWT {
			return anthropic.Client{}, fmt.Errorf("provider %q: border_jwt auth is not supported on bedrock backend (refusing ambient AWS credential fallback)", cfg.Name)
		}
		var awsOpts []func(*config.LoadOptions) error
		// Enforce FIPS TLS 1.3 on AWS STS/SSO credential hops when no custom
		// AWS CA bundle is configured. When AWS_CA_BUNDLE or profile ca_bundle
		// is set, aws-sdk-go-v2/config's resolveCustomCABundle requires its
		// internal *awshttp.BuildableClient (which already restricts TLS curves
		// to NIST curves when crypto/fips140.Enabled() and runs under
		// GODEBUG=fips140=only).
		if fipsmode.Active() && !hasAWSCustomCABundle(ctx, cfg.AWSProfile) {
			awsOpts = append(awsOpts, config.WithHTTPClient(cloudCredentialHTTPClient()))
		}
		if cfg.AWSRegion != "" {
			awsOpts = append(awsOpts, config.WithRegion(cfg.AWSRegion))
		}
		if cfg.AWSProfile != "" {
			awsOpts = append(awsOpts, config.WithSharedConfigProfile(cfg.AWSProfile))
		}
		awsCfg, err := config.LoadDefaultConfig(ctx, awsOpts...)
		if err != nil {
			return anthropic.Client{}, fmt.Errorf("bedrock AWS config: %w", err)
		}
		opts = append(opts, bedrock.WithConfig(awsCfg))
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

// hasAWSCustomCABundle reports whether AWS_CA_BUNDLE or the active shared
// config profile configures a custom CA bundle PEM file.
func hasAWSCustomCABundle(ctx context.Context, profile string) bool {
	envCfg, envErr := config.NewEnvConfig()
	if envErr == nil && envCfg.CustomCABundle != "" {
		return true
	}
	if profile == "" && envErr == nil {
		profile = envCfg.SharedConfigProfile
	}
	if profile == "" {
		profile = config.DefaultSharedConfigProfile
	}
	var sharedOpts []func(*config.LoadSharedConfigOptions)
	if envErr == nil && (envCfg.SharedConfigFile != "" || envCfg.SharedCredentialsFile != "") {
		sharedOpts = append(sharedOpts, func(o *config.LoadSharedConfigOptions) {
			if envCfg.SharedConfigFile != "" {
				o.ConfigFiles = []string{envCfg.SharedConfigFile}
			}
			if envCfg.SharedCredentialsFile != "" {
				o.CredentialsFiles = []string{envCfg.SharedCredentialsFile}
			}
		})
	}
	if sharedCfg, err := config.LoadSharedConfigProfile(ctx, profile, sharedOpts...); err == nil && sharedCfg.CustomCABundle != "" {
		return true
	}
	return false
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
	if len(req.StopSequences) > 0 {
		params.StopSequences = req.StopSequences
	}
	thinkingEnabled := false
	if req.Reasoning != nil {
		budget := 0
		if req.Reasoning.BudgetToken == nil {
			// Only a caller who named no budget falls back to effort. A
			// budget of zero asks for no thinking and a negative one leaves
			// the size to the model; reading either as "unnamed" would make
			// this think for a caller who asked it not to.
			switch strings.ToLower(req.Reasoning.Effort) {
			case "low":
				budget = 1024
			case "medium":
				budget = 4096
			case "high":
				budget = 16384
			}
		} else {
			budget = *req.Reasoning.BudgetToken
		}
		if budget > 0 {
			if int64(budget) >= maxTok {
				if req.MaxTokens == nil || *req.MaxTokens <= 0 {
					maxTok = int64(budget) + max(4096, maxTok)
					params.MaxTokens = maxTok
				} else {
					budget = int(maxTok) - 1
				}
			}
			if budget >= 1024 {
				params.Thinking = anthropic.ThinkingConfigParamOfEnabled(int64(budget))
				thinkingEnabled = true
			}
		}
	}
	// A caller that asked for a schema gets one. The OpenAI and Gemini legs
	// already forward this (upstream_openai.go, upstream_gemini.go); without
	// it here the same client gets prose back the moment routing picks
	// Anthropic, and finds out in its own JSON parser.
	if rf := req.ResponseFormat; rf != nil {
		switch rf.Type {
		case "json_schema":
			var schema map[string]any
			if len(rf.Schema) == 0 {
				logger.Warnw("[Gateway] json_schema response format carries no schema; sending the Anthropic request unconstrained", "model", req.Model, "schema_name", rf.SchemaName)
			} else if err := json.Unmarshal(rf.Schema, &schema); err != nil {
				// The error says where the schema is malformed, which is the
				// only thing that tells an operator what to fix. A bare array
				// or string is valid JSON and still lands here, so the line
				// says "not a JSON object" rather than "not valid JSON".
				logger.Warnw("[Gateway] json_schema response format is not a JSON object; sending the Anthropic request unconstrained", "model", req.Model, "schema_name", rf.SchemaName, "error", err)
			} else if len(schema) == 0 {
				// A schema of null parses to a nil map and one of {} to an
				// empty map. Neither constrains anything, and a nil map makes
				// the SDK drop output_config on marshal, because its fields
				// are omitzero -- so without this arm the request goes out
				// unconstrained and says nothing, which is the failure this
				// whole branch exists to remove.
				logger.Warnw("[Gateway] json_schema response format carries an empty schema; sending the Anthropic request unconstrained", "model", req.Model, "schema_name", rf.SchemaName)
			} else {
				// Anthropic has no name for the schema and ignores one, so
				// SchemaName is not carried over.
				//
				// The schema goes up as the caller wrote it. Anthropic's
				// schema rules reject some perfectly valid JSON Schema --
				// minimum and maximum, oneOf, not, nullable, and
				// additionalProperties set to anything but false -- with a 400
				// that is not retried and reaches the client. Such a request
				// used to come back 200 with prose. That is a deliberate
				// trade: a named 400 beats an answer that only fails later in
				// the caller's own parser, and rewriting a schema to fit would
				// send something other than what the caller asked for.
				params.OutputConfig = anthropic.OutputConfigParam{
					Format: anthropic.JSONOutputFormatParam{Schema: schema},
				}
			}
		case "json_object":
			// Anthropic's output format takes a schema and nothing else, so
			// "any JSON object" has no equivalent to send. Say so rather than
			// let the caller discover it from the answer.
			//
			// Info, not Warn: the arms above report a request an operator can
			// go and fix, while this one is a permanent gap between the two
			// protocols that fires on every call from a client configured in
			// a perfectly ordinary way. At Warn it would be the loudest line
			// in the log and the first one people learn to ignore.
			logger.Infow("[Gateway] Anthropic has no equivalent of json_object; sending the request unconstrained", "model", req.Model)
		}
	}

	// Anthropic rejects temperature and top_p when extended thinking is enabled.
	if !thinkingEnabled {
		if req.Temperature != nil {
			params.Temperature = anthropic.Float(*req.Temperature)
		}
		if req.TopP != nil {
			params.TopP = anthropic.Float(*req.TopP)
		}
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
			var full map[string]any
			if err := json.Unmarshal(t.InputSchema, &full); err == nil && full != nil {
				if props, ok := full["properties"]; ok {
					schema.Properties = props
					delete(full, "properties")
				}
				if rawReq, ok := full["required"]; ok {
					if arr, ok := rawReq.([]any); ok {
						for _, item := range arr {
							if s, ok := item.(string); ok {
								schema.Required = append(schema.Required, s)
							}
						}
					}
					delete(full, "required")
				}
				delete(full, "type")
				if len(full) > 0 {
					schema.ExtraFields = full
				}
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
	switch req.ToolChoice.Mode {
	case "auto":
		params.ToolChoice = anthropic.ToolChoiceUnionParam{OfAuto: &anthropic.ToolChoiceAutoParam{}}
	case "required":
		params.ToolChoice = anthropic.ToolChoiceUnionParam{OfAny: &anthropic.ToolChoiceAnyParam{}}
	case "none":
		params.ToolChoice = anthropic.ToolChoiceUnionParam{OfNone: &anthropic.ToolChoiceNoneParam{}}
	case "tool":
		if req.ToolChoice.Name != "" {
			params.ToolChoice = anthropic.ToolChoiceParamOfTool(req.ToolChoice.Name)
		}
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
	out.Usage.Sanitize()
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
			u.Sanitize()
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
			u.Sanitize()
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
	case "model_context_window_exceeded":
		// Anthropic ends a turn this way when generation stopped because the
		// model's context window filled up, not because the answer finished.
		// That is a truncation, the same termination the IR models as
		// StopMaxTokens and the other dialects spell "length" (OpenAI) and
		// MAX_TOKENS (Gemini). Leaving it in the default arm tells a
		// cross-protocol client a cut-off answer completed normally, which is
		// the defect fixed for Gemini CONTINUATION in #1059.
		return StopMaxTokens
	case "pause_turn":
		// pause_turn is the Anthropic analogue of Gemini CONTINUATION: the
		// SDK documents it as "we paused a long-running turn. You may provide
		// the response back as-is in a subsequent request to let the model
		// continue". The turn is cut short rather than finished, and the
		// gateway does not carry the paused message back to resume it, so a
		// client told "end_turn" here would treat a half-written answer as
		// the whole of it. That is the truncation the IR models as
		// StopMaxTokens, the same reasoning as CONTINUATION in #1059.
		return StopMaxTokens
	case "refusal":
		// Anthropic ends a turn with "refusal" when its own classifiers stop
		// generation. That is the same termination the IR models as
		// StopContentFilter (OpenAI "content_filter", Gemini SAFETY /
		// RECITATION); folding it into StopEndTurn would tell a cross-protocol
		// client the answer completed normally.
		return StopContentFilter
	case "end_turn", "stop_sequence":
		// The two ways an Anthropic turn finishes normally: the model stopped
		// on its own, or it ran into a caller-supplied stop sequence. Both
		// are named here rather than left to the default arm, which now
		// reports anything it is handed.
		return StopEndTurn
	default:
		// Whatever reaches here is a stop reason this gateway does not know,
		// since normal completion is handled above. Three unmapped reasons
		// have already been found by reading the provider's SDK rather than
		// from a signal here (#1021, #1059 and #1118), so say so once per
		// response: the next one is then a log line instead of a client being
		// told a cut-off answer is complete.
		if r != "" {
			logger.Warnw("[Gateway] unmapped Anthropic stop_reason; treating the turn as finished", "stop_reason", r)
		}
		return StopEndTurn
	}
}

func classifyAnthropicError(err error) error {
	var apiErr *anthropic.Error
	if errors.As(err, &apiErr) {
		var parsed struct {
			Error struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal([]byte(apiErr.RawJSON()), &parsed)
		msg := firstNonEmptyStr(parsed.Error.Message, fmt.Sprintf("upstream anthropic error (%d)", apiErr.StatusCode))
		return &CanonicalError{
			StatusCode: apiErr.StatusCode,
			Code:       anthropicErrorType(apiErr.StatusCode, parsed.Error.Type),
			Message:    scrubErrorMessage(msg),
			Retryable:  IsRetryableStatus(apiErr.StatusCode) || apiErr.StatusCode == 529,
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
