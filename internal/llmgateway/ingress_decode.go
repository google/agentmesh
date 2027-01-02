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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/agentmesh/api"
	"google.golang.org/genai"
)

// DecodeRequest parses an incoming JSON request body from any of the four
// supported ingress wire dialects into a CanonicalRequest.
func DecodeRequest(protocol, pathModel string, body []byte) (*CanonicalRequest, error) {
	switch protocol {
	case api.GatewayProtocolOpenAIChat:
		return decodeOpenAIChatRequest(body)
	case api.GatewayProtocolOpenAIResponses:
		return decodeOpenAIResponsesRequest(body)
	case api.GatewayProtocolAnthropic:
		return decodeAnthropicRequest(body)
	case api.GatewayProtocolGemini:
		return decodeGeminiRequest(pathModel, body)
	default:
		return nil, &CanonicalError{
			StatusCode: http.StatusBadRequest,
			Code:       "unsupported_protocol",
			Message:    fmt.Sprintf("unsupported ingress protocol %q", protocol),
		}
	}
}

// --- OpenAI Chat Completions (/v1/chat/completions, /v1/completions) ---

type oaiChatReq struct {
	Model               string             `json:"model"`
	Stream              bool               `json:"stream"`
	Messages            []oaiChatMsg       `json:"messages"`
	Prompt              json.RawMessage    `json:"prompt"` // legacy /v1/completions
	Tools               []oaiChatTool      `json:"tools"`
	ToolChoice          json.RawMessage    `json:"tool_choice"`
	MaxTokens           *int               `json:"max_tokens"`
	MaxCompletionTokens *int               `json:"max_completion_tokens"`
	Temperature         *float64           `json:"temperature"`
	TopP                *float64           `json:"top_p"`
	Stop                json.RawMessage    `json:"stop"`
	ReasoningEffort     string             `json:"reasoning_effort"`
	ResponseFormat      *oaiResponseFormat `json:"response_format"`
}

type oaiChatMsg struct {
	Role             string            `json:"role"`
	Content          json.RawMessage   `json:"content"`
	ReasoningContent string            `json:"reasoning_content"`
	ToolCalls        []oaiChatToolCall `json:"tool_calls"`
	ToolCallID       string            `json:"tool_call_id"`
	Name             string            `json:"name"`
}

type oaiChatToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type oaiChatTool struct {
	Type     string `json:"type"`
	Function struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Parameters  json.RawMessage `json:"parameters"`
	} `json:"function"`
}

type oaiResponseFormat struct {
	Type       string `json:"type"`
	JSONSchema *struct {
		Name   string          `json:"name"`
		Schema json.RawMessage `json:"schema"`
	} `json:"json_schema"`
}

func decodeOpenAIChatRequest(body []byte) (*CanonicalRequest, error) {
	var raw oaiChatReq
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, badRequest("invalid OpenAI JSON body: " + err.Error())
	}
	if strings.TrimSpace(raw.Model) == "" {
		return nil, badRequest("missing required field: model")
	}

	req := &CanonicalRequest{
		Model:       raw.Model,
		Stream:      raw.Stream,
		MaxTokens:   raw.MaxCompletionTokens,
		Temperature: raw.Temperature,
		TopP:        raw.TopP,
	}
	if req.MaxTokens == nil {
		req.MaxTokens = raw.MaxTokens
	}
	if raw.ReasoningEffort != "" {
		req.Reasoning = &ReasoningConfig{Effort: raw.ReasoningEffort}
	}
	if len(raw.Stop) > 0 {
		req.StopSequences = parseStringOrSlice(raw.Stop)
	}
	if raw.ResponseFormat != nil {
		rf := &ResponseFormat{Type: raw.ResponseFormat.Type}
		if raw.ResponseFormat.JSONSchema != nil {
			rf.SchemaName = raw.ResponseFormat.JSONSchema.Name
			rf.Schema = raw.ResponseFormat.JSONSchema.Schema
		}
		req.ResponseFormat = rf
	}

	// Legacy /v1/completions prompt fallback.
	if len(raw.Messages) == 0 && len(raw.Prompt) > 0 {
		for _, p := range parseStringOrSlice(raw.Prompt) {
			req.Messages = append(req.Messages, Message{
				Role:    "user",
				Content: []ContentBlock{{Type: ContentText, Text: p}},
			})
		}
	}

	for _, m := range raw.Messages {
		blocks, err := decodeOpenAIContent(m.Content)
		if err != nil {
			return nil, err
		}
		switch m.Role {
		case "system", "developer":
			req.System = append(req.System, blocks...)
		case "tool":
			req.Messages = append(req.Messages, Message{
				Role: "tool",
				Content: []ContentBlock{{
					Type:     ContentToolResult,
					ToolID:   m.ToolCallID,
					ToolName: m.Name,
					Text:     joinTextBlocks(blocks),
				}},
			})
		case "assistant":
			var out []ContentBlock
			if m.ReasoningContent != "" {
				out = append(out, ContentBlock{Type: ContentThinking, Thinking: m.ReasoningContent})
			}
			out = append(out, blocks...)
			for _, tc := range m.ToolCalls {
				args := json.RawMessage(tc.Function.Arguments)
				if len(args) == 0 || !json.Valid(args) {
					args = json.RawMessage(`{}`)
				}
				out = append(out, ContentBlock{
					Type:      ContentToolUse,
					ToolID:    tc.ID,
					ToolName:  tc.Function.Name,
					ToolInput: args,
				})
			}
			req.Messages = append(req.Messages, Message{Role: "assistant", Content: out})
		default:
			req.Messages = append(req.Messages, Message{Role: "user", Content: blocks})
		}
	}

	for _, t := range raw.Tools {
		if t.Type != "" && t.Type != "function" {
			continue
		}
		req.Tools = append(req.Tools, ToolDefinition{
			Name:        t.Function.Name,
			Description: t.Function.Description,
			InputSchema: t.Function.Parameters,
		})
	}
	if len(raw.ToolChoice) > 0 {
		req.ToolChoice = decodeOpenAIToolChoice(raw.ToolChoice)
	}
	return req, nil
}

func decodeOpenAIContent(raw json.RawMessage) ([]ContentBlock, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if s == "" {
			return nil, nil
		}
		return []ContentBlock{{Type: ContentText, Text: s}}, nil
	}
	var parts []struct {
		Type     string          `json:"type"`
		Text     string          `json:"text"`
		ImageURL json.RawMessage `json:"image_url"`
	}
	if err := json.Unmarshal(raw, &parts); err != nil {
		return nil, badRequest("invalid message content: " + err.Error())
	}
	out := make([]ContentBlock, 0, len(parts))
	for _, p := range parts {
		switch p.Type {
		case "text", "input_text", "output_text":
			out = append(out, ContentBlock{Type: ContentText, Text: p.Text})
		case "image_url", "input_image":
			if len(p.ImageURL) == 0 || string(p.ImageURL) == "null" {
				continue
			}
			var rawURL string
			if err := json.Unmarshal(p.ImageURL, &rawURL); err != nil {
				var obj struct {
					URL string `json:"url"`
				}
				if err := json.Unmarshal(p.ImageURL, &obj); err != nil {
					return nil, badRequest("invalid image_url field")
				}
				rawURL = obj.URL
			}
			if rawURL == "" {
				continue
			}
			mediaType, imgBytes, err := decodeDataImageURI(rawURL)
			if err != nil {
				return nil, err
			}
			out = append(out, ContentBlock{Type: ContentImage, MediaType: mediaType, ImageData: imgBytes})
		}
	}
	return out, nil
}

// decodeDataImageURI enforces SSRF safety: only inline data: URIs are accepted
// during cross-protocol translation; remote HTTP(S) image URLs are rejected so
// the gateway never fetches attacker-supplied URLs.
func decodeDataImageURI(raw string) (string, []byte, error) {
	if !strings.HasPrefix(raw, "data:") {
		return "", nil, badRequest("remote image URLs are not permitted during cross-protocol translation; use data: base64 URIs")
	}
	meta, payload, ok := strings.Cut(strings.TrimPrefix(raw, "data:"), ",")
	if !ok {
		return "", nil, badRequest("malformed data URI for image")
	}
	mediaType := strings.TrimSuffix(meta, ";base64")
	if mediaType == "" {
		mediaType = "image/png"
	}
	decoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return "", nil, badRequest("invalid base64 image data")
	}
	return mediaType, decoded, nil
}

// --- OpenAI Responses API (/v1/responses, /responses) ---

type oaiResponsesReq struct {
	Model              string          `json:"model"`
	Stream             bool            `json:"stream"`
	Instructions       string          `json:"instructions"`
	Input              json.RawMessage `json:"input"`
	Tools              []oaiRespTool   `json:"tools"`
	ToolChoice         json.RawMessage `json:"tool_choice"`
	MaxOutputTokens    *int            `json:"max_output_tokens"`
	Temperature        *float64        `json:"temperature"`
	TopP               *float64        `json:"top_p"`
	PreviousResponseID string          `json:"previous_response_id"`
	Store              *bool           `json:"store"`
	Reasoning          *struct {
		Effort string `json:"effort"`
	} `json:"reasoning"`
}

type oaiRespTool struct {
	Type        string          `json:"type"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
}

func decodeOpenAIResponsesRequest(body []byte) (*CanonicalRequest, error) {
	var raw oaiResponsesReq
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, badRequest("invalid OpenAI Responses JSON body: " + err.Error())
	}
	if strings.TrimSpace(raw.Model) == "" {
		return nil, badRequest("missing required field: model")
	}
	req := &CanonicalRequest{
		Model:              raw.Model,
		Stream:             raw.Stream,
		MaxTokens:          raw.MaxOutputTokens,
		Temperature:        raw.Temperature,
		TopP:               raw.TopP,
		PreviousResponseID: raw.PreviousResponseID,
		Store:              raw.Store,
	}
	if raw.Instructions != "" {
		req.System = append(req.System, ContentBlock{Type: ContentText, Text: raw.Instructions})
	}
	if raw.Reasoning != nil && raw.Reasoning.Effort != "" {
		req.Reasoning = &ReasoningConfig{Effort: raw.Reasoning.Effort}
	}

	if len(raw.Input) > 0 && string(raw.Input) != "null" {
		var s string
		if err := json.Unmarshal(raw.Input, &s); err == nil {
			req.Messages = append(req.Messages, Message{
				Role:    "user",
				Content: []ContentBlock{{Type: ContentText, Text: s}},
			})
		} else {
			var items []json.RawMessage
			if err := json.Unmarshal(raw.Input, &items); err != nil {
				return nil, badRequest("invalid responses input: " + err.Error())
			}
			for _, itemRaw := range items {
				var item struct {
					Type      string          `json:"type"`
					Role      string          `json:"role"`
					Content   json.RawMessage `json:"content"`
					CallID    string          `json:"call_id"`
					Name      string          `json:"name"`
					Arguments string          `json:"arguments"`
					Output    json.RawMessage `json:"output"`
				}
				if err := json.Unmarshal(itemRaw, &item); err != nil {
					return nil, badRequest("invalid responses input item: " + err.Error())
				}
				switch item.Type {
				case "reasoning":
					// Historical reasoning items do not map to user messages.
					continue
				case "function_call":
					args := json.RawMessage(item.Arguments)
					if len(args) == 0 || !json.Valid(args) {
						args = json.RawMessage(`{}`)
					}
					req.Messages = append(req.Messages, Message{
						Role: "assistant",
						Content: []ContentBlock{{
							Type:      ContentToolUse,
							ToolID:    item.CallID,
							ToolName:  item.Name,
							ToolInput: args,
						}},
					})
				case "function_call_output":
					outText := extractJSONStringOrRaw(item.Output)
					req.Messages = append(req.Messages, Message{
						Role: "tool",
						Content: []ContentBlock{{
							Type:   ContentToolResult,
							ToolID: item.CallID,
							Text:   outText,
						}},
					})
				default:
					blocks, err := decodeOpenAIContent(item.Content)
					if err != nil {
						return nil, err
					}
					role := item.Role
					if role == "" {
						role = "user"
					}
					if role == "system" || role == "developer" {
						req.System = append(req.System, blocks...)
					} else {
						req.Messages = append(req.Messages, Message{Role: role, Content: blocks})
					}
				}
			}
		}
	}

	for _, t := range raw.Tools {
		if t.Type != "" && t.Type != "function" {
			continue
		}
		req.Tools = append(req.Tools, ToolDefinition{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: t.Parameters,
		})
	}
	if len(raw.ToolChoice) > 0 {
		req.ToolChoice = decodeOpenAIToolChoice(raw.ToolChoice)
	}
	return req, nil
}

// --- Anthropic Messages API (/v1/messages) ---

type anthropicReq struct {
	Model         string          `json:"model"`
	Stream        bool            `json:"stream"`
	MaxTokens     *int            `json:"max_tokens"`
	System        json.RawMessage `json:"system"`
	Messages      []anthropicMsg  `json:"messages"`
	Tools         []anthropicTool `json:"tools"`
	ToolChoice    json.RawMessage `json:"tool_choice"`
	Temperature   *float64        `json:"temperature"`
	TopP          *float64        `json:"top_p"`
	StopSequences []string        `json:"stop_sequences"`
	Thinking      *struct {
		Type string `json:"type"`
		// A pointer, so that thinking enabled without a budget stays
		// distinct from a budget of zero, which asks for no thinking.
		BudgetTokens *int `json:"budget_tokens"`
	} `json:"thinking"`
	OutputConfig *struct {
		// Anthropic carries a structured-output request here, with the
		// schema beside its type and no name for it. Effort is a separate
		// ask about how hard to work and is not a response format, so it
		// is not read here.
		Format *struct {
			Type   string          `json:"type"`
			Schema json.RawMessage `json:"schema"`
		} `json:"format"`
	} `json:"output_config"`
}

type anthropicMsg struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type anthropicTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

func decodeAnthropicRequest(body []byte) (*CanonicalRequest, error) {
	var raw anthropicReq
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, badRequest("invalid Anthropic JSON body: " + err.Error())
	}
	if strings.TrimSpace(raw.Model) == "" {
		return nil, badRequest("missing required field: model")
	}
	req := &CanonicalRequest{
		Model:         raw.Model,
		Stream:        raw.Stream,
		MaxTokens:     raw.MaxTokens,
		Temperature:   raw.Temperature,
		TopP:          raw.TopP,
		StopSequences: raw.StopSequences,
	}
	if raw.Thinking != nil && raw.Thinking.Type == "enabled" {
		req.Reasoning = &ReasoningConfig{BudgetToken: raw.Thinking.BudgetTokens}
	}
	if raw.OutputConfig != nil && raw.OutputConfig.Format != nil {
		format := raw.OutputConfig.Format.Type
		if format == "" && len(raw.OutputConfig.Format.Schema) > 0 {
			// json_schema is the only output format Anthropic has, and the
			// API treats the field as defaulting to it, so a client that
			// left it out still asked for a schema.
			format = "json_schema"
		}
		// An empty format object names no type and carries no schema, so
		// there is no request in it to carry. Defaulting it to json_schema
		// would invent one, and the builders would go on to send a schema
		// format with no schema -- a request the upstream rejects, which no
		// client asked this gateway to make.
		if format != "" {
			// Anthropic has no name for the schema. The builders that need
			// one supply their own default rather than send a nameless
			// request.
			req.ResponseFormat = &ResponseFormat{Type: format, Schema: raw.OutputConfig.Format.Schema}
		}
	}
	if len(raw.System) > 0 && string(raw.System) != "null" {
		blocks, err := decodeAnthropicBlocks(raw.System)
		if err != nil {
			return nil, err
		}
		req.System = blocks
	}
	for _, m := range raw.Messages {
		blocks, err := decodeAnthropicBlocks(m.Content)
		if err != nil {
			return nil, err
		}
		req.Messages = append(req.Messages, Message{Role: m.Role, Content: blocks})
	}
	for _, t := range raw.Tools {
		req.Tools = append(req.Tools, ToolDefinition(t))
	}
	if len(raw.ToolChoice) > 0 {
		var tc struct {
			Type string `json:"type"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(raw.ToolChoice, &tc); err == nil {
			switch tc.Type {
			case "auto":
				req.ToolChoice = ToolChoice{Mode: "auto"}
			case "none":
				req.ToolChoice = ToolChoice{Mode: "none"}
			case "any":
				req.ToolChoice = ToolChoice{Mode: "required"}
			case "tool":
				req.ToolChoice = ToolChoice{Mode: "tool", Name: tc.Name}
			}
		}
	}
	return req, nil
}

func decodeAnthropicBlocks(raw json.RawMessage) ([]ContentBlock, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if s == "" {
			return nil, nil
		}
		return []ContentBlock{{Type: ContentText, Text: s}}, nil
	}
	var blocks []struct {
		Type      string          `json:"type"`
		Text      string          `json:"text"`
		Thinking  string          `json:"thinking"`
		Signature string          `json:"signature"`
		ID        string          `json:"id"`
		Name      string          `json:"name"`
		Input     json.RawMessage `json:"input"`
		ToolUseID string          `json:"tool_use_id"`
		Content   json.RawMessage `json:"content"`
		IsError   bool            `json:"is_error"`
		Source    *struct {
			Type      string `json:"type"`
			MediaType string `json:"media_type"`
			Data      string `json:"data"`
		} `json:"source"`
	}
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return nil, badRequest("invalid Anthropic content blocks: " + err.Error())
	}
	out := make([]ContentBlock, 0, len(blocks))
	for _, b := range blocks {
		switch b.Type {
		case "text":
			out = append(out, ContentBlock{Type: ContentText, Text: b.Text})
		case "thinking":
			out = append(out, ContentBlock{Type: ContentThinking, Thinking: b.Thinking, Signature: b.Signature})
		case "image":
			if b.Source == nil || b.Source.Type != "base64" {
				return nil, badRequest("only base64 inline images are supported during cross-protocol translation")
			}
			decoded, err := base64.StdEncoding.DecodeString(b.Source.Data)
			if err != nil {
				return nil, badRequest("invalid base64 image block")
			}
			out = append(out, ContentBlock{Type: ContentImage, MediaType: b.Source.MediaType, ImageData: decoded})
		case "tool_use":
			inp := b.Input
			if len(inp) == 0 {
				inp = json.RawMessage(`{}`)
			}
			out = append(out, ContentBlock{Type: ContentToolUse, ToolID: b.ID, ToolName: b.Name, ToolInput: inp})
		case "tool_result":
			var resultText string
			if len(b.Content) > 0 {
				if sub, err := decodeAnthropicBlocks(b.Content); err == nil {
					resultText = joinTextBlocks(sub)
				} else {
					resultText = extractJSONStringOrRaw(b.Content)
				}
			}
			out = append(out, ContentBlock{
				Type:    ContentToolResult,
				ToolID:  b.ToolUseID,
				Text:    resultText,
				IsError: b.IsError,
			})
		}
	}
	return out, nil
}

// --- Google Gemini GenAI REST API (/v1beta/models/{model}:generateContent) ---

type geminiWireRequest struct {
	Contents          []*genai.Content        `json:"contents"`
	SystemInstruction *genai.Content          `json:"systemInstruction,omitempty"`
	Tools             []geminiWireTool        `json:"tools,omitempty"`
	ToolConfig        json.RawMessage         `json:"toolConfig,omitempty"`
	GenerationConfig  *genai.GenerationConfig `json:"generationConfig,omitempty"`
}

// geminiWireTool decodes Gemini REST tool declarations without going through
// genai.Schema's strict int64 fields, because ProtoJSON clients encode int64
// schema bounds (maxItems, minItems, maxLength, ...) as JSON strings.
type geminiWireTool struct {
	FunctionDeclarations []geminiWireFunctionDeclaration `json:"functionDeclarations,omitempty"`
}

type geminiWireFunctionDeclaration struct {
	Name                 string          `json:"name,omitempty"`
	Description          string          `json:"description,omitempty"`
	Parameters           json.RawMessage `json:"parameters,omitempty"`
	ParametersJSONSchema json.RawMessage `json:"parametersJsonSchema,omitempty"`
}

func decodeGeminiRequest(pathModel string, body []byte) (*CanonicalRequest, error) {
	var raw geminiWireRequest
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, badRequest("invalid Gemini JSON body: " + err.Error())
	}
	if strings.TrimSpace(pathModel) == "" {
		return nil, badRequest("missing model in Gemini path")
	}
	req := &CanonicalRequest{Model: pathModel}
	if raw.SystemInstruction != nil {
		for _, p := range raw.SystemInstruction.Parts {
			if p != nil && p.Text != "" {
				req.System = append(req.System, ContentBlock{Type: ContentText, Text: p.Text})
			}
		}
	}
	if gc := raw.GenerationConfig; gc != nil {
		if gc.MaxOutputTokens > 0 {
			v := int(gc.MaxOutputTokens)
			req.MaxTokens = &v
		}
		if gc.Temperature != nil {
			v := float64(*gc.Temperature)
			req.Temperature = &v
		}
		if gc.TopP != nil {
			v := float64(*gc.TopP)
			req.TopP = &v
		}
		if len(gc.StopSequences) > 0 {
			req.StopSequences = gc.StopSequences
		}
		if gc.ThinkingConfig != nil && gc.ThinkingConfig.ThinkingBudget != nil {
			budget := int(*gc.ThinkingConfig.ThinkingBudget)
			req.Reasoning = &ReasoningConfig{BudgetToken: &budget}
		}
	}

	callIdx := 0
	callIDsByName := map[string][]string{}
	for _, c := range raw.Contents {
		if c == nil {
			continue
		}
		role := "user"
		if c.Role == "model" {
			role = "assistant"
		}
		var blocks []ContentBlock
		for _, p := range c.Parts {
			if p == nil {
				continue
			}
			switch {
			case p.Thought && p.Text != "":
				blocks = append(blocks, ContentBlock{
					Type:             ContentThinking,
					Thinking:         p.Text,
					ThoughtSignature: p.ThoughtSignature,
				})
			case p.Text != "":
				blocks = append(blocks, ContentBlock{Type: ContentText, Text: p.Text})
			case p.InlineData != nil:
				if p.InlineData.MIMEType != "" && !strings.HasPrefix(strings.ToLower(p.InlineData.MIMEType), "image/") {
					return nil, badRequest(fmt.Sprintf("unsupported inlineData mimeType %q during cross-protocol translation (images only)", p.InlineData.MIMEType))
				}
				blocks = append(blocks, ContentBlock{
					Type:      ContentImage,
					MediaType: p.InlineData.MIMEType,
					ImageData: p.InlineData.Data,
				})
			case p.FileData != nil:
				return nil, badRequest("Gemini fileData URIs are not supported during cross-protocol translation")
			case p.FunctionCall != nil:
				callIdx++
				id := p.FunctionCall.ID
				if id == "" {
					id = fmt.Sprintf("call_%d", callIdx)
				}
				callIDsByName[p.FunctionCall.Name] = append(callIDsByName[p.FunctionCall.Name], id)
				args, _ := json.Marshal(p.FunctionCall.Args)
				if len(args) == 0 || string(args) == "null" {
					args = json.RawMessage(`{}`)
				}
				blocks = append(blocks, ContentBlock{
					Type:             ContentToolUse,
					ToolID:           id,
					ToolName:         p.FunctionCall.Name,
					ToolInput:        args,
					ThoughtSignature: p.ThoughtSignature,
				})
			case p.FunctionResponse != nil:
				respID := p.FunctionResponse.ID
				if respID == "" {
					if q := callIDsByName[p.FunctionResponse.Name]; len(q) > 0 {
						respID = q[0]
						callIDsByName[p.FunctionResponse.Name] = q[1:]
					} else {
						callIdx++
						respID = fmt.Sprintf("call_%d", callIdx)
					}
				}
				respBytes, _ := json.Marshal(p.FunctionResponse.Response)
				blocks = append(blocks, ContentBlock{
					Type:     ContentToolResult,
					ToolID:   respID,
					ToolName: p.FunctionResponse.Name,
					Text:     string(respBytes),
				})
			}
		}
		if len(blocks) > 0 {
			req.Messages = append(req.Messages, Message{Role: role, Content: blocks})
		}
	}
	if len(raw.ToolConfig) > 0 && string(raw.ToolConfig) != "null" {
		var tc struct {
			FunctionCallingConfig *struct {
				Mode                 string   `json:"mode"`
				AllowedFunctionNames []string `json:"allowedFunctionNames"`
			} `json:"functionCallingConfig"`
		}
		if err := json.Unmarshal(raw.ToolConfig, &tc); err == nil && tc.FunctionCallingConfig != nil {
			switch strings.ToUpper(tc.FunctionCallingConfig.Mode) {
			case "NONE":
				req.ToolChoice = ToolChoice{Mode: "none"}
			case "ANY":
				if len(tc.FunctionCallingConfig.AllowedFunctionNames) == 1 {
					req.ToolChoice = ToolChoice{Mode: "tool", Name: tc.FunctionCallingConfig.AllowedFunctionNames[0]}
				} else {
					req.ToolChoice = ToolChoice{Mode: "required"}
				}
			case "AUTO":
				req.ToolChoice = ToolChoice{Mode: "auto"}
			}
		}
	}

	for _, t := range raw.Tools {
		for _, fd := range t.FunctionDeclarations {
			if strings.TrimSpace(fd.Name) == "" {
				continue
			}
			var schemaBytes json.RawMessage
			if len(fd.ParametersJSONSchema) > 0 && string(fd.ParametersJSONSchema) != "null" {
				schemaBytes = normalizeGeminiSchemaToJSONSchema(fd.ParametersJSONSchema)
			} else if len(fd.Parameters) > 0 && string(fd.Parameters) != "null" {
				schemaBytes = normalizeGeminiSchemaToJSONSchema(fd.Parameters)
			}
			req.Tools = append(req.Tools, ToolDefinition{
				Name:        fd.Name,
				Description: fd.Description,
				InputSchema: schemaBytes,
			})
		}
	}
	return req, nil
}

// normalizeGeminiSchemaToJSONSchema translates Gemini's OpenAPI/ProtoJSON
// Schema dialect (uppercase TYPE enums and string-encoded int64 bounds like
// maxItems: "12") into standard JSON Schema accepted by OpenAI and Anthropic.
func normalizeGeminiSchemaToJSONSchema(raw json.RawMessage) json.RawMessage {
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return raw
	}
	normalized := normalizeGeminiSchemaNode(parsed)
	out, err := json.Marshal(normalized)
	if err != nil {
		return raw
	}
	return out
}

func normalizeGeminiSchemaNode(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			switch k {
			case "type":
				if s, ok := val.(string); ok {
					switch strings.ToUpper(s) {
					case "OBJECT", "STRING", "INTEGER", "NUMBER", "BOOLEAN", "ARRAY", "NULL":
						out[k] = strings.ToLower(s)
						continue
					}
				}
			case "maxItems", "minItems", "maxLength", "minLength", "maxProperties", "minProperties":
				if s, ok := val.(string); ok {
					if n, err := strconv.ParseInt(s, 10, 64); err == nil {
						out[k] = n
						continue
					}
				}
			}
			out[k] = normalizeGeminiSchemaNode(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = normalizeGeminiSchemaNode(item)
		}
		return out
	default:
		return v
	}
}

// --- shared decode helpers ---

func decodeOpenAIToolChoice(raw json.RawMessage) ToolChoice {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return ToolChoice{Mode: s}
	}
	var obj struct {
		Type     string `json:"type"`
		Name     string `json:"name"`
		Function *struct {
			Name string `json:"name"`
		} `json:"function"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil {
		if obj.Function != nil && obj.Function.Name != "" {
			return ToolChoice{Mode: "tool", Name: obj.Function.Name}
		}
		if obj.Name != "" {
			return ToolChoice{Mode: "tool", Name: obj.Name}
		}
	}
	return ToolChoice{}
}

func parseStringOrSlice(raw json.RawMessage) []string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return []string{s}
	}
	var ss []string
	if err := json.Unmarshal(raw, &ss); err == nil {
		return ss
	}
	return nil
}

func extractJSONStringOrRaw(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return string(raw)
}

func joinTextBlocks(blocks []ContentBlock) string {
	var sb strings.Builder
	for _, b := range blocks {
		if b.Type == ContentText && b.Text != "" {
			if sb.Len() > 0 {
				sb.WriteByte('\n')
			}
			sb.WriteString(b.Text)
		}
	}
	return sb.String()
}

func badRequest(msg string) error {
	return &CanonicalError{
		StatusCode: http.StatusBadRequest,
		Code:       "invalid_request_error",
		Message:    msg,
	}
}
