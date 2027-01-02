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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"github.com/anthropics/anthropic-sdk-go/option"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/usage"
)

// passthroughHeaderAllowlist restricts forwarded client headers to safe
// protocol-specific values (never cookies, arbitrary auth, or IDE tokens).
var passthroughHeaderAllowlist = map[string]bool{
	"content-type":      true,
	"accept":            true,
	"anthropic-version": true,
	"anthropic-beta":    true,
	"openai-beta":       true,
}

type passthroughResult struct {
	status      int
	servedModel string
	usage       usage.TokenUsage
	ttftMs      int64
	retryable   bool
	committed   bool
	err         error
}

// serveNativePassthrough executes the zero-loss fast path when ingressProtocol
// matches target.Protocol (including Anthropic -> Vertex/Bedrock Claude via
// official anthropic-sdk-go middleware).
func serveNativePassthrough(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	ingressProtocol string,
	target resolvedTarget,
	rawBody []byte,
	passthroughAuth string,
	httpClient *http.Client,
	gcpCreds *auth.Credentials,
	start time.Time,
	lastAttempt bool,
) passthroughResult {
	mutatedBody := rewritePassthroughBody(ingressProtocol, rawBody, target.model, target.trustZone == api.TrustZonePrivate)

	// Special zero-loss private cloud fast path: Anthropic ingress -> Vertex or Bedrock Claude
	// via official anthropic-sdk-go request middleware (preserves cache_control, thinking signatures, beta flags).
	if ingressProtocol == api.GatewayProtocolAnthropic &&
		(target.cfg.Backend == api.GatewayBackendVertex || target.cfg.Backend == api.GatewayBackendBedrock) {
		return serveAnthropicCloudPassthrough(ctx, w, r, target, mutatedBody, httpClient, gcpCreds, start, lastAttempt)
	}

	upstreamURL, err := buildPassthroughURL(r, ingressProtocol, target)
	if err != nil {
		return passthroughResult{status: http.StatusBadGateway, err: err}
	}

	upReq, err := http.NewRequestWithContext(ctx, r.Method, upstreamURL, bytes.NewReader(mutatedBody))
	if err != nil {
		return passthroughResult{status: http.StatusBadGateway, err: err}
	}
	upReq.ContentLength = int64(len(mutatedBody))

	// Strict outbound header allowlist (never copy arbitrary client headers).
	for k, vals := range r.Header {
		if passthroughHeaderAllowlist[strings.ToLower(k)] {
			for _, v := range vals {
				upReq.Header.Add(k, v)
			}
		}
	}
	if upReq.Header.Get("Content-Type") == "" {
		upReq.Header.Set("Content-Type", "application/json")
	}
	// Strip Accept-Encoding so gzipped bodies cannot blind token metering.
	upReq.Header.Del("Accept-Encoding")
	if ingressProtocol == api.GatewayProtocolAnthropic && upReq.Header.Get("anthropic-version") == "" {
		upReq.Header.Set("anthropic-version", "2023-06-01")
	}

	applyTargetAuth(upReq.Header, target, passthroughAuth)

	resp, err := httpClient.Do(upReq)
	if err != nil {
		retryable := ctx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
		return passthroughResult{status: http.StatusBadGateway, retryable: retryable, err: err}
	}
	defer func() { _ = resp.Body.Close() }()

	if !lastAttempt && (IsRetryableStatus(resp.StatusCode) || resp.StatusCode == 529) {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return passthroughResult{
			status:    resp.StatusCode,
			retryable: ctx.Err() == nil,
			err:       fmt.Errorf("upstream returned retryable status %d", resp.StatusCode),
		}
	}

	return streamPassthroughResponse(w, resp, ingressProtocol, target, start)
}

func serveAnthropicCloudPassthrough(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	target resolvedTarget,
	mutatedBody []byte,
	httpClient *http.Client,
	gcpCreds *auth.Credentials,
	start time.Time,
	lastAttempt bool,
) passthroughResult {
	client, err := buildAnthropicClient(ctx, target.cfg, target.apiKey, httpClient, gcpCreds)
	if err != nil {
		return passthroughResult{status: http.StatusBadGateway, err: err}
	}
	opts := []option.RequestOption{
		option.WithRequestBody("application/json", mutatedBody),
	}
	if beta := r.Header.Get("anthropic-beta"); beta != "" {
		opts = append(opts, option.WithHeader("anthropic-beta", beta))
	}
	var resp *http.Response
	opts = append(opts, option.WithResponseInto(&resp))
	err = client.Post(ctx, "/v1/messages", nil, nil, opts...)
	if resp == nil {
		if err != nil {
			ce := classifyAnthropicError(err)
			if c, ok := ce.(*CanonicalError); ok {
				return passthroughResult{status: c.StatusCode, retryable: c.Retryable, err: c}
			}
			retryable := ctx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
			return passthroughResult{status: http.StatusBadGateway, retryable: retryable, err: err}
		}
		return passthroughResult{status: http.StatusBadGateway, err: fmt.Errorf("empty response from %s", target.cfg.Backend)}
	}
	defer func() { _ = resp.Body.Close() }()

	if !lastAttempt && (IsRetryableStatus(resp.StatusCode) || resp.StatusCode == 529) {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return passthroughResult{status: resp.StatusCode, retryable: ctx.Err() == nil, err: err}
	}
	return streamPassthroughResponse(w, resp, api.GatewayProtocolAnthropic, target, start)
}

func streamPassthroughResponse(w http.ResponseWriter, resp *http.Response, protocol string, target resolvedTarget, start time.Time) passthroughResult {
	isSSE := strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	var (
		servedModel string
		gotUsage    usage.TokenUsage
		ttftMs      int64
	)

	tap := usage.NewStreamTap(
		resp.Body,
		protocol,
		isSSE,
		func() { ttftMs = time.Since(start).Milliseconds() },
		func(model string, u usage.TokenUsage) {
			servedModel = model
			gotUsage = u
		},
	)

	// Copy safe response headers, omitting hop-by-hop headers for h2c safety.
	// Connection itself names further headers that apply only to this
	// connection (RFC 9110 7.6.1), so collect those before the copy the way
	// net/http/httputil does; otherwise an upstream's connection-specific
	// header is forwarded verbatim to the client.
	connHopByHop := make(map[string]bool)
	for _, v := range resp.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if tok = strings.ToLower(strings.TrimSpace(tok)); tok != "" {
				connHopByHop[tok] = true
			}
		}
	}
	for k, vals := range resp.Header {
		lower := strings.ToLower(k)
		switch lower {
		case "connection", "proxy-connection", "keep-alive", "transfer-encoding",
			"proxy-authenticate", "proxy-authorization", "te", "trailer", "trailers", "upgrade":
			continue
		}
		if connHopByHop[lower] {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	setTraceHeaders(w.Header(), target, false, protocol)
	w.WriteHeader(resp.StatusCode)

	var streamErr error
	rc := http.NewResponseController(w)
	if isSSE {
		buf := make([]byte, 4096)
		for {
			n, err := tap.Read(buf)
			if n > 0 {
				if _, wErr := w.Write(buf[:n]); wErr != nil {
					streamErr = wErr
					break
				}
				_ = rc.Flush()
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					streamErr = err
				}
				break
			}
		}
	} else {
		if _, err := io.Copy(w, tap); err != nil {
			streamErr = err
		}
	}
	_ = tap.Close()

	if streamErr != nil {
		logger.Warnw("Gateway Passthrough Stream Interrupted", "provider", target.name, "model", target.model, "status", resp.StatusCode, "error", streamErr)
	}
	if servedModel == "" {
		servedModel = target.model
	}
	return passthroughResult{
		status:      resp.StatusCode,
		servedModel: servedModel,
		usage:       gotUsage,
		ttftMs:      ttftMs,
		committed:   true,
		err:         streamErr,
	}
}

func rewritePassthroughBody(protocol string, body []byte, newModel string, privateZone bool) []byte {
	if len(body) == 0 {
		return body
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return body
	}
	modified := false
	if protocol != api.GatewayProtocolGemini && newModel != "" {
		if b, err := json.Marshal(newModel); err == nil {
			obj["model"] = b
			modified = true
		}
	}
	// Inject stream_options.include_usage=true on streaming OpenAI Chat calls
	// so every OpenAI-compatible provider returns token counts in the final chunk.
	if protocol == api.GatewayProtocolOpenAIChat {
		var isStream bool
		if rawStream, ok := obj["stream"]; ok {
			_ = json.Unmarshal(rawStream, &isStream)
		}
		if isStream {
			var opts map[string]json.RawMessage
			if rawOpts, ok := obj["stream_options"]; ok && len(rawOpts) > 0 && string(rawOpts) != "null" {
				_ = json.Unmarshal(rawOpts, &opts)
			}
			if opts == nil {
				opts = map[string]json.RawMessage{}
			}
			if _, hasInclude := opts["include_usage"]; !hasInclude {
				opts["include_usage"] = json.RawMessage("true")
				if b, err := json.Marshal(opts); err == nil {
					obj["stream_options"] = b
					modified = true
				}
			}
		}
	}
	// Private-zone safety: force store=false on OpenAI Responses to avoid 30-day retention.
	if protocol == api.GatewayProtocolOpenAIResponses && privateZone {
		obj["store"] = json.RawMessage("false")
		modified = true
	}
	if !modified {
		return body
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

func buildPassthroughURL(r *http.Request, protocol string, target resolvedTarget) (string, error) {
	base := strings.TrimRight(target.baseURL, "/")
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	p := r.URL.Path
	switch protocol {
	case api.GatewayProtocolGemini:
		// Rewrite model name in /v1beta/models/{model}:action. Assign unescaped
		// path to u.Path so url.URL.String() escapes it once without double-encoding.
		if idx := strings.LastIndex(p, ":"); idx >= 0 {
			action := p[idx:]
			p = "/v1beta/models/" + target.model + action
		}
	case api.GatewayProtocolOpenAIResponses:
		if p == "/responses" {
			p = "/v1/responses"
		}
	}
	if strings.HasSuffix(u.Path, "/v1") && strings.HasPrefix(p, "/v1/") {
		p = strings.TrimPrefix(p, "/v1")
	}
	u.Path = strings.TrimRight(u.Path, "/") + p
	u.RawPath = ""

	// Preserve only safe protocol query params (e.g. alt=sse for Gemini); never forward ?key=.
	if protocol == api.GatewayProtocolGemini {
		q := url.Values{}
		if alt := r.URL.Query().Get("alt"); alt != "" {
			q.Set("alt", alt)
		}
		u.RawQuery = q.Encode()
	}
	if target.cfg.Backend == api.GatewayBackendAzure {
		q := u.Query()
		ver := target.cfg.AzureAPIVersion
		if ver == "" {
			ver = "2024-10-21"
		}
		q.Set("api-version", ver)
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}

func applyTargetAuth(h http.Header, target resolvedTarget, passthroughAuth string) {
	if target.cfg.Auth == api.GatewayAuthPassthrough && target.trustZone == api.TrustZonePublic && passthroughAuth != "" {
		switch target.cfg.Protocol {
		case api.GatewayProtocolAnthropic:
			if strings.HasPrefix(strings.ToLower(passthroughAuth), "bearer ") {
				h.Set("Authorization", passthroughAuth)
			} else {
				h.Set("x-api-key", passthroughAuth)
			}
		case api.GatewayProtocolGemini:
			if strings.HasPrefix(strings.ToLower(passthroughAuth), "bearer ") {
				h.Set("Authorization", passthroughAuth)
			} else {
				h.Set("x-goog-api-key", passthroughAuth)
			}
		default:
			if strings.HasPrefix(strings.ToLower(passthroughAuth), "bearer ") {
				h.Set("Authorization", passthroughAuth)
			} else {
				h.Set("Authorization", "Bearer "+passthroughAuth)
			}
		}
		return
	}
	if target.apiKey == "" {
		return
	}
	switch {
	case target.cfg.Backend == api.GatewayBackendAzure:
		h.Set("api-key", target.apiKey)
	case target.cfg.Protocol == api.GatewayProtocolAnthropic:
		h.Set("x-api-key", target.apiKey)
	case target.cfg.Protocol == api.GatewayProtocolGemini:
		h.Set("x-goog-api-key", target.apiKey)
	default:
		h.Set("Authorization", "Bearer "+target.apiKey)
	}
}
