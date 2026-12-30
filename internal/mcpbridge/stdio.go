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

// Package mcpbridge bridges newline-delimited JSON-RPC MCP stdio clients
// (Antigravity, Claude Code, Codex, Cursor, VS Code via Agent Plugins v1.0.0)
// to a local agentmesh-node Streamable HTTP /mcp listener over Unix domain
// socket or loopback TCP.
package mcpbridge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
)

const (
	// DefaultWatchInterval controls how frequently the bridge checks whether the
	// daemon's visible MCP tool catalog changed (e.g. after switching between
	// public and mesh mode) so connected agents receive notifications/tools/list_changed.
	DefaultWatchInterval = 2 * time.Second

	maxStdioLineBytes   = 16 << 20
	wrapLLMTokenPrefix  = "amw_llm_"
	defaultHTTPTimeout  = 60 * time.Second
	watchRequestTimeout = 3 * time.Second
)

// Options configures a Bridge.
type Options struct {
	Client        *http.Client
	Endpoint      string
	BearerToken   string
	WatchInterval time.Duration
	Stderr        io.Writer
}

// Bridge forwards MCP JSON-RPC messages between stdio and a local Streamable
// HTTP MCP endpoint, emitting notifications/tools/list_changed whenever the
// exposed tool set changes (such as flipping between public and mesh mode).
type Bridge struct {
	client        *http.Client
	endpoint      string
	bearerToken   string
	watchInterval time.Duration
	stderr        io.Writer

	writeMu sync.Mutex

	stateMu         sync.Mutex
	sessionID       string
	protocolVersion string
	initialized     bool
	lastToolsHash   string
	watchStarted    bool
}

// ValidateEndpointURL enforces safe MCP bridge transport defaults: scheme must
// be http or https, inline URL credentials are rejected, and non-loopback
// targets must use https://.
func ValidateEndpointURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("MCP endpoint is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("invalid MCP endpoint URL %q: want http:// or https:// URL", raw)
	}
	if u.User != nil {
		return errors.New("MCP endpoint URL must not contain inline credentials")
	}
	if u.Scheme != "https" && !api.IsLoopbackURL(trimmed) {
		return fmt.Errorf("MCP endpoint %q requires https:// for non-loopback hosts", u.Host)
	}
	return nil
}

// New creates a Bridge from opts.
func New(opts Options) (*Bridge, error) {
	if err := ValidateEndpointURL(opts.Endpoint); err != nil {
		return nil, err
	}
	var client *http.Client
	if opts.Client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout, Transport: fipsmode.HTTPTransport(nil)}
	} else {
		cloned := *opts.Client
		cloned.Transport = fipsmode.HTTPTransport(cloned.Transport)
		client = &cloned
	}
	// Never follow HTTP redirects automatically so bearer credentials in
	// X-Mesh-Authentication cannot be leaked to another origin.
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	return &Bridge{
		client:        client,
		endpoint:      strings.TrimSpace(opts.Endpoint),
		bearerToken:   strings.TrimSpace(opts.BearerToken),
		watchInterval: opts.WatchInterval,
		stderr:        stderr,
	}, nil
}

// ResolveWrapSessionToken extracts an ephemeral wrap session LLM token
// (amw_llm_*) from environment variables if present so mcp-stdio inherits the
// wrapped agent's trust-zone boundary. Ambient upstream provider API keys are
// never returned.
func ResolveWrapSessionToken(env []string) string {
	lookup := make(map[string]string, len(env))
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			lookup[k] = strings.TrimSpace(v)
		}
	}
	for _, key := range []string{
		"AGENTMESH_SESSION_TOKEN",
		"AGY_LLM_GATEWAY_API_KEY",
		"ANTHROPIC_AUTH_TOKEN",
		"GEMINI_API_KEY",
		"OPENAI_API_KEY",
	} {
		if val := lookup[key]; strings.HasPrefix(val, wrapLLMTokenPrefix) {
			return val
		}
	}
	return ""
}

const maxConcurrentStdioFrames = 64

// Run reads newline-delimited JSON-RPC messages from stdin, forwards them to
// the daemon's Streamable HTTP /mcp endpoint, and writes replies and live tool
// change notifications to stdout until stdin reaches EOF or ctx is canceled.
func (b *Bridge) Run(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()

	type scanResult struct {
		frame []byte
		err   error
	}
	frames := make(chan scanResult, 16)
	go func() {
		defer close(frames)
		scanner := bufio.NewScanner(stdin)
		scanner.Buffer(make([]byte, 0, 64<<10), maxStdioLineBytes)
		for scanner.Scan() {
			raw := bytes.TrimSpace(scanner.Bytes())
			if len(raw) == 0 {
				continue
			}
			frame := append([]byte(nil), raw...)
			select {
			case frames <- scanResult{frame: frame}:
			case <-watchCtx.Done():
				return
			}
		}
		if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
			select {
			case frames <- scanResult{err: err}:
			case <-watchCtx.Done():
			}
		}
	}()

	var wg sync.WaitGroup
	defer wg.Wait()
	sem := make(chan struct{}, maxConcurrentStdioFrames)

	for {
		select {
		case <-ctx.Done():
			cancelWatch()
			return nil
		case res, ok := <-frames:
			if !ok {
				cancelWatch()
				return nil
			}
			if res.err != nil {
				cancelWatch()
				return fmt.Errorf("reading MCP stdin: %w", res.err)
			}
			frame := res.frame
			var envelope struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			_ = json.Unmarshal(frame, &envelope)

			// Process initialize synchronously so sessionID and protocolVersion are
			// captured before pipelined requests or the background watcher start.
			if envelope.Method == "initialize" {
				b.handleFrame(ctx, frame, envelope.ID, envelope.Method, stdout)
				b.maybeStartWatcher(watchCtx, stdout, &wg)
				continue
			}

			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				cancelWatch()
				return nil
			}
			wg.Add(1)
			go func(payload []byte, id json.RawMessage, method string) {
				defer wg.Done()
				defer func() { <-sem }()
				b.handleFrame(ctx, payload, id, method, stdout)
			}(frame, envelope.ID, envelope.Method)
		}
	}
}

func (b *Bridge) maybeStartWatcher(ctx context.Context, stdout io.Writer, wg *sync.WaitGroup) {
	if b.watchInterval <= 0 {
		return
	}
	b.stateMu.Lock()
	if b.watchStarted || !b.initialized {
		b.stateMu.Unlock()
		return
	}
	b.watchStarted = true
	b.stateMu.Unlock()

	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(b.watchInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				b.pollToolCatalog(ctx, stdout)
			}
		}
	}()
}

func (b *Bridge) pollToolCatalog(ctx context.Context, stdout io.Writer) {
	pctx, cancel := context.WithTimeout(ctx, watchRequestTimeout)
	defer cancel()

	reqBody := []byte(`{"jsonrpc":"2.0","id":"am-watch","method":"tools/list","params":{}}`)
	payloads, err := b.postJSONRPC(pctx, reqBody)
	if err != nil || len(payloads) == 0 {
		return
	}
	fp, ok := extractToolListFingerprint(payloads[0])
	if !ok {
		return
	}

	b.stateMu.Lock()
	prev := b.lastToolsHash
	b.lastToolsHash = fp
	b.stateMu.Unlock()

	if prev != "" && prev != fp {
		notif := []byte(`{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`)
		if err := b.writeLine(stdout, notif); err != nil {
			_, _ = fmt.Fprintf(b.stderr, "mcp-stdio: writing list_changed notification failed: %v\n", err)
		}
	}
}

func (b *Bridge) handleFrame(ctx context.Context, frame []byte, reqID json.RawMessage, method string, stdout io.Writer) {
	payloads, err := b.postJSONRPC(ctx, frame)
	if err != nil {
		_, _ = fmt.Fprintf(b.stderr, "mcp-stdio: forwarding %s failed: %v\n", method, err)
		if hasRequestID(reqID) {
			errMsg := buildJSONRPCError(reqID, -32000, err.Error())
			_ = b.writeLine(stdout, errMsg)
		}
		return
	}

	for _, payload := range payloads {
		out := payload
		switch method {
		case "initialize":
			out = b.inspectInitializeResponse(payload)
		case "tools/list":
			if fp, ok := extractToolListFingerprint(payload); ok {
				b.stateMu.Lock()
				b.lastToolsHash = fp
				b.stateMu.Unlock()
			}
		}
		if err := b.writeLine(stdout, out); err != nil {
			_, _ = fmt.Fprintf(b.stderr, "mcp-stdio: writing stdout failed: %v\n", err)
			return
		}
	}
}

func (b *Bridge) inspectInitializeResponse(payload []byte) []byte {
	var msg map[string]any
	if err := json.Unmarshal(payload, &msg); err != nil {
		return payload
	}
	res, ok := msg["result"].(map[string]any)
	if !ok {
		return payload
	}

	b.stateMu.Lock()
	b.initialized = true
	if pv, ok := res["protocolVersion"].(string); ok && pv != "" {
		b.protocolVersion = pv
	}
	b.stateMu.Unlock()

	// Ensure clients know the bridge emits notifications/tools/list_changed when
	// gateway mode or mesh attachment changes dynamically.
	if b.watchInterval > 0 {
		caps, _ := res["capabilities"].(map[string]any)
		if caps == nil {
			caps = map[string]any{}
			res["capabilities"] = caps
		}
		toolsCap, _ := caps["tools"].(map[string]any)
		if toolsCap == nil {
			toolsCap = map[string]any{}
			caps["tools"] = toolsCap
		}
		toolsCap["listChanged"] = true
		if rewritten, err := json.Marshal(msg); err == nil {
			return rewritten
		}
	}
	return payload
}

func (b *Bridge) postJSONRPC(ctx context.Context, frame []byte) ([][]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.endpoint, bytes.NewReader(frame))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if b.bearerToken != "" {
		req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+b.bearerToken)
	}

	b.stateMu.Lock()
	sid := b.sessionID
	pv := b.protocolVersion
	b.stateMu.Unlock()
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	if pv != "" {
		req.Header.Set("MCP-Protocol-Version", pv)
	}

	resp, err := b.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if newSID := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); newSID != "" {
		b.stateMu.Lock()
		b.sessionID = newSID
		b.stateMu.Unlock()
	}

	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxStdioLineBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading MCP response: %w", err)
	}
	if len(body) > maxStdioLineBytes {
		return nil, fmt.Errorf("MCP response exceeds %d bytes", maxStdioLineBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = resp.Status
		}
		return nil, fmt.Errorf("MCP server returned %d: %s", resp.StatusCode, msg)
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		return parseSSEPayloads(body)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, nil
	}
	return [][]byte{trimmed}, nil
}

func parseSSEPayloads(raw []byte) ([][]byte, error) {
	var out [][]byte
	var cur bytes.Buffer
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		trimmed := bytes.TrimSpace(cur.Bytes())
		if len(trimmed) > 0 {
			out = append(out, append([]byte(nil), trimmed...))
		}
		cur.Reset()
	}

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64<<10), maxStdioLineBytes)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "data:") {
			data := strings.TrimPrefix(line, "data:")
			data = strings.TrimPrefix(data, " ")
			if cur.Len() > 0 {
				cur.WriteByte('\n')
			}
			cur.WriteString(data)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading SSE response: %w", err)
	}
	flush()
	return out, nil
}

func extractToolListFingerprint(payload []byte) (string, bool) {
	var resp struct {
		Result *struct {
			Tools []json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(payload, &resp); err != nil || resp.Result == nil {
		return "", false
	}
	// Fingerprint each tool's whole definition, not just its name: a provider
	// can change a tool's description or input schema without changing the
	// tool list, and clients keep the stale definition until the bridge emits
	// notifications/tools/list_changed.
	//
	// The daemon serializes tools deterministically, so hashing the raw JSON
	// avoids parsing and re-marshaling every definition on each poll. Sorting
	// keeps the fingerprint independent of the order tools come back in.
	entries := make([]string, 0, len(resp.Result.Tools))
	for _, raw := range resp.Result.Tools {
		entries = append(entries, string(raw))
	}
	sort.Strings(entries)
	sum := sha256.Sum256([]byte(strings.Join(entries, "\x01")))
	return fmt.Sprintf("%x", sum), true
}

func hasRequestID(id json.RawMessage) bool {
	trimmed := bytes.TrimSpace(id)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func buildJSONRPCError(id json.RawMessage, code int, message string) []byte {
	payload := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      id,
	}
	payload.Error.Code = code
	payload.Error.Message = message
	b, _ := json.Marshal(payload)
	return b
}

func (b *Bridge) writeLine(w io.Writer, payload []byte) error {
	var compact bytes.Buffer
	if err := json.Compact(&compact, payload); err != nil {
		// Fall back to trimmed single-line payload if not valid JSON.
		compact.Write(bytes.ReplaceAll(bytes.TrimSpace(payload), []byte("\n"), []byte(" ")))
	}
	compact.WriteByte('\n')

	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	_, err := w.Write(compact.Bytes())
	return err
}
