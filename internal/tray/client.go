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

// Package tray contains the platform-independent operator client, programmatic
// status icons, and menu view-model for the Agent Mesh desktop tray app.
package tray

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/node"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const (
	defaultRequestTimeout = 3 * time.Second
	maxResponseBytes      = 4 << 20
)

// ModelEntry represents one inference model reported by the OpenAI-compatible
// GET /v1/models endpoint on the local gateway.
type ModelEntry struct {
	ID      string `json:"id"`
	OwnedBy string `json:"owned_by"`
}

// Client communicates with a running agentmesh-node strictly via its operator
// protojson API (operator.sock) and standard OpenAI /v1/models endpoint.
type Client struct {
	operatorSocket string
	agentSocket    string
	apiTokenPath   string
	mu             sync.RWMutex
	tcpBaseURL     string
	opHTTP         *http.Client
	agentHTTP      *http.Client
	tcpHTTP        *http.Client
}

// NewClient constructs a Client from explicit socket and fallback paths.
func NewClient(operatorSocket, agentSocket, apiTokenPath, tcpBaseURL string) *Client {
	if tcpBaseURL == "" {
		tcpBaseURL = "http://127.0.0.1:8080"
	}
	return &Client{
		operatorSocket: operatorSocket,
		agentSocket:    agentSocket,
		apiTokenPath:   apiTokenPath,
		tcpBaseURL:     strings.TrimRight(tcpBaseURL, "/"),
		opHTTP:         unixHTTPClient(operatorSocket, 0, defaultRequestTimeout),
		agentHTTP:      unixHTTPClient(agentSocket, defaultRequestTimeout, defaultRequestTimeout),
		tcpHTTP: &http.Client{
			Timeout:   defaultRequestTimeout,
			Transport: fipsmode.HTTPTransport(nil),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// ValidateLoopbackBrowserURL ensures a dashboard URL handed to the OS browser
// launcher is an http(s) loopback URL without inline credentials, whitespace,
// quotes, commas, or control characters.
func ValidateLoopbackBrowserURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("empty dashboard URL")
	}
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if b <= 0x20 || b == 0x7f || b == '"' || b == '\'' || b == ',' {
			return "", fmt.Errorf("dashboard URL contains invalid character")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("dashboard URL must be an http:// or https:// URL")
	}
	if u.User != nil {
		return "", fmt.Errorf("dashboard URL must not carry inline credentials")
	}
	if !api.IsLoopbackURL(trimmed) {
		return "", fmt.Errorf("dashboard URL host %q must be loopback", u.Hostname())
	}
	return trimmed, nil
}

func (c *Client) updateTCPBaseFromStatus(st *api.GatewayStatusResponse) {
	if st == nil || st.GetUiUrl() == "" {
		return
	}
	u, err := url.Parse(st.GetUiUrl())
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || !api.IsLoopbackURL(st.GetUiUrl()) {
		return
	}
	base := u.Scheme + "://" + u.Host
	c.mu.Lock()
	c.tcpBaseURL = base
	c.mu.Unlock()
}

func (c *Client) getTCPBaseURL() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.tcpBaseURL
}

// DefaultClient resolves the standard local paths under dataDir.
func DefaultClient(dataDir string) *Client {
	return NewClient(
		node.DefaultOperatorSocketPath(dataDir),
		filepath.Join(dataDir, node.DefaultSocketName),
		filepath.Join(dataDir, "api-token"),
		"http://127.0.0.1:8080",
	)
}

func unixHTTPClient(sockPath string, timeout, dialTimeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

// Status queries GET /gateway/status over operator.sock.
func (c *Client) Status(ctx context.Context) (*api.GatewayStatusResponse, error) {
	var st api.GatewayStatusResponse
	if err := c.operatorProtoJSON(ctx, http.MethodGet, "/gateway/status", nil, &st); err != nil {
		return nil, err
	}
	c.updateTCPBaseFromStatus(&st)
	return &st, nil
}

// Stats queries GET /gateway/stats over operator.sock.
func (c *Client) Stats(ctx context.Context, since string) (*api.GatewayStatsResponse, error) {
	q := url.Values{}
	if since != "" {
		q.Set("since", since)
	}
	q.Set("group_by", "zone")
	var stats api.GatewayStatsResponse
	if err := c.operatorProtoJSON(ctx, http.MethodGet, "/gateway/stats?"+q.Encode(), nil, &stats); err != nil {
		return nil, err
	}
	return &stats, nil
}

// SetMode switches the daemon's active trust-zone routing mode.
func (c *Client) SetMode(ctx context.Context, mode api.GatewayMode) (*api.GatewayStatusResponse, error) {
	var st api.GatewayStatusResponse
	err := c.operatorProtoJSON(ctx, http.MethodPost, "/gateway/route", &api.SetGatewayRouteRequest{
		Mode: mode,
	}, &st)
	if err != nil {
		return nil, err
	}
	return &st, nil
}

// PinModel pins an active provider/model override, or clears it when provider is empty.
func (c *Client) PinModel(ctx context.Context, provider, model string) (*api.GatewayStatusResponse, error) {
	req := &api.SetGatewayRouteRequest{}
	if strings.TrimSpace(provider) == "" {
		req.ClearOverride = true
	} else {
		req.ActiveProvider = strings.TrimSpace(provider)
		req.ActiveModel = strings.TrimSpace(model)
	}
	var st api.GatewayStatusResponse
	if err := c.operatorProtoJSON(ctx, http.MethodPost, "/gateway/route", req, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// MintUISession requests a short-lived authenticated /ui URL over operator.sock.
func (c *Client) MintUISession(ctx context.Context) (*api.GatewayUISessionResponse, error) {
	var resp api.GatewayUISessionResponse
	if err := c.operatorProtoJSON(ctx, http.MethodPost, "/gateway/ui-session", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// DetachMesh disconnects the live mesh session while keeping the local gateway running.
func (c *Client) DetachMesh(ctx context.Context) (*api.GatewayStatusResponse, error) {
	var st api.GatewayStatusResponse
	if err := c.operatorProtoJSON(ctx, http.MethodPost, "/gateway/mesh/detach", nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// AttachStoredMesh hot-attaches the gateway using the stored mesh identity in dataDir.
func (c *Client) AttachStoredMesh(ctx context.Context, initialMode api.GatewayMode) (*api.GatewayStatusResponse, error) {
	var st api.GatewayStatusResponse
	err := c.operatorProtoJSON(ctx, http.MethodPost, "/gateway/mesh/attach", &api.GatewayMeshAttachRequest{
		InitialMode: initialMode,
	}, &st)
	if err != nil {
		return nil, err
	}
	return &st, nil
}

// ListModels fetches the concrete visible model catalog from GET /v1/models.
func (c *Client) ListModels(ctx context.Context) ([]ModelEntry, error) {
	var req *http.Request
	var httpClient *http.Client
	var err error

	if c.agentSocket != "" {
		if _, statErr := os.Stat(c.agentSocket); statErr == nil {
			req, err = http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/v1/models", nil)
			httpClient = c.agentHTTP
		}
	}
	if httpClient == nil {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, c.getTCPBaseURL()+"/v1/models", nil)
		httpClient = c.tcpHTTP
		if err == nil && c.apiTokenPath != "" {
			if raw, rErr := os.ReadFile(c.apiTokenPath); rErr == nil {
				if tok := strings.TrimSpace(string(raw)); tok != "" {
					req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+tok)
				}
			}
		}
	}
	if err != nil {
		return nil, err
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("/v1/models returned %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, err
	}
	var payload struct {
		Data []ModelEntry `json:"data"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	return payload.Data, nil
}

func (c *Client) operatorProtoJSON(ctx context.Context, method, path string, reqMsg, respMsg proto.Message) error {
	var body io.Reader
	if reqMsg != nil {
		b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(reqMsg)
		if err != nil {
			return fmt.Errorf("encoding request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, body)
	if err != nil {
		return err
	}
	if reqMsg != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.opHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("operator socket %s unreachable: %w", c.operatorSocket, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("reading response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("%s", msg)
	}
	if respMsg != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(raw, respMsg); err != nil {
			return fmt.Errorf("decoding response: %w", err)
		}
	}
	return nil
}
