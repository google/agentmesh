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

package acp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/llmgateway"
	golog "github.com/ipfs/go-log/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const (
	maxNotificationTokenBytes = 4096
	maxLastSentEntries        = 256
)

var (
	logger = golog.Logger("agentmesh-acp")

	acpNotificationsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "agentmesh_acp_notifications_total",
		Help: "Total content-free ACP wake-up notifications attempted by channel and outcome.",
	}, []string{"channel", "outcome"})
)

// Notifier dispatches strictly content-free wake-up push notifications when
// a supervised coding agent pauses on session/request_permission.
// Prompt text, file paths, diffs, tool arguments, hostnames, and repository
// names are NEVER sent.
type Notifier struct {
	ntfyURL          string
	ntfyTokenPath    string
	webhookURL       string
	webhookTokenPath string
	clickURL         string // optional explicit Agent Mesh Connect base URL (no paths/names)
	homeDir          string
	minInterval      time.Duration
	ntfyClient       *http.Client
	webhookClient    *http.Client

	mu       sync.Mutex
	lastSent map[string]time.Time
}

// NewNotifier creates a content-free wake-up push notifier from cfg.
// Returns nil if neither ntfy_url nor webhook_url is validly configured.
func NewNotifier(homeDir, webappURL string, cfg api.ACPNotificationsConfig) *Notifier {
	ntfyURL := strings.TrimSpace(cfg.NtfyURL)
	if ntfyURL != "" {
		if err := api.ValidateACPNotificationURL(ntfyURL, "acp.notifications.ntfy_url"); err != nil {
			logger.Warnw("ACP ignoring invalid ntfy_url", "error", err.Error())
			ntfyURL = ""
		}
	}
	webhookURL := strings.TrimSpace(cfg.WebhookURL)
	if webhookURL != "" {
		if err := api.ValidateACPNotificationURL(webhookURL, "acp.notifications.webhook_url"); err != nil {
			logger.Warnw("ACP ignoring invalid webhook_url", "error", err.Error())
			webhookURL = ""
		}
	}
	if ntfyURL == "" && webhookURL == "" {
		return nil
	}

	clickURL := strings.TrimSpace(webappURL)
	if clickURL != "" {
		if err := api.ValidateACPNotificationURL(clickURL, "acp.webapp_url"); err != nil {
			clickURL = ""
		}
	}

	minInterval := api.DefaultACPNotifyMinInterval
	if raw := strings.TrimSpace(cfg.MinInterval); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			minInterval = d
		}
	}
	n := &Notifier{
		ntfyURL:          ntfyURL,
		ntfyTokenPath:    strings.TrimSpace(cfg.NtfyTokenPath),
		webhookURL:       webhookURL,
		webhookTokenPath: strings.TrimSpace(cfg.WebhookTokenPath),
		clickURL:         clickURL,
		homeDir:          homeDir,
		minInterval:      minInterval,
		lastSent:         make(map[string]time.Time),
	}
	if ntfyURL != "" {
		n.ntfyClient = newNotificationHTTPClient(ntfyURL)
	}
	if webhookURL != "" {
		n.webhookClient = newNotificationHTTPClient(webhookURL)
	}
	return n
}

func newNotificationHTTPClient(targetURL string) *http.Client {
	// stripTelemetry=false so HardenedHTTPClient returns the raw *http.Transport
	// (notify requests are constructed from scratch with no SDK telemetry headers),
	// allowing Proxy=nil to be set directly on the underlying transport.
	c := llmgateway.HardenedHTTPClient(api.IsLoopbackURL(targetURL), false)
	c.Timeout = 5 * time.Second
	// Disable environment HTTP_PROXY/HTTPS_PROXY so proxies cannot bypass
	// the hardened private-IP / IMDS SSRF dialer.
	if tr, ok := c.Transport.(*http.Transport); ok {
		tr.Proxy = nil
	}
	return c
}

// NotifyPermissionRequested sends a throttled, strictly content-free wake-up
// push informing the user that a session needs approval.
func (n *Notifier) NotifyPermissionRequested(ctx context.Context, sessionID, permissionID string) {
	if n == nil {
		return
	}
	now := time.Now().UTC()
	n.mu.Lock()
	if prev, ok := n.lastSent[sessionID]; ok && now.Sub(prev) < n.minInterval {
		n.mu.Unlock()
		acpNotificationsTotal.WithLabelValues("all", "throttled").Inc()
		return
	}
	if len(n.lastSent) >= maxLastSentEntries {
		cutoff := now.Add(-n.minInterval * 4)
		for k, ts := range n.lastSent {
			if ts.Before(cutoff) {
				delete(n.lastSent, k)
			}
		}
	}
	n.lastSent[sessionID] = now
	n.mu.Unlock()

	if n.ntfyURL != "" {
		n.sendNtfy(ctx, sessionID, permissionID)
	}
	if n.webhookURL != "" {
		n.sendWebhook(ctx, sessionID, permissionID, now)
	}
}

func (n *Notifier) sendNtfy(ctx context.Context, sessionID, permissionID string) {
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var authToken string
	if n.ntfyTokenPath != "" {
		var err error
		authToken, err = n.readTokenFile(n.ntfyTokenPath)
		if err != nil {
			acpNotificationsTotal.WithLabelValues("ntfy", "token_error").Inc()
			logger.Warnw("ACP ntfy wake-up aborted: token file unreadable", "error", err.Error())
			return
		}
	}

	// Strictly content-free body: never carries prompts, paths, diffs, hostnames, or repo names.
	body := []byte("Agent needs approval. Open Agent Mesh Connect to review.")
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, n.ntfyURL, bytes.NewReader(body))
	if err != nil {
		acpNotificationsTotal.WithLabelValues("ntfy", "error").Inc()
		logger.Warnw("ACP ntfy request build failed", "error", err.Error())
		return
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Title", "Agent Mesh: Approval Required")
	req.Header.Set("Priority", "high")
	req.Header.Set("Tags", "robot")
	req.Header.Set("X-AgentMesh-Event", "permission_required")
	req.Header.Set("X-AgentMesh-Session", shortID(sessionID))
	req.Header.Set("X-AgentMesh-Permission", shortID(permissionID))
	if n.clickURL != "" {
		// Opens Agent Mesh Connect PWA directly without leaking box or repo names.
		req.Header.Set("Click", n.clickURL)
	}
	if authToken != "" {
		req.Header.Set("Authorization", "Bearer "+authToken)
	}

	resp, err := n.ntfyClient.Do(req)
	if err != nil {
		acpNotificationsTotal.WithLabelValues("ntfy", "error").Inc()
		logger.Warnw("ACP ntfy wake-up failed", "session_id", sessionID, "error", err.Error())
		return
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		acpNotificationsTotal.WithLabelValues("ntfy", "sent").Inc()
		logger.Infow("ACP content-free wake-up sent", "channel", "ntfy", "session_id", sessionID)
		return
	}
	acpNotificationsTotal.WithLabelValues("ntfy", "http_error").Inc()
	logger.Warnw("ACP ntfy wake-up rejected", "session_id", sessionID, "status", resp.StatusCode)
}

func (n *Notifier) sendWebhook(ctx context.Context, sessionID, permissionID string, now time.Time) {
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var authToken string
	if n.webhookTokenPath != "" {
		var err error
		authToken, err = n.readTokenFile(n.webhookTokenPath)
		if err != nil {
			acpNotificationsTotal.WithLabelValues("webhook", "token_error").Inc()
			logger.Warnw("ACP webhook wake-up aborted: token file unreadable", "error", err.Error())
			return
		}
	}

	// Strictly content-free JSON payload: opaque identifiers and timestamp only.
	payload, _ := json.Marshal(struct {
		Event        string `json:"event"`
		SessionID    string `json:"session_id"`
		PermissionID string `json:"permission_id"`
		Timestamp    string `json:"timestamp"`
	}{
		Event:        "permission_required",
		SessionID:    sessionID,
		PermissionID: permissionID,
		Timestamp:    now.Format(time.RFC3339),
	})

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, n.webhookURL, bytes.NewReader(payload))
	if err != nil {
		acpNotificationsTotal.WithLabelValues("webhook", "error").Inc()
		logger.Warnw("ACP webhook request build failed", "error", err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if authToken != "" {
		req.Header.Set("Authorization", "Bearer "+authToken)
	}

	resp, err := n.webhookClient.Do(req)
	if err != nil {
		acpNotificationsTotal.WithLabelValues("webhook", "error").Inc()
		logger.Warnw("ACP webhook wake-up failed", "session_id", sessionID, "error", err.Error())
		return
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		acpNotificationsTotal.WithLabelValues("webhook", "sent").Inc()
		logger.Infow("ACP content-free wake-up sent", "channel", "webhook", "session_id", sessionID)
		return
	}
	acpNotificationsTotal.WithLabelValues("webhook", "http_error").Inc()
	logger.Warnw("ACP webhook wake-up rejected", "session_id", sessionID, "status", resp.StatusCode)
}

func (n *Notifier) readTokenFile(rawPath string) (string, error) {
	p := expandHome(rawPath, n.homeDir)
	f, err := os.Open(p) // #nosec G304 -- operator-configured notification token path
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	b, err := io.ReadAll(io.LimitReader(f, maxNotificationTokenBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxNotificationTokenBytes {
		return "", fmt.Errorf("token file exceeds %d bytes", maxNotificationTokenBytes)
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", fmt.Errorf("token file is empty")
	}
	if strings.ContainsAny(tok, "\r\n") {
		return "", fmt.Errorf("token file contains invalid newline characters")
	}
	return tok, nil
}

func shortID(id string) string {
	if len(id) <= 16 {
		return id
	}
	return id[:16]
}
