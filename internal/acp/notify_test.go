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
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

func TestNotifier_ValidationThrottlingWebhookAndFailClosedToken(t *testing.T) {
	// Invalid remote HTTP URLs are ignored -> returns nil.
	if n := NewNotifier("", "", api.ACPNotificationsConfig{NtfyURL: "http://ntfy.example.com/topic"}); n != nil {
		t.Fatal("expected nil Notifier for remote plaintext http ntfy_url")
	}

	var ntfyCount atomic.Int32
	var webhookCount atomic.Int32
	var gotClick string
	var gotWebhookAuth string
	var gotWebhookPayload map[string]string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/ntfy":
			ntfyCount.Add(1)
			gotClick = r.Header.Get("Click")
			if r.Header.Get("X-AgentMesh-Service") != "" {
				t.Errorf("ntfy leaked X-AgentMesh-Service header: %q", r.Header.Get("X-AgentMesh-Service"))
			}
			w.WriteHeader(http.StatusOK)
		case "/webhook":
			webhookCount.Add(1)
			gotWebhookAuth = r.Header.Get("Authorization")
			_ = json.Unmarshal(body, &gotWebhookPayload)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	tokPath := filepath.Join(dir, "wh.tok")
	if err := os.WriteFile(tokPath, []byte("wh-token-123\n"), 0600); err != nil {
		t.Fatal(err)
	}

	n := NewNotifier(dir, "https://hub.sam-mesh.dev/node/", api.ACPNotificationsConfig{
		NtfyURL:          srv.URL + "/ntfy",
		WebhookURL:       srv.URL + "/webhook",
		WebhookTokenPath: tokPath,
		MinInterval:      "200ms",
	})
	if n == nil {
		t.Fatal("expected non-nil Notifier")
	}

	ctx := context.Background()
	n.NotifyPermissionRequested(ctx, "acp_sess_1", "perm_1")
	// Immediate second call for same session is throttled.
	n.NotifyPermissionRequested(ctx, "acp_sess_1", "perm_2")
	// Different session is NOT throttled.
	n.NotifyPermissionRequested(ctx, "acp_sess_2", "perm_3")

	if got := ntfyCount.Load(); got != 2 {
		t.Fatalf("ntfy count = %d, want 2", got)
	}
	if got := webhookCount.Load(); got != 2 {
		t.Fatalf("webhook count = %d, want 2", got)
	}
	if gotClick != "https://hub.sam-mesh.dev/node/" {
		t.Fatalf("ntfy Click header = %q, want webapp root URL", gotClick)
	}
	if gotWebhookAuth != "Bearer wh-token-123" {
		t.Fatalf("webhook Authorization = %q, want Bearer wh-token-123", gotWebhookAuth)
	}
	if _, hasService := gotWebhookPayload["service"]; hasService {
		t.Fatalf("webhook payload must not include service/hostname: %#v", gotWebhookPayload)
	}
	if gotWebhookPayload["event"] != "permission_required" {
		t.Fatalf("webhook event = %q, want permission_required", gotWebhookPayload["event"])
	}

	// Wait past MinInterval -> next push for acp_sess_1 goes through.
	time.Sleep(220 * time.Millisecond)
	n.NotifyPermissionRequested(ctx, "acp_sess_1", "perm_4")
	if got := ntfyCount.Load(); got != 3 {
		t.Fatalf("post-interval ntfy count = %d, want 3", got)
	}

	// Fail closed when configured token file is missing or contains invalid newlines.
	var unauthHit atomic.Int32
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		unauthHit.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer failSrv.Close()

	badTok := filepath.Join(dir, "bad.tok")
	if err := os.WriteFile(badTok, []byte("line1\nline2"), 0600); err != nil {
		t.Fatal(err)
	}
	nMissing := NewNotifier(dir, "", api.ACPNotificationsConfig{
		NtfyURL:          failSrv.URL,
		NtfyTokenPath:    filepath.Join(dir, "nonexistent.tok"),
		WebhookURL:       failSrv.URL,
		WebhookTokenPath: badTok,
	})
	nMissing.NotifyPermissionRequested(ctx, "acp_fail", "perm_fail")
	if unauthHit.Load() != 0 {
		t.Fatalf("notifier sent unauthenticated request despite unreadable/invalid token file")
	}
	if got := shortID("acp_1234567890abcdef12345"); got != "acp_1234567890ab" {
		t.Fatalf("shortID long = %q, want acp_1234567890ab", got)
	}
	if got := shortID("short"); got != "short" {
		t.Fatalf("shortID short = %q, want short", got)
	}
}

func TestNotificationHTTPClientDisablesEnvProxy(t *testing.T) {
	var proxyHit atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHit.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxySrv.Close()

	var targetHit atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	t.Setenv("HTTP_PROXY", proxySrv.URL)
	t.Setenv("HTTPS_PROXY", proxySrv.URL)
	t.Setenv("NO_PROXY", "")

	c := newNotificationHTTPClient(targetSrv.URL)
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("c.Transport type = %T, want *http.Transport", c.Transport)
	}
	if tr.Proxy != nil {
		t.Fatalf("tr.Proxy != nil, want nil to bypass env proxy")
	}

	resp, err := c.Post(targetSrv.URL, "application/json", nil)
	if err != nil {
		t.Fatalf("Post failed: %v", err)
	}
	_ = resp.Body.Close()

	if proxyHit.Load() != 0 {
		t.Fatalf("proxyHit = %d, want 0", proxyHit.Load())
	}
	if targetHit.Load() != 1 {
		t.Fatalf("targetHit = %d, want 1", targetHit.Load())
	}
}
