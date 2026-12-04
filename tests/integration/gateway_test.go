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

package integration_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/node"
	"github.com/google/agentmesh/internal/standalone"
	"google.golang.org/protobuf/encoding/protojson"
)

func reserveFreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func waitForGatewayHTTP(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 300 * time.Millisecond}
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + addr + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("gateway at %s did not become healthy within %s", addr, timeout)
}

// TestGatewayLocalFirstToEnterpriseMeshHotAttachCUJ exercises the full
// local-first multi-protocol gateway user journey:
//  1. Unenrolled consumer starts in local-first PUBLIC mode and serves Anthropic
//     /v1/messages translated to a public OpenAI Chat provider.
//  2. `agentmesh-node join` hot-attaches the live consumer daemon to an
//     enterprise agentmesh-one mesh over operator.sock (no restart), flipping
//     mode to ENTERPRISE.
//  3. Public provider calls fail closed (403), while Anthropic /v1/messages and
//     OpenAI Responses /v1/responses route across libp2p to a remote mesh
//     inference:// peer.
//  4. Local `usage` tracks both public spend and enterprise avoided spend,
//     while the enterprise OTLP collector receives ONLY enterprise records.
func TestGatewayLocalFirstToEnterpriseMeshHotAttachCUJ(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	nodeBin := buildBinary(t, "./cmd/agentmesh-node")
	mesh := startStandalone(t, ctx, standalone.Options{
		BindAddress: "127.0.0.1:0",
		DataDir:     t.TempDir(),
	})

	// 1. Mock Enterprise Mesh inference backend (OpenAI Chat).
	entBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/models":
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"qwen3-coder"}]}`))
		case "/v1/chat/completions":
			_, _ = w.Write([]byte(`{"id":"chatcmpl-ent-1","object":"chat.completion","created":1700000000,"model":"qwen3-coder",` +
				`"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"hello from enterprise mesh"}}],` +
				`"usage":{"prompt_tokens":400,"completion_tokens":100,"total_tokens":500}}`))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer entBackend.Close()

	// 2. Mock Public Cloud inference backend (OpenAI Chat).
	pubBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pub-secret-key" {
			http.Error(w, "bad public key", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-pub-1","object":"chat.completion","created":1700000000,"model":"gpt-4.1-mini",` +
			`"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"hello from public cloud"}}],` +
			`"usage":{"prompt_tokens":120,"completion_tokens":30,"total_tokens":150}}`))
	}))
	defer pubBackend.Close()

	// 3. Mock Enterprise OTLP collector capturing exported payloads.
	var otlpMu sync.Mutex
	var otlpPayloads []string
	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		otlpMu.Lock()
		otlpPayloads = append(otlpPayloads, string(b))
		otlpMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer otlpSrv.Close()

	// 4. Start Provider node advertising inference://corp-vllm on agentmesh-one.
	provDir, err := os.MkdirTemp("", "amgw-prov-*")
	if err != nil {
		t.Fatalf("mkdirtemp prov: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(provDir) })
	provCfg := writeNodeConfig(t, provDir, map[string]string{"region": "eu"}, svcDecl{
		Type:      "inference",
		Name:      "corp-vllm",
		TargetURL: entBackend.URL,
	})
	provAddr := reserveFreeLoopbackAddr(t)
	provToken := "prov-api-token"
	provCmd := exec.CommandContext(ctx, nodeBin, "run",
		"--control-plane", mesh.PublicURL(),
		"--bootstrap-token-path", mesh.JoinTokenPath(),
		"--data-dir", provDir,
		"--bind-addr", provAddr,
		"--listen", "/ip4/127.0.0.1/udp/0/quic-v1",
		"--listen", "/ip4/127.0.0.1/tcp/0",
		"--allow-loopback",
		"--discovery-interval", "100ms",
		"--config", provCfg,
	)
	provCmd.Env = append(os.Environ(), "AGENTMESH_API_TOKEN="+provToken)
	var provLogs bytes.Buffer
	provCmd.Stdout = &provLogs
	provCmd.Stderr = &provLogs
	if err := provCmd.Start(); err != nil {
		t.Fatalf("start provider node: %v", err)
	}
	t.Cleanup(func() {
		if provCmd.Process != nil {
			_ = provCmd.Process.Signal(syscall.SIGTERM)
			_ = provCmd.Wait()
		}
		if t.Failed() {
			t.Logf("provider logs:\n%s", provLogs.String())
		}
	})
	waitForGatewayHTTP(t, provAddr, 10*time.Second)

	// 5. Start Consumer node UNENROLLED in local-first PUBLIC mode with OTLP export.
	consDir, err := os.MkdirTemp("", "amgw-cons-*")
	if err != nil {
		t.Fatalf("mkdirtemp cons: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(consDir) })
	consCfgPath := filepath.Join(consDir, "agentmesh-node.yaml")
	consYAML := fmt.Sprintf(`gateway:
  mode: public
  providers:
    - name: openai
      protocol: openai-chat
      trust_zone: public
      base_url: %s/v1
      api_key_env: TEST_GW_PUB_KEY
      default_model: gpt-4.1-mini
      models:
        - gpt-4.1-mini
  usage:
    otlp:
      endpoint: %s
`, pubBackend.URL, otlpSrv.URL)
	if err := os.WriteFile(consCfgPath, []byte(consYAML), 0600); err != nil {
		t.Fatalf("write consumer config: %v", err)
	}
	consAddr := reserveFreeLoopbackAddr(t)
	consToken := "cons-api-token"
	consOpSock := filepath.Join(consDir, node.DefaultOperatorSocketName)
	consCmd := exec.CommandContext(ctx, nodeBin, "run",
		"--gateway",
		"--data-dir", consDir,
		"--bind-addr", consAddr,
		"--operator-socket-path", consOpSock,
		"--listen", "/ip4/127.0.0.1/udp/0/quic-v1",
		"--listen", "/ip4/127.0.0.1/tcp/0",
		"--allow-loopback",
		"--discovery-interval", "100ms",
		"--config", consCfgPath,
	)
	consCmd.Env = append(os.Environ(),
		"AGENTMESH_API_TOKEN="+consToken,
		"TEST_GW_PUB_KEY=pub-secret-key",
	)
	var consLogs bytes.Buffer
	consCmd.Stdout = &consLogs
	consCmd.Stderr = &consLogs
	if err := consCmd.Start(); err != nil {
		t.Fatalf("start consumer gateway: %v", err)
	}
	stopConsumer := func() {
		if consCmd.Process != nil {
			_ = consCmd.Process.Signal(syscall.SIGTERM)
			_ = consCmd.Wait()
			consCmd.Process = nil
		}
	}
	t.Cleanup(func() {
		stopConsumer()
		if t.Failed() {
			t.Logf("consumer logs:\n%s", consLogs.String())
		}
	})
	waitForGatewayHTTP(t, consAddr, 10*time.Second)

	// Step A: Unenrolled Anthropic /v1/messages call succeeds against public provider.
	pubReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+consAddr+"/v1/messages",
		strings.NewReader(`{"model":"gpt-4.1-mini","max_tokens":64,"messages":[{"role":"user","content":"hi public"}]}`))
	pubReq.Header.Set("Authorization", "Bearer "+consToken)
	pubReq.Header.Set("Content-Type", "application/json")
	pubResp, err := http.DefaultClient.Do(pubReq)
	if err != nil {
		t.Fatalf("public /v1/messages: %v", err)
	}
	pubBody, _ := io.ReadAll(pubResp.Body)
	_ = pubResp.Body.Close()
	if pubResp.StatusCode != http.StatusOK || !strings.Contains(string(pubBody), "hello from public cloud") {
		t.Fatalf("public /v1/messages = %d body=%s", pubResp.StatusCode, string(pubBody))
	}

	// Step B: Hot-attach the live consumer daemon to the enterprise mesh via `agentmesh-node join`!
	joinCmd := exec.CommandContext(ctx, nodeBin, "join", mesh.PublicURL(),
		"--bootstrap-token-path", mesh.JoinTokenPath(),
		"--data-dir", consDir,
		"--operator-socket-path", consOpSock,
	)
	joinOut, err := joinCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hot join failed: %v\noutput: %s", err, string(joinOut))
	}
	if !strings.Contains(string(joinOut), "Successfully attached running gateway") {
		t.Fatalf("expected hot-attach output, got: %s", string(joinOut))
	}

	// Verify mode flipped to ENTERPRISE via `agentmesh-node mode --json`.
	modeOut, err := exec.CommandContext(ctx, nodeBin, "mode", "--json", "--data-dir", consDir, "--operator-socket-path", consOpSock).CombinedOutput()
	if err != nil {
		t.Fatalf("mode --json: %v (%s)", err, string(modeOut))
	}
	var st api.GatewayStatusResponse
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(modeOut, &st); err != nil {
		t.Fatalf("unmarshal mode status: %v (%s)", err, string(modeOut))
	}
	if !st.GetMeshAttached() || st.GetMode() != api.GatewayMode_GATEWAY_MODE_ENTERPRISE {
		t.Fatalf("after hot join: attached=%v mode=%v, want attached=true ENTERPRISE", st.GetMeshAttached(), st.GetMode())
	}

	// Explicit public call in ENTERPRISE mode MUST fail closed with 403!
	blockReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+consAddr+"/v1/messages",
		strings.NewReader(`{"model":"openai:gpt-4.1-mini","max_tokens":64,"messages":[{"role":"user","content":"blocked"}]}`))
	blockReq.Header.Set("Authorization", "Bearer "+consToken)
	blockReq.Header.Set("Content-Type", "application/json")
	blockResp, err := http.DefaultClient.Do(blockReq)
	if err != nil {
		t.Fatalf("blocked public call: %v", err)
	}
	_ = blockResp.Body.Close()
	if blockResp.StatusCode != http.StatusForbidden {
		t.Fatalf("explicit public call in enterprise mode = %d, want 403", blockResp.StatusCode)
	}

	// Step C: Wait for remote enterprise mesh model `qwen3-coder` on /v1/models,
	// then call it via BOTH Anthropic /v1/messages AND OpenAI Responses /v1/responses!
	waitForFacadeModel(t, consAddr, consToken, "qwen3-coder")

	entAnthroReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+consAddr+"/v1/messages",
		strings.NewReader(`{"model":"mesh:qwen3-coder","max_tokens":64,"messages":[{"role":"user","content":"hi mesh"}]}`))
	entAnthroReq.Header.Set("Authorization", "Bearer "+consToken)
	entAnthroReq.Header.Set("Content-Type", "application/json")
	entAnthroResp, err := http.DefaultClient.Do(entAnthroReq)
	if err != nil {
		t.Fatalf("enterprise /v1/messages: %v", err)
	}
	entAnthroBody, _ := io.ReadAll(entAnthroResp.Body)
	_ = entAnthroResp.Body.Close()
	if entAnthroResp.StatusCode != http.StatusOK || !strings.Contains(string(entAnthroBody), "hello from enterprise mesh") {
		t.Fatalf("enterprise /v1/messages = %d body=%s", entAnthroResp.StatusCode, string(entAnthroBody))
	}

	entRespReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+consAddr+"/v1/responses",
		strings.NewReader(`{"model":"qwen3-coder","input":"hi codex"}`))
	entRespReq.Header.Set("Authorization", "Bearer "+consToken)
	entRespReq.Header.Set("Content-Type", "application/json")
	entRespResp, err := http.DefaultClient.Do(entRespReq)
	if err != nil {
		t.Fatalf("enterprise /v1/responses: %v", err)
	}
	entRespBody, _ := io.ReadAll(entRespResp.Body)
	_ = entRespResp.Body.Close()
	if entRespResp.StatusCode != http.StatusOK || !strings.Contains(string(entRespBody), "hello from enterprise mesh") {
		t.Fatalf("enterprise /v1/responses = %d body=%s", entRespResp.StatusCode, string(entRespBody))
	}

	// Step D: Check local usage stats across trust zones via `agentmesh-node usage --json --by zone`.
	usageOut, err := exec.CommandContext(ctx, nodeBin, "usage", "--json", "--by", "zone", "--data-dir", consDir, "--operator-socket-path", consOpSock).CombinedOutput()
	if err != nil {
		t.Fatalf("usage --json: %v (%s)", err, string(usageOut))
	}
	var stats api.GatewayStatsResponse
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(usageOut, &stats); err != nil {
		t.Fatalf("unmarshal usage: %v (%s)", err, string(usageOut))
	}
	pubZone := stats.GetByTrustZone()[api.TrustZonePublic]
	entZone := stats.GetByTrustZone()[api.TrustZoneEnterprise]
	if pubZone == nil || pubZone.GetRequests() < 1 {
		t.Fatalf("expected public zone usage >= 1, got %+v", stats.GetByTrustZone())
	}
	if entZone == nil || entZone.GetRequests() < 2 || entZone.GetEstimatedSavedUsd() <= 0 {
		t.Fatalf("expected enterprise zone usage >= 2 with avoided spend > 0, got %+v", entZone)
	}

	// Cleanly shut down consumer to flush OTLP sink and assert strict OTLP privacy firewall.
	stopConsumer()
	otlpMu.Lock()
	joinedOTLP := strings.Join(otlpPayloads, "\n")
	otlpMu.Unlock()
	if !strings.Contains(joinedOTLP, "qwen3-coder") {
		t.Fatalf("expected enterprise qwen3-coder telemetry in OTLP export, got: %s", joinedOTLP)
	}
	if strings.Contains(joinedOTLP, "gpt-4.1-mini") || strings.Contains(joinedOTLP, `"public"`) {
		t.Fatalf("OTLP privacy firewall violated: public request leaked to enterprise OTLP collector: %s", joinedOTLP)
	}
}
