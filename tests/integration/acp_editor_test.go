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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/node"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// stdioACPClient drives a real `agentmesh-node acp attach` subprocess over
// newline-delimited JSON-RPC 2.0 stdin/stdout, matching how Zed, JetBrains,
// VS Code, Neovim, and Emacs talk to custom ACP servers.
type stdioACPClient struct {
	t       *testing.T
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	lines   chan map[string]any
	stderr  *lockedBuffer
	done    chan struct{}
	exitErr error
}

func startEditorACPAttach(t *testing.T, ctx context.Context, nodeBin string, args ...string) *stdioACPClient {
	t.Helper()
	cmd := exec.CommandContext(ctx, nodeBin, append([]string{"acp", "attach"}, args...)...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	stderr := &lockedBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start agentmesh-node acp attach %v: %v", args, err)
	}
	c := &stdioACPClient{
		t:      t,
		cmd:    cmd,
		stdin:  stdin,
		lines:  make(chan map[string]any, 64),
		stderr: stderr,
		done:   make(chan struct{}),
	}
	go func() {
		defer close(c.lines)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
		for sc.Scan() {
			raw := bytes.TrimSpace(sc.Bytes())
			if len(raw) == 0 {
				continue
			}
			var msg map[string]any
			if json.Unmarshal(raw, &msg) == nil {
				c.lines <- msg
			}
		}
	}()
	go func() {
		c.exitErr = cmd.Wait()
		close(c.done)
	}()
	t.Cleanup(func() {
		_ = stdin.Close()
		select {
		case <-c.done:
		case <-time.After(2 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-c.done
		}
	})
	return c
}

func (c *stdioACPClient) send(msg map[string]any) {
	c.t.Helper()
	raw, err := json.Marshal(msg)
	if err != nil {
		c.t.Fatalf("marshal RPC: %v", err)
	}
	if _, err := c.stdin.Write(append(raw, '\n')); err != nil {
		c.t.Fatalf("write stdin (%s): %v\nstderr:\n%s", string(raw), err, c.stderr.String())
	}
}

func (c *stdioACPClient) readUntil(timeout time.Duration, desc string, match func(map[string]any) bool) map[string]any {
	c.t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var seen []string
	for {
		select {
		case msg, ok := <-c.lines:
			if !ok {
				c.t.Fatalf("acp attach stdout closed before %s (seen=%v)\nstderr:\n%s", desc, seen, c.stderr.String())
			}
			raw, _ := json.Marshal(msg)
			seen = append(seen, string(raw))
			if match(msg) {
				return msg
			}
		case <-timer.C:
			c.t.Fatalf("timed out waiting for %s (seen=%v)\nstderr:\n%s", desc, seen, c.stderr.String())
		}
	}
}

func (c *stdioACPClient) closeAndWait(timeout time.Duration) {
	c.t.Helper()
	_ = c.stdin.Close()
	select {
	case <-c.done:
		if c.exitErr != nil {
			c.t.Fatalf("acp attach exited with error: %v\nstderr:\n%s", c.exitErr, c.stderr.String())
		}
	case <-time.After(timeout):
		c.t.Fatalf("timed out waiting for acp attach exit\nstderr:\n%s", c.stderr.String())
	}
}

// TestACPEditorAttach_StdioLifecycleDiscoveryAndReplay verifies the exact stdio
// ACP workflow used by Zed, JetBrains IDEs, VS Code, Neovim, and Emacs over a
// real 2-node mesh with the compiled `agentmesh-node` binary:
//  1. Unpaired attach without --pair-code-path is refused (Zero-Trust default).
//  2. First attach with --pair-code-path binds the laptop PeerID, auto-remaps a
//     mismatched local IDE cwd to the remote single root, streams session/update,
//     forwards session/request_permission approval, and completes with end_turn.
//  3. Re-attaching via DHT discovery (`acp://devbox --session <id> --after-seq 0`)
//     without a pair code proves persistent peer-bound pairing, maps IDE
//     session/new onto the running session, and replays durable events from acp.db.
func TestACPEditorAttach_StdioLifecycleDiscoveryAndReplay(t *testing.T) {
	nodeBin := buildBinary(t, "cmd/agentmesh-node")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	meshSrv, cpURL := startStandaloneForACP(t, ctx)

	laptopNode, laptopStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), nil)
	laptopTok := "laptop-editor-tok"
	laptopRT, _ := startGatewaySidecarForTest(t, ctx, t.TempDir(), laptopStore, nil, laptopNode, laptopTok)
	tokFile := filepath.Join(t.TempDir(), "api.token")
	if err := os.WriteFile(tokFile, []byte(laptopTok+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	devboxRepoDir := filepath.Join(t.TempDir(), "remote-repo")
	if err := os.MkdirAll(devboxRepoDir, 0o755); err != nil {
		t.Fatalf("mkdir remote-repo: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	autoDetect := false
	acpCfg := api.ACPConfig{
		Enabled:           true,
		ServiceName:       "devbox",
		AllowedRoots:      []string{devboxRepoDir},
		AllowedPrincipals: []string{"node:" + laptopNode.Host.ID().String()},
		RequirePairCode:   true,
		AutoDetectAgents:  &autoDetect,
		Agents: []api.ACPAgentConfig{{
			ID:      "claude",
			Name:    "Fake Claude ACP",
			Command: []string{exe, "-test.run=TestIntegrationFakeACPAgentHelper"},
			Env:     map[string]string{"GO_WANT_INTEGRATION_ACP_AGENT": "1"},
		}},
	}
	devboxCfg := &node.NodeConfigComplete{Gateway: api.GatewayConfig{Mode: "mesh"}, ACP: acpCfg}
	devboxDataDir := t.TempDir()
	devboxNode, devboxStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), devboxCfg)
	devboxRT, _ := startGatewaySidecarForTest(t, ctx, devboxDataDir, devboxStore, devboxCfg, devboxNode, "devbox-tok")
	sup := registerInProcessACPSupervisor(t, ctx, devboxDataDir, devboxRT, devboxNode, acpCfg)

	devboxPeerID := devboxNode.Host.ID().String()
	waitForACPDiscovery(t, ctx, laptopNode, "devbox", devboxPeerID)

	// 1. Unpaired attach without --pair-code-path MUST be refused.
	unpaired := startEditorACPAttach(t, ctx, nodeBin,
		fmt.Sprintf("%s/devbox", devboxPeerID),
		"--api-addr", laptopRT.BoundHTTPAddr,
		"--api-token-path", tokFile,
	)
	unpaired.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      "unpaired-init",
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": 1},
	})
	refused := unpaired.readUntil(5*time.Second, "unpaired initialize error", func(m map[string]any) bool {
		return m["id"] == "unpaired-init"
	})
	if refused["error"] == nil {
		t.Fatalf("expected error for unpaired initialize without pair code, got: %#v", refused)
	}
	unpaired.closeAndWait(3 * time.Second)

	// 2. First-time editor attach with --pair-code-path binds laptop PeerID,
	// auto-remaps mismatched local IDE cwd, streams updates, and approves permission.
	code, _, err := sup.MintPairCode("", 5*time.Minute)
	if err != nil {
		t.Fatalf("MintPairCode: %v", err)
	}
	pairCodeFile := filepath.Join(t.TempDir(), "pair.code")
	if err := os.WriteFile(pairCodeFile, []byte(code+"\n"), 0o600); err != nil {
		t.Fatalf("write pair code file: %v", err)
	}

	editor := startEditorACPAttach(t, ctx, nodeBin,
		fmt.Sprintf("%s/devbox", devboxPeerID),
		"--agent", "claude",
		"--pair-code-path", pairCodeFile,
		"--api-addr", laptopRT.BoundHTTPAddr,
		"--api-token-path", tokFile,
	)
	editor.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      "init-1",
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": 1, "clientInfo": map[string]any{"name": "test-ide", "version": "1.0"}},
	})
	initReply := editor.readUntil(5*time.Second, "initialize result", func(m map[string]any) bool {
		return m["id"] == "init-1"
	})
	if initReply["error"] != nil {
		t.Fatalf("initialize returned error: %#v", initReply)
	}

	// Editors send their local laptop folder as cwd; the bridge auto-remaps it
	// to the devbox's single allowed root so session/new succeeds seamlessly.
	editor.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      "new-1",
		"method":  "session/new",
		"params":  map[string]any{"cwd": "/Users/local-laptop/not-on-devbox"},
	})
	newReply := editor.readUntil(5*time.Second, "session/new result", func(m map[string]any) bool {
		return m["id"] == "new-1"
	})
	if newReply["error"] != nil {
		t.Fatalf("session/new with mismatched local cwd returned error: %#v", newReply)
	}
	newResult, _ := newReply["result"].(map[string]any)
	sessID, _ := newResult["sessionId"].(string)
	if sessID == "" {
		t.Fatalf("session/new missing sessionId: %#v", newReply)
	}

	editor.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      "prompt-1",
		"method":  "session/prompt",
		"params": map[string]any{
			"sessionId": sessID,
			"prompt":    []map[string]any{{"type": "text", "text": "check repo"}},
		},
	})

	editor.readUntil(5*time.Second, "streaming agent chunk", func(m map[string]any) bool {
		raw, _ := json.Marshal(m)
		return m["method"] == "session/update" && strings.Contains(string(raw), "analyzing repository")
	})

	permReq := editor.readUntil(5*time.Second, "session/request_permission", func(m map[string]any) bool {
		return m["method"] == "session/request_permission" && m["id"] != nil
	})
	editor.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      permReq["id"],
		"result":  map[string]any{"outcome": map[string]any{"outcome": "selected", "optionId": "allow_once"}},
	})

	var sawBuildGreen, sawEndTurn bool
	for !(sawBuildGreen && sawEndTurn) {
		msg := editor.readUntil(5*time.Second, "build green and end_turn", func(m map[string]any) bool {
			raw, _ := json.Marshal(m)
			if m["method"] == "session/update" && strings.Contains(string(raw), "build green") {
				return true
			}
			return m["id"] == "prompt-1"
		})
		raw, _ := json.Marshal(msg)
		if msg["method"] == "session/update" && strings.Contains(string(raw), "build green") {
			sawBuildGreen = true
		}
		if msg["id"] == "prompt-1" {
			res, _ := msg["result"].(map[string]any)
			if res["stopReason"] != "end_turn" {
				t.Fatalf("prompt-1 stopReason = %v, want end_turn (%#v)", res["stopReason"], msg)
			}
			sawEndTurn = true
		}
	}
	editor.closeAndWait(3 * time.Second)

	// 3. Re-attach via DHT discovery (`acp://devbox --session <id> --after-seq 0`)
	// with NO pair code: proves peer-bound pairing persisted in acp.db, IDE
	// session/new transparently loads the existing session, and buffered events replay.
	handoff := startEditorACPAttach(t, ctx, nodeBin,
		"acp://devbox",
		"--session", sessID,
		"--after-seq", "0",
		"--cwd", devboxRepoDir,
		"--api-addr", laptopRT.BoundHTTPAddr,
		"--api-token-path", tokFile,
	)
	handoff.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      "init-2",
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": 1},
	})
	init2 := handoff.readUntil(5*time.Second, "handoff initialize", func(m map[string]any) bool {
		return m["id"] == "init-2"
	})
	if init2["error"] != nil {
		t.Fatalf("handoff initialize without pair code returned error: %#v", init2)
	}

	handoff.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      "new-2",
		"method":  "session/new",
		"params":  map[string]any{"cwd": "/Users/local-laptop/other-dir"},
	})
	new2 := handoff.readUntil(5*time.Second, "handoff session/new mapped to session/load", func(m map[string]any) bool {
		return m["id"] == "new-2"
	})
	if new2["error"] != nil {
		t.Fatalf("handoff session/new returned error: %#v", new2)
	}
	new2Res, _ := new2["result"].(map[string]any)
	if new2Res["sessionId"] != sessID {
		t.Fatalf("handoff sessionId = %v, want existing %q", new2Res["sessionId"], sessID)
	}

	var replayedAnalyze, replayedGreen bool
	for !(replayedAnalyze && replayedGreen) {
		msg := handoff.readUntil(5*time.Second, "replayed buffered updates", func(m map[string]any) bool {
			return m["method"] == "session/update"
		})
		raw, _ := json.Marshal(msg)
		if strings.Contains(string(raw), "analyzing repository") {
			replayedAnalyze = true
		}
		if strings.Contains(string(raw), "build green") {
			replayedGreen = true
		}
	}
	handoff.closeAndWait(3 * time.Second)
}
