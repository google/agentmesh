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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/acp"
	"github.com/google/agentmesh/internal/node"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestNativeSDKACPWireInterop verifies real TypeScript/JavaScript SDK (sdk/js)
// wire interoperability with a real Go agentmesh-node over BOTH:
//  1. session.openACPStream() -> raw /mesh/acp/1.0.0 NDJSON command pass-through ("rawbox")
//  2. session.fetch() -> standard ACP JSON-RPC 2.0 over /libp2p-http HTTP POST + SSE ("devbox")
//
// Named TestNativeSDK* and placed in sdk_acp_test.go so the SDK workflow
// (.github/workflows/sdk.yml) builds sdk/js and runs it, while Go-only CI skips
// when sdk/js/dist/index.js is not built.
func TestNativeSDKACPWireInterop(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	root := repoRoot(t)
	sdkEntry := filepath.Join(root, "sdk", "js", "dist", "index.js")
	if _, err := os.Stat(sdkEntry); err != nil {
		t.Skip("sdk/js is not built: cd sdk/js && npm ci && npm run build")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	meshSrv, cpURL := startStandaloneForACP(t, ctx)

	tokenFile := filepath.Join(t.TempDir(), "join.tok")
	if err := os.WriteFile(tokenFile, []byte(meshSrv.JoinToken()), 0600); err != nil {
		t.Fatal(err)
	}
	repoDir := filepath.Join(t.TempDir(), "jsinterop")
	if err := os.MkdirAll(repoDir, 0755); err != nil {
		t.Fatal(err)
	}

	script := `
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
const { AgentMesh, MeshSession } = await import(pathToFileURL(process.env.SDK_ENTRY).href);
const trace = (msg) => process.stderr.write("[js-interop] " + msg + "\n");

const mesh = await AgentMesh.enroll({
  controlPlaneUrl: process.env.CP_URL,
  allowInsecure: true,
  stateDir: process.env.JS_STATE_DIR,
  bootstrapTokenPath: process.env.JOIN_TOKEN_PATH,
  pollIntervalMs: 100,
});
trace("enrolled " + mesh.peerId);
process.stdout.write(JSON.stringify({ phase: "enrolled", peer_id: mesh.peerId }) + "\n");

const rl = createInterface({ input: process.stdin });
const nextLine = () => new Promise((resolve) => rl.once("line", resolve));
const goMsg = JSON.parse(await nextLine());
trace("joining mesh");

const session = await mesh.join({
  listenAddrs: ["/ip4/127.0.0.1/tcp/0"],
  signal: AbortSignal.timeout(15_000),
  controlPlaneSyncIntervalMs: 0,
  controlPlaneSyncJitterMs: 0,
});
trace("joined mesh");

try {
  // 1. Raw /mesh/acp/1.0.0 command pass-through via session.openACPStream().
  const rawStream = await session.openACPStream(goMsg.devbox_addr, "rawbox", {
    signal: AbortSignal.timeout(10_000),
  });
  await rawStream.sendLine(JSON.stringify({
    jsonrpc: "2.0", id: "raw-init", method: "initialize", params: { protocolVersion: 1 },
  }));
  let rawReply = "";
  for await (const line of rawStream.lines()) {
    rawReply = line;
    break;
  }
  await rawStream.close();
  trace("raw /mesh/acp/1.0.0 pass-through OK");

  // 2. Standard ACP JSON-RPC 2.0 over HTTP POST + SSE via session.fetch()!
  const meshFetch = session.fetch();
  const acpURL = MeshSession.meshURL(goMsg.devbox_peer_id, "acp://devbox", "/acp");
  const postRPC = async (payload) => {
    const resp = await meshFetch(acpURL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(10_000),
    });
    if (!resp.ok) {
      throw new Error("POST /acp failed: " + resp.status + " " + (await resp.text()));
    }
    return await resp.json();
  };

  const initResp = await postRPC({
    jsonrpc: "2.0", id: "init1", method: "initialize", params: { protocolVersion: 1 },
  });
  const serviceName = initResp.result?._meta?.agentmesh?.serviceName ?? "";

  const newResp = await postRPC({
    jsonrpc: "2.0", id: "new1", method: "session/new",
    params: { cwd: goMsg.repo_dir, _meta: { agentId: "claude" } },
  });
  const sid = newResp.result?.sessionId ?? "";
  trace("created supervised session " + sid);

  // Open SSE stream over /libp2p-http using standard fetch().
  const sseAbort = new AbortController();
  const sseResp = await meshFetch(acpURL + "?sessionId=" + encodeURIComponent(sid) + "&afterSeq=0", {
    method: "GET",
    headers: { accept: "text/event-stream" },
    signal: sseAbort.signal,
  });
  if (!sseResp.ok || !sseResp.body) {
    throw new Error("GET SSE failed: " + sseResp.status);
  }

  let permRpcId = "";
  let sawEndTurn = false;
  let sseEvents = 0;
  let resolvePerm;
  const permSeen = new Promise((r) => { resolvePerm = r; });
  let resolveTurn;
  const turnSeen = new Promise((r) => { resolveTurn = r; });

  const reader = sseResp.body.getReader();
  const decoder = new TextDecoder();
  const pumpSSE = (async () => {
    let buf = "";
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        let nl;
        while ((nl = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, nl).replace(/\r$/, "");
          buf = buf.slice(nl + 1);
          if (!line.startsWith("data: ")) continue;
          sseEvents++;
          const msg = JSON.parse(line.slice(6));
          if (msg.method === "session/request_permission" && msg.id && !permRpcId) {
            permRpcId = msg.id;
            resolvePerm(permRpcId);
          }
          if (msg.params?.update?.sessionUpdate === "agentmesh_turn_complete") {
            sawEndTurn = true;
            resolveTurn();
          }
        }
      }
    } catch {
      // expected on sseAbort
    }
  })();

  const promptPromise = postRPC({
    jsonrpc: "2.0", id: "p1", method: "session/prompt",
    params: { sessionId: sid, prompt: [{ type: "text", text: "need_perm" }] },
  });

  const gotPerm = await permSeen;
  trace("resolving permission " + gotPerm);
  await postRPC({
    jsonrpc: "2.0",
    id: gotPerm,
    result: { outcome: { outcome: "selected", optionId: "allow_once" } },
  });
  const promptResp = await promptPromise;
  await turnSeen;
  sseAbort.abort();
  await pumpSSE;

  const usageResp = await postRPC({
    jsonrpc: "2.0", id: "u1", method: "agentmesh/usage", params: { window: "1h" },
  });

  process.stdout.write(JSON.stringify({
    phase: "done",
    raw_ok: rawReply.includes('"protocolVersion":1') && rawReply.includes('"raw-init"'),
    service_name: serviceName,
    session_id: sid,
    perm_rpc_id: gotPerm,
    saw_end_turn: sawEndTurn,
    prompt_ok: promptResp.result?.stopReason === "end_turn",
    usage_ok: Boolean(usageResp.result && typeof usageResp.result === "object"),
    sse_events: sseEvents,
  }) + "\n");
} finally {
  await Promise.race([session.close(), new Promise((r) => setTimeout(r, 2_000).unref())]);
}
process.exit(0);
`
	scriptFile := filepath.Join(t.TempDir(), "interop.mjs")
	if err := os.WriteFile(scriptFile, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(ctx, nodeBin, scriptFile)
	cmd.Env = append(os.Environ(),
		"SDK_ENTRY="+sdkEntry,
		"CP_URL="+cpURL,
		"JS_STATE_DIR="+t.TempDir(),
		"JOIN_TOKEN_PATH="+tokenFile,
	)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderrBuf syncBuffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start node interop driver: %v", err)
	}
	t.Cleanup(func() {
		_ = stdinPipe.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	br := bufio.NewReader(stdoutPipe)
	enrolledLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read enrolled line: %v (stderr: %s)", err, stderrBuf.String())
	}
	var enrolled struct {
		Phase  string `json:"phase"`
		PeerID string `json:"peer_id"`
	}
	if err := json.Unmarshal([]byte(enrolledLine), &enrolled); err != nil || enrolled.PeerID == "" {
		t.Fatalf("unexpected enrolled output %q: %v (stderr: %s)", enrolledLine, err, stderrBuf.String())
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	acpCfg := api.ACPConfig{
		Enabled:           true,
		ServiceName:       "devbox",
		AllowedRoots:      []string{repoDir},
		AllowedPrincipals: []string{"node:" + enrolled.PeerID},
		AutoDetectAgents:  &autoDetect,
		Agents: []api.ACPAgentConfig{{
			ID:      "claude",
			Command: []string{exe, "-test.run=TestIntegrationFakeACPAgentHelper"},
			Env:     map[string]string{"GO_WANT_INTEGRATION_ACP_AGENT": "1"},
		}},
	}
	devboxCfg := &node.NodeConfigComplete{Gateway: api.GatewayConfig{Mode: "mesh"}, ACP: acpCfg}
	devboxDataDir := t.TempDir()
	devboxNode, devboxStore := enrollStandaloneMember(t, ctx, cpURL, meshSrv.JoinToken(), devboxCfg)
	devboxRT, _ := startGatewaySidecarForTest(t, ctx, devboxDataDir, devboxStore, devboxCfg, devboxNode, "devbox-tok")
	registerInProcessACPSupervisor(t, ctx, devboxDataDir, devboxRT, devboxNode, acpCfg)

	rawSvc, err := node.NewServiceFromRequest(&api.RegisterServiceRequest{
		Service: &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_ACP, Name: "rawbox"},
		Backend: &api.RegisterServiceRequest_Command{
			Command: &api.CommandBackend{
				Command: []string{exe, "-test.run=TestIntegrationFakeACPAgentHelper"},
				Env:     map[string]string{"GO_WANT_INTEGRATION_ACP_AGENT": "1"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := devboxNode.Services().Register(ctx, rawSvc); err != nil {
		t.Fatal(err)
	}

	var devboxAddr string
	for _, a := range devboxNode.Host.Addrs() {
		if strings.Contains(a.String(), "/tcp/") {
			devboxAddr = a.String() + "/p2p/" + devboxNode.Host.ID().String()
			break
		}
	}
	if devboxAddr == "" {
		t.Fatalf("devbox has no TCP listen addr: %v", devboxNode.Host.Addrs())
	}

	goPayload, _ := json.Marshal(map[string]string{
		"devbox_addr":    devboxAddr,
		"devbox_peer_id": devboxNode.Host.ID().String(),
		"repo_dir":       repoDir,
	})
	if _, err := stdinPipe.Write(append(goPayload, '\n')); err != nil {
		t.Fatalf("write go payload: %v", err)
	}

	doneLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read interop result: %v (stderr: %s)", err, stderrBuf.String())
	}
	var res struct {
		Phase       string `json:"phase"`
		RawOK       bool   `json:"raw_ok"`
		ServiceName string `json:"service_name"`
		SessionID   string `json:"session_id"`
		PermRPCID   string `json:"perm_rpc_id"`
		SawEndTurn  bool   `json:"saw_end_turn"`
		PromptOK    bool   `json:"prompt_ok"`
		UsageOK     bool   `json:"usage_ok"`
		SSEEvents   int    `json:"sse_events"`
	}
	if err := json.Unmarshal([]byte(doneLine), &res); err != nil {
		t.Fatalf("decode interop result %q: %v (stderr: %s)", doneLine, err, stderrBuf.String())
	}
	if res.Phase != "done" || !res.RawOK || res.ServiceName != "devbox" || res.SessionID == "" ||
		!strings.HasPrefix(res.PermRPCID, acp.PermissionRPCIDPrefix) || !res.SawEndTurn ||
		!res.PromptOK || !res.UsageOK || res.SSEEvents < 4 {
		t.Fatalf("unexpected JS SDK interop result: %+v (stderr: %s)", res, stderrBuf.String())
	}
}
