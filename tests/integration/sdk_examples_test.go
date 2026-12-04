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
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

// sdkExampleLauncher starts one of the example programs the SDK READMEs and
// the Native SDKs guide embed (sdk/js/examples, sdk/python/examples), so
// the documented programs are the ones exercised here.
type sdkExampleLauncher struct {
	name string
	cmd  func(ctx context.Context, root, example string, args ...string) (*exec.Cmd, string)
}

var sdkExampleLaunchers = []sdkExampleLauncher{
	{
		name: "js",
		cmd: func(ctx context.Context, root, example string, args ...string) (*exec.Cmd, string) {
			entry := filepath.Join(root, "sdk", "js", "build", "examples", example+".js")
			if _, err := exec.LookPath("node"); err != nil {
				return nil, "node is not installed"
			}
			if _, err := os.Stat(entry); err != nil {
				return nil, "sdk/js examples are not built (cd sdk/js && npm ci && npm run build && npm run examples)"
			}
			return exec.CommandContext(ctx, "node", append([]string{entry}, args...)...), ""
		},
	},
	{
		name: "python",
		cmd: func(ctx context.Context, root, example string, args ...string) (*exec.Cmd, string) {
			python := filepath.Join(root, "sdk", "python", ".venv", "bin", "python")
			if _, err := os.Stat(python); err != nil {
				var lookErr error
				if python, lookErr = exec.LookPath("python3"); lookErr != nil {
					return nil, "python3 is not installed"
				}
			}
			probe, _ := agentMeshProbes.LoadOrStore(python, sync.OnceValue(func() bool {
				return exec.Command(python, "-c", "import agent_mesh.session").Run() == nil
			}))
			if !probe.(func() bool)() {
				return nil, "agent_mesh is not importable with libp2p (pip install -e sdk/python)"
			}
			// Python names its files with underscores: a2a-call is a2a_call.py.
			entry := filepath.Join(root, "sdk", "python", "examples", strings.ReplaceAll(example, "-", "_")+".py")
			return exec.CommandContext(ctx, python, append([]string{entry}, args...)...), ""
		},
	},
}

// agentMeshProbes holds, per interpreter, whether it imports agent_mesh with
// libp2p. Each probe starts Python, about a second, so it runs once.
var agentMeshProbes sync.Map

// TestNativeSDKExamples runs the programs the SDK READMEs and the Native
// SDKs guide embed, unchanged, against a real mesh. Each SDK's call example
// enrolls with a bootstrap token and reaches the agentmesh-node's mcp://calc,
// its A2A agent and its egress destination, each found by name, and the
// agent's card once more on the node named by its peer ID. The first
// run spends the token, the later runs resume from the state directory
// without one, and so do the other SDK's call example and a agentmesh-node
// after `state import`. TestSDKCanaryScript enrolls both SDKs' examples with
// an OIDC token through AGENTMESH_JWT_PATH.
func TestNativeSDKExamples(t *testing.T) {
	mesh := startSDKMesh(t)

	var launchers []sdkExampleLauncher
	for _, l := range sdkExampleLaunchers {
		if _, skip := l.cmd(context.Background(), mesh.root, "call"); skip != "" {
			t.Logf("%s SDK skipped: %s", l.name, skip)
			continue
		}
		launchers = append(launchers, l)
	}
	if len(launchers) == 0 {
		t.Skip("no SDK toolchain available; see sdk/README.md")
	}
	waitForNodeServices(t, mesh, svcDecl{Type: "mcp", Name: "calc"}, svcDecl{Type: "a2a", Name: sdkMeshAgentName}, svcDecl{Type: "egress", Name: sdkMeshEgressHost})
	node := mesh.samNode.peerID.String()
	agentCardPath := "/mesh/" + node + "/a2a/" + sdkMeshAgentName

	for _, l := range launchers {
		l := l
		t.Run(l.name+"-calls", func(t *testing.T) {
			t.Parallel()
			stateDir := filepath.Join(t.TempDir(), "state")
			tokenPath := filepath.Join(t.TempDir(), "join-token")
			if err := os.WriteFile(tokenPath, []byte(mintBootstrapToken(t, mesh.baseURL, mesh.adminToken)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			withToken := []string{"AGENTMESH_CONTROL_PLANE_URL=" + mesh.baseURL, "AGENTMESH_STATE_DIR=" + stateDir, "AGENTMESH_BOOTSTRAP_TOKEN_PATH=" + tokenPath}
			withoutToken := withToken[:2]

			// The first run spends the token: the agentmesh-node's calc over MCP,
			// found by name.
			out := runExample(t, mesh.root, l, withToken, "call", "mcp://calc", "add", `{"a": 1, "b": 2}`)
			caller := expectLine(t, out, "on the mesh as ")
			expectLine(t, out, "mcp://calc is served by "+node)
			expectLine(t, out, "tools: add")
			expectLine(t, out, "fake-result:add")

			// The state directory now holds the identity and credential; the
			// token file is gone and not needed. The node's A2A agent, found
			// by name: its card names the agent's address on the mesh.
			if err := os.Remove(tokenPath); err != nil {
				t.Fatal(err)
			}
			out = runExample(t, mesh.root, l, withoutToken, "call", "a2a://"+sdkMeshAgentName, "/.well-known/agent-card.json")
			if got := expectLine(t, out, "on the mesh as "); got != caller {
				t.Fatalf("second run joined as %s, want the identity of the first run %s", got, caller)
			}
			if got := expectLine(t, out, "a2a://"+sdkMeshAgentName+" is served by "); got != node {
				t.Fatalf("a2a://%s is served by %s, want the agentmesh-node %s", sdkMeshAgentName, got, node)
			}
			if card := expectLine(t, out, "200 "); !strings.Contains(card, agentCardPath) {
				t.Fatalf("agent card %q does not name the mesh path %s", card, agentCardPath)
			}

			// An egress destination is a service of the node that serves it,
			// found by name like any other; the destination sees the node's
			// credential and nothing of the caller.
			egressPath := "/repos/acme/" + l.name
			out = runExample(t, mesh.root, l, withoutToken, "call", "egress://"+sdkMeshEgressHost, egressPath)
			if got := expectLine(t, out, "egress://"+sdkMeshEgressHost+" is served by "); got != node {
				t.Fatalf("egress://%s is served by %s, want the agentmesh-node %s", sdkMeshEgressHost, got, node)
			}
			expectLine(t, out, "204 ")
			var reached *http.Request
			for _, r := range mesh.egressSeen() {
				if r.URL.Path == egressPath {
					reached = r
				}
			}
			if reached == nil {
				t.Fatalf("the destination never saw %s", egressPath)
			}
			if got := reached.Header.Get("Authorization"); got != "Bearer "+sdkMeshEgressCredential {
				t.Fatalf("the destination saw Authorization %q, want the node's credential", got)
			}
			for name := range reached.Header {
				if strings.HasPrefix(name, "X-Mesh-") || strings.HasPrefix(name, "X-Forwarded-") || name == api.HeaderPeerID {
					t.Fatalf("the destination saw %s", name)
				}
			}

			// The state directory is the same layout in every implementation:
			// the other SDK's call example resumes this identity from it, and
			// so does a agentmesh-node after `state import`. Each proves it by
			// reaching the agent as the same peer. The other SDK (this one
			// when it is the only toolchain) names the node by its peer ID:
			// no lookup, and the path defaults to the agent card.
			for _, other := range launchers {
				if other.name == l.name && len(launchers) > 1 {
					continue
				}
				out := runExample(t, mesh.root, other, withoutToken, "call", node, "a2a://"+sdkMeshAgentName)
				if got := expectLine(t, out, "on the mesh as "); got != caller {
					t.Fatalf("%s resumed %s's state directory as %s, want %s", other.name, l.name, got, caller)
				}
				if got := expectLine(t, out, "a2a://"+sdkMeshAgentName+" is served by "); got != node {
					t.Fatalf("a2a://%s on the peer %s is served by %s through %s", sdkMeshAgentName, node, got, other.name)
				}
				if card := expectLine(t, out, "200 "); !strings.Contains(card, agentCardPath) {
					t.Fatalf("agent card %q by peer ID through %s does not name the mesh path %s", card, other.name, agentCardPath)
				}
			}
			importedNode := importStateIntoNode(t, mesh, stateDir)
			if importedNode.peerID.String() != caller {
				t.Fatalf("agentmesh-node imported %s's state directory as %s, want %s", l.name, importedNode.peerID, caller)
			}
			importedAPI := importedNode.waitForAPI(t)
			waitForPeerOnRouter(t, mesh.cpPort, mesh.adminToken, caller, 10*time.Second)
			// The node's A2A egress path reaches the agent by peer ID.
			status, body := egressGet(t, importedAPI, "imported-token", agentCardPath+"/.well-known/agent-card.json")
			if status != 200 || !strings.Contains(body, agentCardPath) {
				t.Fatalf("agent card through the imported node: got %d %s, want 200 naming %s", status, body, agentCardPath)
			}
		})
	}
}

// importStateIntoNode runs `agentmesh-node state import` on a fresh data directory
// and starts a node from it, so the node runs as the member the directory
// holds. The import refuses a token: the identity is already enrolled.
func importStateIntoNode(t *testing.T, mesh *sdkMesh, stateDir string) *backgroundNode {
	t.Helper()
	nodeBin := buildBinary(t, "./cmd/agentmesh-node")
	nodeHome := filepath.Join(t.TempDir(), "imported")
	dataDir := filepath.Join(nodeHome, "data")
	importCmd := exec.Command(nodeBin, "state", "import", stateDir, "--data-dir", dataDir)
	importCmd.Dir = mesh.root
	if out, err := importCmd.CombinedOutput(); err != nil {
		t.Fatalf("agentmesh-node state import: %v\n%s", err, out)
	}
	return launchNode(t, nodeBin,
		append(os.Environ(), "HOME="+nodeHome, "XDG_CONFIG_HOME="+filepath.Join(nodeHome, ".config")),
		nodeHome, "run",
		"--data-dir", dataDir,
		"--control-plane", mesh.baseURL,
		"--allow-loopback",
		"--api-token-path", tokenPath(t, "imported-token"),
		"--discovery-interval", "100ms",
		"--log-level", "debug",
	)
}

// runExample runs an example that exits on its own to completion and returns its stdout.
func runExample(t *testing.T, root string, l sdkExampleLauncher, env []string, example string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd, skip := l.cmd(ctx, root, example, args...)
	if skip != "" {
		t.Fatalf("%s: %s", l.name, skip)
	}
	cmd.Env = append(os.Environ(), env...)
	cmd.Dir = root
	stderr := &bytes.Buffer{}
	cmd.Stderr = stderr
	stdout, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s %s %v failed: %v\nstdout:\n%s\nstderr:\n%s", l.name, example, args, err, stdout, stderr.String())
	}
	return string(stdout)
}

// expectLine returns the rest of the first stdout line starting with prefix.
func expectLine(t *testing.T, out, prefix string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	t.Fatalf("no line starting with %q in output:\n%s", prefix, out)
	return ""
}
