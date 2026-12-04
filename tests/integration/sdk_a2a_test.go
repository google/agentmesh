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
	"context"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/a2aproject/a2a-go/v2/a2asrv"
	"github.com/google/agentmesh/api"
)

// TestNativeSDKA2A runs the examples written with the official A2A SDKs
// (sdk/js/examples/a2a-call.ts, sdk/python/examples/a2a_call.py) against a
// real mesh. A stock a2asrv agent runs behind the agentmesh-node as
// a2a://agent. A caller per language reaches it by the node's peer ID with
// the A2A SDK's client over the mesh SDK's transport: it fetches the agent
// card, sends a message and gets an answer that names the caller the node
// verified for the agent's server. A language whose toolchain or A2A SDK is
// missing is skipped.
func TestNativeSDKA2A(t *testing.T) {
	mesh := startSDKMesh(t, svcDecl{Type: "a2a", Name: "agent", TargetURL: startEchoA2AAgent(t)})

	var launchers []sdkExampleLauncher
	for _, l := range sdkExampleLaunchers {
		_, skip := l.cmd(context.Background(), mesh.root, "a2a-call")
		if skip == "" {
			skip = a2aSDKMissing(mesh.root, l.name)
		}
		if skip != "" {
			t.Logf("%s SDK skipped: %s", l.name, skip)
			continue
		}
		launchers = append(launchers, l)
	}
	if len(launchers) == 0 {
		t.Skip("no SDK toolchain with the A2A SDK available; see sdk/README.md")
	}
	waitForNodeServices(t, mesh, svcDecl{Type: "a2a", Name: "agent"})

	for _, l := range launchers {
		l := l
		t.Run(l.name+"-calls-the-agent", func(t *testing.T) {
			t.Parallel()
			tokenPath := filepath.Join(t.TempDir(), "join-token")
			if err := os.WriteFile(tokenPath, []byte(mintBootstrapToken(t, mesh.baseURL, mesh.adminToken)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			env := []string{"AGENTMESH_CONTROL_PLANE_URL=" + mesh.baseURL, "AGENTMESH_STATE_DIR=" + filepath.Join(t.TempDir(), "state"), "AGENTMESH_BOOTSTRAP_TOKEN_PATH=" + tokenPath}

			out := runExample(t, mesh.root, l, env, "a2a-call", mesh.samNode.peerID.String(), "a2a://agent", "hello from "+l.name)
			caller := expectLine(t, out, "on the mesh as ")
			expectLine(t, out, "agent: Echo agent, ")
			// The agent's server saw the verified caller, never a name the
			// caller chose.
			if want := caller + " said: hello from " + l.name; !strings.Contains(out, want) {
				t.Fatalf("%s calling the agent: want %q in\n%s", l.name, want, out)
			}
		})
	}
}

// startEchoA2AAgent is a stock a2asrv agent that answers a message with
// who said it and its text. Who said it is X-Peer-Id: the caller the
// agentmesh-node in front of the agent verified. It returns the agent's URL.
func startEchoA2AAgent(t *testing.T) string {
	t.Helper()
	echo := a2asrv.AgentExecutorFunc(func(_ context.Context, ec *a2asrv.ExecutorContext) iter.Seq2[a2a.Event, error] {
		return func(yield func(a2a.Event, error) bool) {
			caller, ok := ec.ServiceParams.Get(api.HeaderPeerID)
			if !ok {
				yield(nil, fmt.Errorf("the request carries no %s", api.HeaderPeerID))
				return
			}
			if ec.Message == nil || len(ec.Message.Parts) == 0 {
				yield(nil, errors.New("the message has no part"))
				return
			}
			yield(a2a.NewMessageForTask(a2a.MessageRoleAgent, ec, a2a.NewTextPart(strings.Join(caller, ",")+" said: "+ec.Message.Parts[0].Text())), nil)
		}
	})
	mux := http.NewServeMux()
	mux.Handle("/", a2asrv.NewJSONRPCHandler(a2asrv.NewHandler(echo)))
	agent := httptest.NewServer(mux)
	mux.Handle(a2asrv.WellKnownAgentCardPath, a2asrv.NewStaticAgentCardHandler(&a2a.AgentCard{
		Name:                "Echo agent",
		Description:         "answers every message with what it said and who sent it",
		Version:             "1.0.0",
		SupportedInterfaces: []*a2a.AgentInterface{{URL: agent.URL + "/", ProtocolBinding: a2a.TransportProtocolJSONRPC, ProtocolVersion: "1.0"}},
		DefaultInputModes:   []string{"text/plain"},
		DefaultOutputModes:  []string{"text/plain"},
		Skills:              []a2a.AgentSkill{{ID: "echo", Name: "Echo", Description: "Repeats the message.", Tags: []string{"echo"}}},
	}))
	t.Cleanup(agent.Close)
	return agent.URL
}

// a2aSDKMissing reports why a language's A2A example cannot run: the A2A
// SDK is a dependency of the examples, not of the packages.
func a2aSDKMissing(root, lang string) string {
	switch lang {
	case "js":
		if _, err := os.Stat(filepath.Join(root, "sdk", "js", "node_modules", "@a2a-js", "sdk")); err != nil {
			return "@a2a-js/sdk is not installed (cd sdk/js && npm ci)"
		}
	case "python":
		python := filepath.Join(root, "sdk", "python", ".venv", "bin", "python")
		if _, err := os.Stat(python); err != nil {
			python = "python3"
		}
		if err := exec.Command(python, "-c", "import a2a.client").Run(); err != nil {
			return "a2a-sdk is not importable (pip install -e 'sdk/python[examples]')"
		}
	}
	return ""
}
