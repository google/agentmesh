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
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

const sdkCanaryTemplate = ".github/k8s/agentmesh-sdk-canary-template.yaml"

// canaryVerdict is one line the canary script prints per call.
type canaryVerdict struct {
	Canary    string `json:"canary"`
	OK        bool   `json:"ok"`
	AgentPeer string `json:"agent_peer"`
	CallS     int    `json:"call_s"`
	Error     string `json:"error"`
	Detail    string `json:"detail"`
}

// TestSDKCanaryScript runs the testnet's SDK canary script, taken from
// .github/k8s/agentmesh-sdk-canary-template.yaml, the way its pod runs it: it
// finds a2a://agentmesh-canary-echo by name with each language's call example, here a stock
// A2A agent behind the agentmesh-node, and calls the provider it names with
// that language's A2A example, enrolled with a projected token, the caller
// resuming its identity from AGENTMESH_STATE_DIR on the second call. The
// script reports each call as one JSON line and keeps the readiness file
// while the last call succeeded; a failed discovery or call is reported by
// the line that names the error.
func TestSDKCanaryScript(t *testing.T) {
	t.Run("configmap precedes deployments and pod templates carry script checksum", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot(t), sdkCanaryTemplate))
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		cmIdx := strings.Index(text, "kind: ConfigMap")
		depIdx := strings.Index(text, "kind: Deployment")
		if cmIdx < 0 || depIdx < 0 || cmIdx > depIdx {
			t.Fatalf("%s: ConfigMap (offset %d) must precede Deployment (offset %d) so pods do not mount a stale canary.sh", sdkCanaryTemplate, cmIdx, depIdx)
		}
		const wantAnno = `checksum/canary-script: "${CANARY_SCRIPT_SHA}"`
		if got := strings.Count(text, wantAnno); got != 2 {
			t.Fatalf("%s: found %d %q annotations, want 2 (one per canary Deployment)", sdkCanaryTemplate, got, wantAnno)
		}
	})

	// The script runs in a Linux pod and needs GNU timeout and GNU sed, which
	// macOS does not have.
	if runtime.GOOS != "linux" {
		t.Skipf("canary.sh needs the GNU tools of its Linux pod, not available on %s", runtime.GOOS)
	}
	script := canaryScript(t)

	t.Run("a failure is reported by the line naming the error", func(t *testing.T) {
		const discovered = "a2a://agentmesh-canary-echo is served by 12D3KooWfake\n"
		for _, tc := range []struct{ name, discoverOutput, callOutput, want, wantPeer string }{
			{"node", discovered, nodeCrash, "NoValidAddressesError: The dial request has no valid addresses for peer: 12D3KooWfake", "12D3KooWfake"},
			{"python", discovered, pythonTraceback, "ConnectionError: cannot reach 12D3KooWfake:", "12D3KooWfake"},
			{"discovery", noProvider, "", "Error: no member of the mesh serves a2a://agentmesh-canary-echo", ""},
		} {
			dir := t.TempDir()
			discover := fakeProgram(t, dir, "discover.sh", tc.discoverOutput, tc.wantPeer != "")
			call := fakeProgram(t, dir, "call.sh", tc.callOutput, false)
			verdicts := runCanaryScript(t, script, dir, tc.name+"-fails", discover, call, nil)
			v := <-verdicts
			if v.OK || v.Error != tc.want || v.AgentPeer != tc.wantPeer {
				t.Fatalf("%s failure reported as %+v, want error %q and agent peer %q", tc.name, v, tc.want, tc.wantPeer)
			}
			if _, err := os.Stat(filepath.Join(dir, "reachable")); err == nil {
				t.Fatalf("%s: the readiness file is present after a failed call", tc.name)
			}
		}
	})

	t.Run("a hung command is timed out and reported", func(t *testing.T) {
		const discovered = "a2a://agentmesh-canary-echo is served by 12D3KooWfake\n"
		for _, tc := range []struct {
			name        string
			discoverCmd string
			callCmd     string
			wantErr     string
			wantDetail  string
			wantPeer    string
		}{
			{
				name:        "discover-hangs",
				discoverCmd: "#!/bin/sh\necho 'on the mesh as 12D3KooWcaller' >&2\nexec sleep 30\n",
				callCmd:     "#!/bin/sh\nexit 1\n",
				wantErr:     "TimeoutError: discover timed out after 1s",
				wantDetail:  "on the mesh as 12D3KooWcaller",
			},
			{
				name:        "call-hangs",
				discoverCmd: "#!/bin/sh\nprintf '%s' '" + discovered + "' >&2\nexit 0\n",
				callCmd:     "#!/bin/sh\nexec sleep 30\n",
				wantErr:     "TimeoutError: call timed out after 1s",
				wantPeer:    "12D3KooWfake",
			},
		} {
			dir := t.TempDir()
			discover := filepath.Join(dir, "discover.sh")
			if err := os.WriteFile(discover, []byte(tc.discoverCmd), 0o755); err != nil {
				t.Fatal(err)
			}
			call := filepath.Join(dir, "call.sh")
			if err := os.WriteFile(call, []byte(tc.callCmd), 0o755); err != nil {
				t.Fatal(err)
			}
			verdicts := runCanaryScript(t, script, dir, tc.name, discover, call, []string{"CALL_TIMEOUT=1"})
			v := <-verdicts
			if v.OK || v.Error != tc.wantErr || v.AgentPeer != tc.wantPeer {
				t.Fatalf("%s reported as %+v, want error %q and agent peer %q", tc.name, v, tc.wantErr, tc.wantPeer)
			}
			if tc.wantDetail != "" && !strings.Contains(v.Detail, tc.wantDetail) {
				t.Fatalf("%s detail = %q, want substring %q", tc.name, v.Detail, tc.wantDetail)
			}
			if _, err := os.Stat(filepath.Join(dir, "reachable")); err == nil {
				t.Fatalf("%s: the readiness file is present after a timed-out call", tc.name)
			}
		}
	})

	root := repoRoot(t)
	var launchers []sdkExampleLauncher
	for _, l := range sdkExampleLaunchers {
		_, skip := l.cmd(context.Background(), root, "a2a-call")
		if skip == "" {
			skip = a2aSDKMissing(root, l.name)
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
	mesh := startSDKMesh(t, svcDecl{Type: "a2a", Name: "agentmesh-canary-echo", TargetURL: startEchoA2AAgent(t)})
	waitForNodeServices(t, mesh, svcDecl{Type: "a2a", Name: "agentmesh-canary-echo"})
	for _, caller := range launchers {
		t.Run(caller.name+"-calls-the-agent", func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			jwtPath := filepath.Join(dir, "agentmesh-token")
			jwt := mesh.mintToken(map[string]interface{}{"sub": "mock-user", "roles": []string{api.RoleNode}})
			if err := os.WriteFile(jwtPath, []byte(jwt+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			env := []string{
				"AGENTMESH_CONTROL_PLANE_URL=" + mesh.baseURL,
				"AGENTMESH_INSECURE_CONTROL_PLANE=true",
				"AGENTMESH_JWT_PATH=" + jwtPath,
				"PYTHONUNBUFFERED=1",
			}
			discoverCmd, _ := caller.cmd(context.Background(), mesh.root, "call")
			callCmd, _ := caller.cmd(context.Background(), mesh.root, "a2a-call")
			verdicts := runCanaryScript(t, script, dir, caller.name+"-calls-the-agent", strings.Join(discoverCmd.Args, " "), strings.Join(callCmd.Args, " "),
				append(env, "AGENTMESH_STATE_DIR="+filepath.Join(dir, "caller"), "INTERVAL=0"))
			for i := 0; i < 2; i++ {
				v := <-verdicts
				if !v.OK || v.Error != "" || v.AgentPeer != mesh.samNode.peerID.String() {
					t.Fatalf("call %d: got %+v, want ok for the agent on %s", i+1, v, mesh.samNode.peerID)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, "reachable")); err != nil {
				t.Fatalf("the readiness file is missing after two successful calls: %v", err)
			}
		})
	}
}

// canaryScript returns the path of canary.sh as the template's ConfigMap carries it.
func canaryScript(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), sdkCanaryTemplate))
	if err != nil {
		t.Fatal(err)
	}
	var script []string
	inScript := false
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case strings.TrimSpace(line) == "canary.sh: |":
			inScript = true
		case inScript && (line == "" || strings.HasPrefix(line, "    ")):
			script = append(script, strings.TrimPrefix(line, "    "))
		case inScript:
			inScript = false
		}
	}
	if len(script) == 0 {
		t.Fatalf("no canary.sh in %s", sdkCanaryTemplate)
	}
	path := filepath.Join(t.TempDir(), "canary.sh")
	if err := os.WriteFile(path, []byte(strings.Join(script, "\n")), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// fakeProgram writes a script that prints output to stderr and exits 0 if ok.
func fakeProgram(t *testing.T, dir, name, output string, ok bool) string {
	t.Helper()
	exit := "1"
	if ok {
		exit = "0"
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\ncat <<'EOF' >&2\n"+output+"EOF\nexit "+exit+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// runCanaryScript starts the canary script as the pod does, `sh canary.sh`
// with CANARY, DISCOVER and CALL in the environment, and streams its verdict
// lines. The script loops forever; it is killed with its children at cleanup.
func runCanaryScript(t *testing.T, script, dir, canary, discover, call string, env []string) <-chan canaryVerdict {
	t.Helper()
	cmd := exec.Command("sh", script)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), append(env, "AGENTMESH_CANARY_DIR="+dir, "CANARY="+canary, "DISCOVER="+discover, "CALL="+call)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	t.Cleanup(func() {
		close(done)
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		wg.Wait()
	})
	verdicts := make(chan canaryVerdict)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(verdicts)
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			var v canaryVerdict
			if err := json.Unmarshal(scanner.Bytes(), &v); err != nil {
				select {
				case verdicts <- canaryVerdict{
					Canary: canary,
					Error:  fmt.Sprintf("canary line %q is not JSON: %v", scanner.Text(), err),
				}:
				case <-done:
				}
				return
			}
			select {
			case verdicts <- v:
			case <-done:
				return
			}
		}
		_ = scanner.Err()
	}()
	out := make(chan canaryVerdict)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(out)
		timer := time.NewTimer(30 * time.Second)
		defer timer.Stop()
		for {
			select {
			case v, ok := <-verdicts:
				if !ok {
					return
				}
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(30 * time.Second)
				select {
				case out <- v:
				case <-done:
					return
				}
			case <-timer.C:
				select {
				case out <- canaryVerdict{
					Canary: canary,
					Error:  fmt.Sprintf("%s: no verdict within 30s", canary),
				}:
				case <-done:
				}
				return
			case <-done:
				return
			}
		}
	}()
	return out
}

const nodeCrash = `file:///app/node_modules/libp2p/dist/src/connection-manager/dial-queue.js:398
            throw new NoValidAddressesError(` + "`" + `The dial request has no valid addresses for peer: ${peerId}` + "`" + `);
                  ^

NoValidAddressesError: The dial request has no valid addresses for peer: 12D3KooWfake
    at DialQueue.calculateMultiaddrs (file:///app/node_modules/libp2p/dist/src/connection-manager/dial-queue.js:398:19)
    at async Job.run (file:///app/node_modules/@libp2p/utils/dist/src/queue/job.js:62:28)

Node.js v22.23.3
`

const noProvider = `on the mesh as 12D3KooWcaller
file:///app/build/examples/call.js:52
    throw new Error(` + "`" + `no member of the mesh serves ${service}` + "`" + `);
          ^

Error: no member of the mesh serves a2a://agentmesh-canary-echo
    at file:///app/build/examples/call.js:52:11

Node.js v22.23.3
`

const pythonTraceback = `Traceback (most recent call last):
  File "/app/examples/a2a_call.py", line 61, in <module>
    trio.run(main)
  File "/app/src/agent_mesh/session.py", line 233, in connect
    raise ConnectionError(f"cannot reach {target}:\n  " + "\n  ".join(failures))
ConnectionError: cannot reach 12D3KooWfake:
  via router 12D3KooWrouter: NO_RESERVATION
`
