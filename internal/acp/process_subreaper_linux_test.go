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

//go:build linux

package acp

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"golang.org/x/sys/unix"
)

func TestSupervisedSession_ProcessGroupChildReaped(t *testing.T) {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Skipf("PR_SET_CHILD_SUBREAPER unavailable: %v", err)
	}
	t.Cleanup(func() {
		_ = unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)
	})

	dir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(t.TempDir(), "pgroup.pid")
	t.Cleanup(func() {
		if raw, err := os.ReadFile(pidFile); err == nil {
			if pid, pErr := strconv.Atoi(strings.TrimSpace(string(raw))); pErr == nil && pid > 0 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	autoDetect := false
	sup, err := NewSupervisor(SupervisorOptions{
		ServiceName: "pgroupbox",
		OwnerEmail:  "alice@example.com",
		Config: api.ACPConfig{
			Enabled:          true,
			AllowedRoots:     []string{dir},
			AutoDetectAgents: &autoDetect,
			Agents: []api.ACPAgentConfig{{
				ID:      "claude",
				Name:    "Process Group Test Agent",
				Command: []string{exe, "-test.run=^TestSetsidGrandchildHelper$"},
				Env: map[string]string{
					"GO_ACP_SETSID_PIDFILE":   pidFile,
					"GO_ACP_SETSID_SAME_PGID": "1",
				},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sup.Close() }()

	created, err := sup.CreateSession(context.Background(), CreateSessionParams{AgentID: "claude", CWD: dir})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	rawPID, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("ReadFile(pidFile): %v", err)
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || childPID <= 0 {
		t.Fatalf("invalid child pid %q: %v", string(rawPID), err)
	}

	if err := sup.CloseSession(created.Session.SessionID); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}

	procPath := fmt.Sprintf("/proc/%d", childPID)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(procPath); os.IsNotExist(err) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("process-group child %s still exists (alive or zombie) after CloseSession", procPath)
}
