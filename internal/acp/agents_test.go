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
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/agentmesh/api"
)

func TestDetectAndFilterAgents_FallbacksAndOverrides(t *testing.T) {
	// Simulate a Cloudtop where `jetski` and `claude-code-acp` are present as fallbacks.
	fakeLookPath := func(bin string) (string, error) {
		switch bin {
		case "jetski":
			return "/usr/bin/jetski", nil
		case "claude-code-acp":
			return "/usr/local/bin/claude-code-acp", nil
		case "custom-acp":
			return "/opt/bin/custom-acp", nil
		default:
			return "", errors.New("not found")
		}
	}

	cfg := api.ACPConfig{
		Agents: []api.ACPAgentConfig{
			{ID: "codex", Name: "Custom Codex", Command: []string{"custom-acp", "--flag"}},
			{ID: "mytool", Command: []string{"custom-acp"}},
			{ID: "", Command: []string{"ignored"}},
		},
	}

	got := DetectAgents(cfg, fakeLookPath)
	byID := map[string]ResolvedAgent{}
	for _, a := range got {
		byID[a.ID] = a
	}

	if agy := byID["agy"]; !agy.Detected || agy.Command != "jetski" || !slices.Contains(agy.Args, "--process-per-session") {
		t.Fatalf("agy fallback detection = %+v", agy)
	}
	if claude := byID["claude"]; !claude.Detected || claude.Command != "claude-code-acp" {
		t.Fatalf("claude fallback detection = %+v", claude)
	}
	if codex := byID["codex"]; !codex.Detected || codex.Name != "Custom Codex" || codex.Client != "codex" {
		t.Fatalf("custom codex override = %+v", codex)
	}
	if mytool := byID["mytool"]; !mytool.Detected || mytool.Name != "mytool" {
		t.Fatalf("custom mytool = %+v", mytool)
	}

	filtered := FilterAgents(got, []string{"CLAUDE", "mytool"})
	if len(filtered) != 2 || filtered[0].ID != "claude" || filtered[1].ID != "mytool" {
		t.Fatalf("FilterAgents = %+v", filtered)
	}

	// AutoDetectAgents = false skips built-ins.
	noAuto := false
	onlyCustom := DetectAgents(api.ACPConfig{
		AutoDetectAgents: &noAuto,
		Agents:           []api.ACPAgentConfig{{ID: "mytool", Command: []string{"custom-acp"}}},
	}, fakeLookPath)
	if len(onlyCustom) != 1 || onlyCustom[0].ID != "mytool" {
		t.Fatalf("AutoDetectAgents=false got %+v", onlyCustom)
	}
}

func TestDiscoverWorkspaces_BoundedAndSymlinkSafe(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "src")
	repoA := filepath.Join(root, "alpha")
	repoB := filepath.Join(root, "beta")
	hidden := filepath.Join(root, ".hidden")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{repoA, repoB, hidden, outside} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}

	pinned := CanonicalAllowedRoots(base, []string{root})
	ws := DiscoverWorkspaces(pinned, 10)
	realA, _ := filepath.EvalSymlinks(repoA)
	realB, _ := filepath.EvalSymlinks(repoB)
	if !slices.Equal(ws, []string{realA, realB}) {
		t.Fatalf("DiscoverWorkspaces = %v, want [%s %s]", ws, realA, realB)
	}

	// Relative cwd must be rejected without leaking paths.
	if _, err := ValidateWorkspaceCWDWithPinnedRoots("alpha", base, pinned); !errors.Is(err, ErrWorkspaceDenied) {
		t.Fatalf("relative cwd got %v, want ErrWorkspaceDenied", err)
	}
}
