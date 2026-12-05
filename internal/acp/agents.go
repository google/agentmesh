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
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/agentmesh/api"
)

// ResolvedAgent describes one coding agent that the ACP supervisor can spawn.
type ResolvedAgent struct {
	ID               string
	Name             string
	Command          string
	FallbackCommands []string // optional alternate binary names probed when Command is absent
	Args             []string
	Env              map[string]string
	Detected         bool
	Resolved         string // resolved binary path when Detected is true
	Client           string // gateway client family: antigravity | claude | codex | gemini | <id>
}

// BuiltinAgents returns the standard ACP coding-agent definitions auto-detected on PATH.
func BuiltinAgents() []ResolvedAgent {
	return []ResolvedAgent{
		{
			ID:               "agy",
			Name:             "Antigravity",
			Command:          "agy",
			FallbackCommands: []string{"jetski"},
			// --process-per-session enables mcpCapabilities.http so Agent Mesh
			// MCP tools inject into agy sessions.
			Args:   []string{"acp", "--process-per-session"},
			Client: "antigravity",
		},
		{
			ID:               "claude",
			Name:             "Claude Code",
			Command:          "claude-agent-acp",
			FallbackCommands: []string{"claude-code-acp"},
			Args:             nil,
			Client:           "claude",
		},
		{
			ID:      "codex",
			Name:    "Codex",
			Command: "codex-acp",
			Args:    nil,
			Client:  "codex",
		},
		{
			ID:      "gemini",
			Name:    "Gemini CLI",
			Command: "gemini",
			Args:    []string{"--acp"},
			Client:  "gemini",
		},
	}
}

// DetectAgents resolves configured and auto-detected ACP coding agents.
// Custom entries in cfg.Agents override built-ins with the same ID.
func DetectAgents(cfg api.ACPConfig, lookPath func(string) (string, error)) []ResolvedAgent {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	autoDetect := cfg.AutoDetectAgents == nil || *cfg.AutoDetectAgents

	byID := make(map[string]ResolvedAgent)
	var order []string

	if autoDetect {
		for _, a := range BuiltinAgents() {
			candidates := append([]string{a.Command}, a.FallbackCommands...)
			for _, bin := range candidates {
				if p, err := lookPath(bin); err == nil && p != "" {
					a.Command = bin
					a.Detected = true
					a.Resolved = p
					break
				}
			}
			byID[a.ID] = a
			order = append(order, a.ID)
		}
	}

	for _, custom := range cfg.Agents {
		id := strings.ToLower(strings.TrimSpace(custom.ID))
		if id == "" || len(custom.Command) == 0 {
			continue
		}
		name := strings.TrimSpace(custom.Name)
		if name == "" {
			name = id
		}
		cmd := custom.Command[0]
		var args []string
		if len(custom.Command) > 1 {
			args = slices.Clone(custom.Command[1:])
		}
		envCopy := make(map[string]string, len(custom.Env))
		for k, v := range custom.Env {
			envCopy[k] = v
		}
		ra := ResolvedAgent{
			ID:      id,
			Name:    name,
			Command: cmd,
			Args:    args,
			Env:     envCopy,
			Client:  inferClientFamily(id, cmd),
		}
		if p, err := lookPath(cmd); err == nil && p != "" {
			ra.Detected = true
			ra.Resolved = p
		}
		if _, exists := byID[id]; !exists {
			order = append(order, id)
		}
		byID[id] = ra
	}

	out := make([]ResolvedAgent, 0, len(order))
	for _, id := range order {
		out = append(out, byID[id])
	}
	return out
}

// FilterAgents restricts agents to the requested IDs (empty means keep all).
func FilterAgents(agents []ResolvedAgent, allowIDs []string) []ResolvedAgent {
	if len(allowIDs) == 0 {
		return agents
	}
	want := make(map[string]bool, len(allowIDs))
	for _, id := range allowIDs {
		trimmed := strings.ToLower(strings.TrimSpace(id))
		if trimmed != "" {
			want[trimmed] = true
		}
	}
	out := make([]ResolvedAgent, 0, len(agents))
	for _, a := range agents {
		if want[a.ID] {
			out = append(out, a)
		}
	}
	return out
}

// Summary converts a ResolvedAgent into its JSON-serializable summary.
func (a ResolvedAgent) Summary() AgentSummary {
	return AgentSummary{
		ID:       a.ID,
		Name:     a.Name,
		Command:  a.Command,
		Args:     slices.Clone(a.Args),
		Detected: a.Detected,
	}
}

func inferClientFamily(id, bin string) string {
	combined := strings.ToLower(id + " " + filepath.Base(bin))
	switch {
	case strings.Contains(combined, "agy") || strings.Contains(combined, "antigravity") || strings.Contains(combined, "jetski"):
		return "antigravity"
	case strings.Contains(combined, "claude"):
		return "claude"
	case strings.Contains(combined, "codex"):
		return "codex"
	case strings.Contains(combined, "gemini"):
		return "gemini"
	default:
		return id
	}
}
