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

package skill

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestContentIsAValidSkill(t *testing.T) {
	// Agent runtimes require the skill directory to match the declared name.
	if !strings.HasPrefix(Content, "---\nname: "+Name+"\n") {
		t.Errorf("skill must start with frontmatter declaring name %q, got %.40q", Name, Content)
	}
	if !strings.Contains(Content, "description:") {
		t.Error("skill frontmatter must carry a description, agents use it to decide when to load the skill")
	}
}

func TestTargetPaths(t *testing.T) {
	user := UserTargets("/home/u")
	want := map[string]bool{
		filepath.Join("/home/u", ".claude", "skills", Name, "SKILL.md"):           true,
		filepath.Join("/home/u", ".gemini", "config", "skills", Name, "SKILL.md"): true,
		filepath.Join("/home/u", ".gemini", "skills", Name, "SKILL.md"):           true,
		filepath.Join("/home/u", ".codex", "skills", Name, "SKILL.md"):            true,
	}
	for _, target := range user {
		if !want[target.Path()] {
			t.Errorf("unexpected user target path %q", target.Path())
		}
		delete(want, target.Path())
	}
	if len(want) != 0 {
		t.Errorf("missing user target paths: %v", want)
	}

	project := ProjectTargets("/work/repo")
	wantProject := map[string]bool{
		filepath.Join("/work/repo", ".claude", "skills", Name, "SKILL.md"): true,
		filepath.Join("/work/repo", ".agents", "skills", Name, "SKILL.md"): true,
	}
	for _, target := range project {
		if !wantProject[target.Path()] {
			t.Errorf("unexpected project target path %q", target.Path())
		}
		delete(wantProject, target.Path())
	}
	if len(wantProject) != 0 {
		t.Errorf("missing project target paths: %v", wantProject)
	}

	if got := CustomTarget("/opt/skills").Path(); got != filepath.Join("/opt/skills", Name, "SKILL.md") {
		t.Errorf("custom target path: got %q", got)
	}
}

func TestInstallLifecycle(t *testing.T) {
	target := CustomTarget(filepath.Join(t.TempDir(), "skills"))

	if state, err := Inspect(target); err != nil || state != StateMissing {
		t.Fatalf("fresh directory: got %q, %v; want %q, nil", state, err, StateMissing)
	}

	if state, err := Install(target); err != nil || state != StateMissing {
		t.Fatalf("first install: got %q, %v; want %q, nil", state, err, StateMissing)
	}
	data, err := os.ReadFile(target.Path())
	if err != nil {
		t.Fatalf("reading installed skill: %v", err)
	}
	if string(data) != Content {
		t.Error("installed skill does not match the embedded content")
	}

	if state, err := Install(target); err != nil || state != StateCurrent {
		t.Fatalf("reinstall must be a no-op: got %q, %v; want %q, nil", state, err, StateCurrent)
	}

	if err := os.WriteFile(target.Path(), []byte("stale skill"), 0644); err != nil {
		t.Fatalf("seeding stale skill: %v", err)
	}
	if state, err := Inspect(target); err != nil || state != StateOutdated {
		t.Fatalf("stale skill: got %q, %v; want %q, nil", state, err, StateOutdated)
	}
	if state, err := Install(target); err != nil || state != StateOutdated {
		t.Fatalf("upgrade: got %q, %v; want %q, nil", state, err, StateOutdated)
	}
	data, err = os.ReadFile(target.Path())
	if err != nil {
		t.Fatalf("reading upgraded skill: %v", err)
	}
	if string(data) != Content {
		t.Error("upgrade must overwrite a stale skill")
	}
}

func TestInstallReportsUnwritableTarget(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	root := filepath.Join(t.TempDir(), "readonly")
	if err := os.Mkdir(root, 0500); err != nil {
		t.Fatalf("creating read-only root: %v", err)
	}
	if _, err := Install(CustomTarget(filepath.Join(root, "skills"))); err == nil {
		t.Error("install into an unwritable directory must return an error")
	}
}

func TestAgentPluginManifestV1(t *testing.T) {
	agentsDir := filepath.Join("..", "..", "agents")

	pluginRaw, err := os.ReadFile(filepath.Join(agentsDir, "plugin.json"))
	if err != nil {
		t.Fatalf("reading agents/plugin.json: %v", err)
	}
	var pluginMap map[string]any
	if err := json.Unmarshal(pluginRaw, &pluginMap); err != nil {
		t.Fatalf("parsing agents/plugin.json: %v", err)
	}
	allowedPluginKeys := map[string]bool{
		"$schema": true, "name": true, "version": true, "description": true,
		"author": true, "homepage": true, "repository": true, "license": true,
		"keywords": true, "extensions": true,
	}
	for k := range pluginMap {
		if !allowedPluginKeys[k] {
			t.Errorf("agents/plugin.json contains disallowed Agent Plugins v1.0.0 top-level key %q", k)
		}
	}
	if got, _ := pluginMap["$schema"].(string); got != "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json" {
		t.Errorf("agents/plugin.json $schema = %q, want Agent Plugins v1.0.0 plugin schema", got)
	}
	name, _ := pluginMap["name"].(string)
	if !regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,63}$`).MatchString(name) || strings.Contains(name, "--") || strings.Contains(name, "..") {
		t.Errorf("agents/plugin.json name %q violates Agent Plugins v1.0.0 naming rules", name)
	}

	mcpRaw, err := os.ReadFile(filepath.Join(agentsDir, "mcp.json"))
	if err != nil {
		t.Fatalf("reading agents/mcp.json: %v", err)
	}
	var mcpMap map[string]any
	if err := json.Unmarshal(mcpRaw, &mcpMap); err != nil {
		t.Fatalf("parsing agents/mcp.json: %v", err)
	}
	for k := range mcpMap {
		if k != "$schema" && k != "mcpServers" {
			t.Errorf("agents/mcp.json contains disallowed top-level key %q", k)
		}
	}
	if got, _ := mcpMap["$schema"].(string); got != "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json" {
		t.Errorf("agents/mcp.json $schema = %q, want Agent Plugins v1.0.0 mcp schema", got)
	}
	servers, ok := mcpMap["mcpServers"].(map[string]any)
	if !ok || servers["agentmesh"] == nil {
		t.Fatalf("agents/mcp.json missing mcpServers.agentmesh entry")
	}
	am, ok := servers["agentmesh"].(map[string]any)
	if !ok || am["command"] != "agentmesh-node" {
		t.Errorf("agents/mcp.json agentmesh server unexpected command: %#v", am)
	}
	if _, err := os.Stat(filepath.Join(agentsDir, "skills", Name, fileName)); err != nil {
		t.Errorf("agents plugin missing skills/%s/%s: %v", Name, fileName, err)
	}
}

func TestAgentPluginClientCompatibility(t *testing.T) {
	agentsDir := filepath.Join("..", "..", "agents")

	var basePlugin map[string]any
	pluginRaw, err := os.ReadFile(filepath.Join(agentsDir, "plugin.json"))
	if err != nil {
		t.Fatalf("reading agents/plugin.json: %v", err)
	}
	if err := json.Unmarshal(pluginRaw, &basePlugin); err != nil {
		t.Fatalf("parsing agents/plugin.json: %v", err)
	}

	// All client-specific MCP manifests must mirror agents/mcp.json's stdio command.
	for _, relPath := range []string{
		"mcp_config.json",
		".mcp.json",
		"gemini-extension.json",
	} {
		raw, err := os.ReadFile(filepath.Join(agentsDir, relPath))
		if err != nil {
			t.Fatalf("reading agents/%s: %v", relPath, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("parsing agents/%s: %v", relPath, err)
		}
		servers, ok := doc["mcpServers"].(map[string]any)
		if !ok {
			t.Fatalf("agents/%s missing mcpServers object", relPath)
		}
		am, ok := servers["agentmesh"].(map[string]any)
		if !ok {
			t.Fatalf("agents/%s missing mcpServers.agentmesh entry", relPath)
		}
		if got := am["command"]; got != "agentmesh-node" {
			t.Errorf("agents/%s mcpServers.agentmesh.command = %v, want %q", relPath, got, "agentmesh-node")
		}
		args, ok := am["args"].([]any)
		if !ok || len(args) != 1 || args[0] != "mcp-stdio" {
			t.Errorf("agents/%s mcpServers.agentmesh.args = %#v, want [\"mcp-stdio\"]", relPath, am["args"])
		}
	}

	// Client plugin/extension manifests that declare metadata must stay synced with plugin.json.
	for _, relPath := range []string{
		"gemini-extension.json",
		filepath.Join(".claude-plugin", "plugin.json"),
	} {
		raw, err := os.ReadFile(filepath.Join(agentsDir, relPath))
		if err != nil {
			t.Fatalf("reading agents/%s: %v", relPath, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("parsing agents/%s: %v", relPath, err)
		}
		for _, field := range []string{"name", "version", "description"} {
			if got, want := doc[field], basePlugin[field]; got != want {
				t.Errorf("agents/%s %s = %v, want %v", relPath, field, got, want)
			}
		}
	}
}

func TestInRepoHomebrewFormulaPresent(t *testing.T) {
	formulaPath := filepath.Join("..", "..", "Formula", "agentmesh.rb")
	raw, err := os.ReadFile(formulaPath)
	if err != nil {
		t.Fatalf("reading Formula/agentmesh.rb: %v", err)
	}
	text := string(raw)
	for _, want := range []string{
		"class Agentmesh < Formula",
		`license "Apache-2.0"`,
		`depends_on "go" => :build`,
		`cmd/agentmesh-tray`,
		"service do",
		"agentmesh-node",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("Formula/agentmesh.rb missing %q", want)
		}
	}
}

func TestInRepoScoopBucketManifestValid(t *testing.T) {
	manifestPath := filepath.Join("..", "..", "bucket", "agentmesh.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("reading bucket/agentmesh.json: %v", err)
	}
	var m struct {
		Version      string `json:"version"`
		License      string `json:"license"`
		Architecture map[string]struct {
			URL  string `json:"url"`
			Hash string `json:"hash"`
		} `json:"architecture"`
		Bin []string `json:"bin"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parsing bucket/agentmesh.json: %v", err)
	}
	if m.Version == "" {
		t.Errorf("bucket/agentmesh.json version is empty")
	}
	if m.License != "Apache-2.0" {
		t.Errorf("bucket/agentmesh.json license = %q, want Apache-2.0", m.License)
	}
	for _, arch := range []string{"64bit", "arm64"} {
		entry, ok := m.Architecture[arch]
		if !ok || entry.URL == "" || len(entry.Hash) != 64 {
			t.Errorf("bucket/agentmesh.json architecture[%q] = %+v, want non-empty URL and 64-char sha256", arch, entry)
		}
	}
	wantBin := map[string]bool{"agentmesh-node.exe": false, "agentmesh-one.exe": false}
	for _, b := range m.Bin {
		if b == "mcp-client.exe" {
			t.Errorf("bucket/agentmesh.json should not expose debug helper mcp-client.exe on PATH")
		}
		if _, ok := wantBin[b]; ok {
			wantBin[b] = true
		}
	}
	for b, found := range wantBin {
		if !found {
			t.Errorf("bucket/agentmesh.json bin missing %q", b)
		}
	}
}
