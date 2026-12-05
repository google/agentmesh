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

package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RenderWindowsLauncherScript generates the .cmd wrapper invoked by Windows
// Task Scheduler. Keeping the full argument vector in a script avoids the
// 261-character limit on schtasks /TR.
func RenderWindowsLauncherScript(cfg Config) (string, error) {
	norm, err := NormalizeConfig(cfg)
	if err != nil {
		return "", err
	}
	argv := append([]string{norm.BinaryPath}, BuildRunArgs(norm)...)
	quoted := make([]string, len(argv))
	for i, a := range argv {
		quoted[i] = quoteWindowsCmdArg(a)
	}
	return "@echo off\r\n" + strings.Join(quoted, " ") + "\r\n", nil
}

func quoteWindowsCmdArg(arg string) string {
	escaped := strings.ReplaceAll(arg, `"`, `""`)
	if strings.ContainsAny(arg, " \t&()[]{}^=;!'+,`~\"") {
		return `"` + escaped + `"`
	}
	return escaped
}

// BuildWindowsSchtasksCreateArgs returns the arguments for schtasks.exe to
// register a user-level logon task without requiring administrator elevation.
func BuildWindowsSchtasksCreateArgs(scriptPath string) []string {
	return []string{
		"/Create",
		"/TN", WindowsTaskName,
		"/SC", "ONLOGON",
		"/RL", "LIMITED",
		"/F",
		"/TR", fmt.Sprintf(`"%s"`, scriptPath),
	}
}

func (m *Manager) installWindows(ctx context.Context, cfg Config) (Status, error) {
	scriptPath, err := m.DefaultUnitPath(cfg)
	if err != nil {
		return Status{Manager: "schtasks"}, err
	}
	script, err := RenderWindowsLauncherScript(cfg)
	if err != nil {
		return Status{Manager: "schtasks", UnitPath: scriptPath}, err
	}
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0o700); err != nil {
		return Status{Manager: "schtasks", UnitPath: scriptPath}, fmt.Errorf("creating service launcher directory: %w", err)
	}
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		return Status{Manager: "schtasks", UnitPath: scriptPath}, fmt.Errorf("writing %s: %w", scriptPath, err)
	}

	createArgs := BuildWindowsSchtasksCreateArgs(scriptPath)
	if out, err := m.runner.Run(ctx, "schtasks", createArgs...); err != nil {
		return Status{Manager: "schtasks", Installed: false, UnitPath: scriptPath},
			fmt.Errorf("schtasks /Create failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := m.runner.Run(ctx, "schtasks", "/Run", "/TN", WindowsTaskName); err != nil {
		return Status{Manager: "schtasks", Installed: true, UnitPath: scriptPath},
			fmt.Errorf("schtasks /Run failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return Status{
		Manager:   "schtasks",
		Installed: true,
		Running:   true,
		UnitPath:  scriptPath,
		Detail:    "registered at logon and started via Windows Task Scheduler",
	}, nil
}

func (m *Manager) uninstallWindows(ctx context.Context, cfg Config) error {
	scriptPath, err := m.DefaultUnitPath(cfg)
	if err != nil {
		return err
	}
	_, _ = m.runner.Run(ctx, "schtasks", "/End", "/TN", WindowsTaskName)
	out, err := m.runner.Run(ctx, "schtasks", "/Delete", "/TN", WindowsTaskName, "/F")
	if err != nil {
		msg := strings.ToLower(strings.TrimSpace(string(out)))
		if !strings.Contains(msg, "cannot find") && !strings.Contains(msg, "does not exist") {
			return fmt.Errorf("schtasks /Delete failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	if err := os.Remove(scriptPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing %s: %w", scriptPath, err)
	}
	return nil
}

func (m *Manager) startWindows(ctx context.Context) error {
	if out, err := m.runner.Run(ctx, "schtasks", "/Run", "/TN", WindowsTaskName); err != nil {
		return fmt.Errorf("schtasks /Run failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) stopWindows(ctx context.Context) error {
	if out, err := m.runner.Run(ctx, "schtasks", "/End", "/TN", WindowsTaskName); err != nil {
		return fmt.Errorf("schtasks /End failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) statusWindows(ctx context.Context, cfg Config) (Status, error) {
	scriptPath, err := m.DefaultUnitPath(cfg)
	if err != nil {
		return Status{Manager: "schtasks"}, err
	}
	st := Status{
		Manager:  "schtasks",
		UnitPath: scriptPath,
	}
	out, err := m.runner.Run(ctx, "schtasks", "/Query", "/TN", WindowsTaskName, "/FO", "LIST")
	if err != nil {
		st.Installed = fileExists(scriptPath)
		st.Detail = "not registered"
		return st, nil
	}
	st.Installed = true
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trimmed), "status:") {
			val := strings.TrimSpace(trimmed[len("status:"):])
			st.Detail = val
			st.Running = strings.EqualFold(val, "running")
			break
		}
	}
	if st.Detail == "" {
		st.Detail = "ready"
	}
	return st, nil
}
