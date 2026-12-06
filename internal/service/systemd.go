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

// RenderSystemdUnit generates a Linux systemd --user unit file for cfg.
func RenderSystemdUnit(cfg Config) (string, error) {
	norm, err := NormalizeConfig(cfg)
	if err != nil {
		return "", err
	}
	argv := append([]string{norm.BinaryPath}, BuildRunArgs(norm)...)
	quoted := make([]string, len(argv))
	for i, a := range argv {
		quoted[i] = quoteSystemdArg(a)
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Agent Mesh Local LLM Gateway and Mesh Node\n")
	b.WriteString("Documentation=https://google.github.io/agentmesh/\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s\n", strings.Join(quoted, " "))
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=3\n")
	b.WriteString("NoNewPrivileges=true\n\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return b.String(), nil
}

func quoteSystemdArg(arg string) string {
	if arg == "" {
		return `""`
	}
	// Always escape systemd % specifiers (e.g. %h, %u, %i) so paths or
	// arguments containing '%' are treated literally instead of expanded.
	escaped := strings.ReplaceAll(arg, `%`, `%%`)
	if !strings.ContainsAny(escaped, " \t\n\r\"'\\$") {
		return escaped
	}
	escaped = strings.ReplaceAll(escaped, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	escaped = strings.ReplaceAll(escaped, `$`, `$$`)
	return `"` + escaped + `"`
}

func (m *Manager) installLinux(ctx context.Context, cfg Config) (Status, error) {
	unitPath, err := m.DefaultUnitPath(cfg)
	if err != nil {
		return Status{Manager: "systemd"}, err
	}
	unit, err := RenderSystemdUnit(cfg)
	if err != nil {
		return Status{Manager: "systemd", UnitPath: unitPath}, err
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil { // #nosec G301 -- systemd user unit directory
		return Status{Manager: "systemd", UnitPath: unitPath}, fmt.Errorf("creating systemd user unit directory: %w", err)
	}
	if err := os.WriteFile(unitPath, []byte(unit), 0o600); err != nil {
		return Status{Manager: "systemd", UnitPath: unitPath}, fmt.Errorf("writing %s: %w", unitPath, err)
	}

	if out, err := m.runner.Run(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
		return Status{Manager: "systemd", Installed: true, UnitPath: unitPath},
			fmt.Errorf("systemctl --user daemon-reload failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := m.runner.Run(ctx, "systemctl", "--user", "enable", SystemdUnitName); err != nil {
		return Status{Manager: "systemd", Installed: true, UnitPath: unitPath},
			fmt.Errorf("systemctl --user enable failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := m.runner.Run(ctx, "systemctl", "--user", "restart", SystemdUnitName); err != nil {
		return Status{Manager: "systemd", Installed: true, UnitPath: unitPath},
			fmt.Errorf("systemctl --user restart failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return Status{
		Manager:   "systemd",
		Installed: true,
		Running:   true,
		UnitPath:  unitPath,
		Detail:    "enabled and started via systemd --user",
	}, nil
}

func (m *Manager) uninstallLinux(ctx context.Context, cfg Config) error {
	unitPath, err := m.DefaultUnitPath(cfg)
	if err != nil {
		return err
	}
	_, _ = m.runner.Run(ctx, "systemctl", "--user", "disable", "--now", SystemdUnitName)
	if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing %s: %w", unitPath, err)
	}
	_, _ = m.runner.Run(ctx, "systemctl", "--user", "daemon-reload")
	return nil
}

func (m *Manager) startLinux(ctx context.Context) error {
	if out, err := m.runner.Run(ctx, "systemctl", "--user", "start", SystemdUnitName); err != nil {
		return fmt.Errorf("systemctl --user start failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) stopLinux(ctx context.Context) error {
	if out, err := m.runner.Run(ctx, "systemctl", "--user", "stop", SystemdUnitName); err != nil {
		return fmt.Errorf("systemctl --user stop failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) statusLinux(ctx context.Context, cfg Config) (Status, error) {
	unitPath, err := m.DefaultUnitPath(cfg)
	if err != nil {
		return Status{Manager: "systemd"}, err
	}
	installed := fileExists(unitPath)
	resolvedPath := unitPath
	if !installed {
		// Also recognize distro-packaged user units installed by .deb/.rpm packages.
		for _, candidate := range []string{
			filepath.Join("/usr/lib/systemd/user", SystemdUnitName),
			filepath.Join("/etc/systemd/user", SystemdUnitName),
		} {
			if fileExists(candidate) {
				installed = true
				resolvedPath = candidate
				break
			}
		}
	}
	st := Status{
		Manager:   "systemd",
		Installed: installed,
		UnitPath:  resolvedPath,
	}
	out, err := m.runner.Run(ctx, "systemctl", "--user", "is-active", SystemdUnitName)
	state := strings.TrimSpace(string(out))
	if err == nil && state == "active" {
		st.Running = true
		st.Detail = "active"
	} else if state != "" {
		st.Detail = state
	} else {
		st.Detail = "inactive"
	}
	return st, nil
}
