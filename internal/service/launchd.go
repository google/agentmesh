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
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RenderLaunchdPlist generates the macOS LaunchAgent property list XML for cfg.
func RenderLaunchdPlist(cfg Config) (string, error) {
	norm, err := NormalizeConfig(cfg)
	if err != nil {
		return "", err
	}
	argv := append([]string{norm.BinaryPath}, BuildRunArgs(norm)...)

	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n")
	b.WriteString("<dict>\n")
	b.WriteString("  <key>Label</key>\n")
	writeXMLString(&b, "  ", LaunchdLabel)
	b.WriteString("  <key>ProgramArguments</key>\n")
	b.WriteString("  <array>\n")
	for _, arg := range argv {
		writeXMLString(&b, "    ", arg)
	}
	b.WriteString("  </array>\n")
	b.WriteString("  <key>RunAtLoad</key>\n")
	b.WriteString("  <true/>\n")
	b.WriteString("  <key>KeepAlive</key>\n")
	b.WriteString("  <dict>\n")
	b.WriteString("    <key>SuccessfulExit</key>\n")
	b.WriteString("    <false/>\n")
	b.WriteString("  </dict>\n")
	b.WriteString("  <key>EnvironmentVariables</key>\n")
	b.WriteString("  <dict>\n")
	b.WriteString("    <key>PATH</key>\n")
	writeXMLString(&b, "    ", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
	b.WriteString("  </dict>\n")
	if norm.LogPath != "" {
		b.WriteString("  <key>StandardOutPath</key>\n")
		writeXMLString(&b, "  ", norm.LogPath)
		b.WriteString("  <key>StandardErrorPath</key>\n")
		writeXMLString(&b, "  ", norm.LogPath)
	}
	b.WriteString("</dict>\n")
	b.WriteString("</plist>\n")
	return b.String(), nil
}

func writeXMLString(b *bytes.Buffer, indent, val string) {
	b.WriteString(indent)
	b.WriteString("<string>")
	_ = xml.EscapeText(b, []byte(val))
	b.WriteString("</string>\n")
}

func darwinDomain(uid int) string {
	return fmt.Sprintf("gui/%d", uid)
}

func darwinTarget(uid int) string {
	return fmt.Sprintf("gui/%d/%s", uid, LaunchdLabel)
}

func (m *Manager) installDarwin(ctx context.Context, cfg Config) (Status, error) {
	unitPath, err := m.DefaultUnitPath(cfg)
	if err != nil {
		return Status{Manager: "launchd"}, err
	}
	plist, err := RenderLaunchdPlist(cfg)
	if err != nil {
		return Status{Manager: "launchd", UnitPath: unitPath}, err
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil { // #nosec G301 -- LaunchAgents directory uses standard 0755 permissions
		return Status{Manager: "launchd", UnitPath: unitPath}, fmt.Errorf("creating LaunchAgents directory: %w", err)
	}
	if err := os.WriteFile(unitPath, []byte(plist), 0o600); err != nil {
		return Status{Manager: "launchd", UnitPath: unitPath}, fmt.Errorf("writing %s: %w", unitPath, err)
	}

	domain := darwinDomain(cfg.UID)
	// Unload any stale definition first; ignore error if not currently loaded.
	_, _ = m.runner.Run(ctx, "launchctl", "bootout", domain, unitPath)

	if out, err := m.runner.Run(ctx, "launchctl", "bootstrap", domain, unitPath); err != nil {
		return Status{Manager: "launchd", Installed: true, UnitPath: unitPath},
			fmt.Errorf("launchctl bootstrap failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := m.runner.Run(ctx, "launchctl", "kickstart", "-k", darwinTarget(cfg.UID)); err != nil {
		return Status{Manager: "launchd", Installed: true, UnitPath: unitPath},
			fmt.Errorf("launchctl kickstart failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return Status{
		Manager:   "launchd",
		Installed: true,
		Running:   true,
		UnitPath:  unitPath,
		Detail:    "loaded and started via launchd",
	}, nil
}

func (m *Manager) uninstallDarwin(ctx context.Context, cfg Config) error {
	unitPath, err := m.DefaultUnitPath(cfg)
	if err != nil {
		return err
	}
	_, _ = m.runner.Run(ctx, "launchctl", "bootout", darwinDomain(cfg.UID), unitPath)
	if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing %s: %w", unitPath, err)
	}
	return nil
}

func (m *Manager) startDarwin(ctx context.Context, cfg Config) error {
	unitPath, err := m.DefaultUnitPath(cfg)
	if err != nil {
		return err
	}
	if !fileExists(unitPath) {
		return fmt.Errorf("service plist %s not found; run 'agentmesh-node service install' first", unitPath)
	}
	if _, err := m.runner.Run(ctx, "launchctl", "print", darwinTarget(cfg.UID)); err != nil {
		if out, bootErr := m.runner.Run(ctx, "launchctl", "bootstrap", darwinDomain(cfg.UID), unitPath); bootErr != nil {
			return fmt.Errorf("launchctl bootstrap failed: %w (%s)", bootErr, strings.TrimSpace(string(out)))
		}
	}
	if out, err := m.runner.Run(ctx, "launchctl", "kickstart", "-k", darwinTarget(cfg.UID)); err != nil {
		return fmt.Errorf("launchctl kickstart failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) stopDarwin(ctx context.Context, cfg Config) error {
	unitPath, err := m.DefaultUnitPath(cfg)
	if err != nil {
		return err
	}
	out, err := m.runner.Run(ctx, "launchctl", "bootout", darwinDomain(cfg.UID), unitPath)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(strings.ToLower(msg), "could not find") || strings.Contains(msg, "No such process") {
			return nil
		}
		return fmt.Errorf("launchctl bootout failed: %w (%s)", err, msg)
	}
	return nil
}

func (m *Manager) statusDarwin(ctx context.Context, cfg Config) (Status, error) {
	unitPath, err := m.DefaultUnitPath(cfg)
	if err != nil {
		return Status{Manager: "launchd"}, err
	}
	st := Status{
		Manager:   "launchd",
		Installed: fileExists(unitPath),
		UnitPath:  unitPath,
	}
	out, err := m.runner.Run(ctx, "launchctl", "print", darwinTarget(cfg.UID))
	if err != nil {
		st.Detail = "stopped"
		return st, nil
	}
	lower := strings.ToLower(string(out))
	if strings.Contains(lower, "state = running") || strings.Contains(lower, "pid = ") {
		st.Running = true
		st.Detail = "running"
	} else {
		st.Detail = "loaded (not running)"
	}
	return st, nil
}
