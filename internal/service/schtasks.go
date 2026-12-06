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

// RenderWindowsTaskXML generates a Windows Task Scheduler 1.2 XML definition
// invoking agentmesh-node.exe directly via <Exec><Command> and <Arguments>,
// avoiding cmd.exe metacharacter interpretation and the 261-char /TR limit.
func RenderWindowsTaskXML(cfg Config) (string, error) {
	norm, err := NormalizeConfig(cfg)
	if err != nil {
		return "", err
	}
	args := BuildRunArgs(norm)
	quotedArgs := make([]string, len(args))
	for i, a := range args {
		quotedArgs[i] = quoteWindowsProcessArg(a)
	}

	var cmdBuf, argBuf bytes.Buffer
	if err := xml.EscapeText(&cmdBuf, []byte(norm.BinaryPath)); err != nil {
		return "", fmt.Errorf("escaping binary path XML: %w", err)
	}
	if err := xml.EscapeText(&argBuf, []byte(strings.Join(quotedArgs, " "))); err != nil {
		return "", fmt.Errorf("escaping arguments XML: %w", err)
	}

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\r\n")
	b.WriteString(`<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">` + "\r\n")
	b.WriteString("  <RegistrationInfo>\r\n")
	b.WriteString("    <Description>Agent Mesh Local LLM Gateway and Mesh Node</Description>\r\n")
	b.WriteString("  </RegistrationInfo>\r\n")
	b.WriteString("  <Triggers>\r\n")
	b.WriteString("    <LogonTrigger>\r\n")
	b.WriteString("      <Enabled>true</Enabled>\r\n")
	b.WriteString("    </LogonTrigger>\r\n")
	b.WriteString("  </Triggers>\r\n")
	b.WriteString("  <Principals>\r\n")
	b.WriteString(`    <Principal id="Author">` + "\r\n")
	b.WriteString("      <LogonType>InteractiveToken</LogonType>\r\n")
	b.WriteString("      <RunLevel>LeastPrivilege</RunLevel>\r\n")
	b.WriteString("    </Principal>\r\n")
	b.WriteString("  </Principals>\r\n")
	b.WriteString("  <Settings>\r\n")
	b.WriteString("    <MultipleInstancesPolicy>StopExisting</MultipleInstancesPolicy>\r\n")
	b.WriteString("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n")
	b.WriteString("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n")
	b.WriteString("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n")
	b.WriteString("    <Enabled>true</Enabled>\r\n")
	b.WriteString("  </Settings>\r\n")
	b.WriteString("  <Actions Context=\"Author\">\r\n")
	b.WriteString("    <Exec>\r\n")
	fmt.Fprintf(&b, "      <Command>%s</Command>\r\n", cmdBuf.String())
	fmt.Fprintf(&b, "      <Arguments>%s</Arguments>\r\n", argBuf.String())
	b.WriteString("    </Exec>\r\n")
	b.WriteString("  </Actions>\r\n")
	b.WriteString("</Task>\r\n")
	return b.String(), nil
}

// quoteWindowsProcessArg formats one argv token using Win32 CommandLineToArgvW
// rules (for CreateProcess directly, without cmd.exe shell parsing).
func quoteWindowsProcessArg(arg string) string {
	if arg == "" {
		return `""`
	}
	if !strings.ContainsAny(arg, " \t\"") {
		return arg
	}
	var b strings.Builder
	b.WriteByte('"')
	backslashes := 0
	for i := 0; i < len(arg); i++ {
		switch arg[i] {
		case '\\':
			backslashes++
		case '"':
			for range backslashes*2 + 1 {
				b.WriteByte('\\')
			}
			b.WriteByte('"')
			backslashes = 0
		default:
			for range backslashes {
				b.WriteByte('\\')
			}
			backslashes = 0
			b.WriteByte(arg[i])
		}
	}
	for range backslashes * 2 {
		b.WriteByte('\\')
	}
	b.WriteByte('"')
	return b.String()
}

// BuildWindowsSchtasksCreateArgs returns the arguments for schtasks.exe to
// register the user-level logon task from an XML definition without requiring
// administrator elevation.
func BuildWindowsSchtasksCreateArgs(xmlPath string) []string {
	return []string{
		"/Create",
		"/TN", WindowsTaskName,
		"/XML", xmlPath,
		"/F",
	}
}

func (m *Manager) installWindows(ctx context.Context, cfg Config) (Status, error) {
	xmlPath, err := m.DefaultUnitPath(cfg)
	if err != nil {
		return Status{Manager: "schtasks"}, err
	}
	taskXML, err := RenderWindowsTaskXML(cfg)
	if err != nil {
		return Status{Manager: "schtasks", UnitPath: xmlPath}, err
	}
	if err := os.MkdirAll(filepath.Dir(xmlPath), 0o700); err != nil {
		return Status{Manager: "schtasks", UnitPath: xmlPath}, fmt.Errorf("creating service definition directory: %w", err)
	}
	if err := os.WriteFile(xmlPath, []byte(taskXML), 0o600); err != nil {
		return Status{Manager: "schtasks", UnitPath: xmlPath}, fmt.Errorf("writing %s: %w", xmlPath, err)
	}

	createArgs := BuildWindowsSchtasksCreateArgs(xmlPath)
	if out, err := m.runner.Run(ctx, "schtasks", createArgs...); err != nil {
		return Status{Manager: "schtasks", Installed: false, UnitPath: xmlPath},
			fmt.Errorf("schtasks /Create failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := m.runner.Run(ctx, "schtasks", "/Run", "/TN", WindowsTaskName); err != nil {
		return Status{Manager: "schtasks", Installed: true, UnitPath: xmlPath},
			fmt.Errorf("schtasks /Run failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return Status{
		Manager:   "schtasks",
		Installed: true,
		Running:   true,
		UnitPath:  xmlPath,
		Detail:    "registered at logon and started via Windows Task Scheduler",
	}, nil
}

func (m *Manager) uninstallWindows(ctx context.Context, cfg Config) error {
	xmlPath, err := m.DefaultUnitPath(cfg)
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
	if err := os.Remove(xmlPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing %s: %w", xmlPath, err)
	}
	// Clean up legacy .cmd launcher if upgrading from an older installation.
	legacyCmd := filepath.Join(filepath.Dir(xmlPath), "agentmesh-node-service.cmd")
	_ = os.Remove(legacyCmd)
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
	xmlPath, err := m.DefaultUnitPath(cfg)
	if err != nil {
		return Status{Manager: "schtasks"}, err
	}
	st := Status{
		Manager:  "schtasks",
		UnitPath: xmlPath,
	}

	// Prefer PowerShell/CIM Get-ScheduledTask because TaskState enum values
	// (Running/Ready/Disabled or numeric 4/3/1) are locale-independent, unlike
	// schtasks /Query localized text output.
	psScript := fmt.Sprintf("(Get-ScheduledTask -TaskName '%s' -ErrorAction Stop).State.ToString()", WindowsTaskName)
	if out, err := m.runner.Run(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", psScript); err == nil {
		state := strings.TrimSpace(string(out))
		if state != "" {
			st.Installed = true
			st.Detail = state
			st.Running = strings.EqualFold(state, "Running") || state == "4"
			return st, nil
		}
	}

	out, err := m.runner.Run(ctx, "schtasks", "/Query", "/TN", WindowsTaskName, "/FO", "LIST")
	if err != nil {
		st.Installed = fileExists(xmlPath)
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
