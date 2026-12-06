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
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type recordedCall struct {
	name string
	args []string
}

type fakeRunner struct {
	calls []recordedCall
	fn    func(name string, args []string) ([]byte, error)
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	cp := append([]string(nil), args...)
	f.calls = append(f.calls, recordedCall{name: name, args: cp})
	if f.fn != nil {
		return f.fn(name, cp)
	}
	return nil, nil
}

func TestRenderLaunchdPlistValidXML(t *testing.T) {
	cfg := Config{
		BinaryPath:   "/usr/local/bin/agentmesh-node",
		DataDir:      "/Users/alice & bob/Library/Application Support/agentmesh",
		BindAddr:     "127.0.0.1:8080",
		Mode:         "mesh",
		APITokenPath: "/Users/alice & bob/api-token",
		HomeDir:      "/Users/alice & bob",
		UID:          501,
	}
	xmlText, err := RenderLaunchdPlist(cfg)
	if err != nil {
		t.Fatalf("RenderLaunchdPlist returned error: %v", err)
	}
	// Verify valid XML syntax.
	dec := xml.NewDecoder(strings.NewReader(xmlText))
	for {
		if _, err := dec.Token(); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("generated plist is not valid XML: %v\n%s", err, xmlText)
		}
	}
	for _, want := range []string{
		LaunchdLabel,
		"/usr/local/bin/agentmesh-node",
		"--gateway",
		"--mode",
		"mesh",
		"--api-token-path",
		"alice &amp; bob",
	} {
		if !strings.Contains(xmlText, want) {
			t.Errorf("plist missing %q:\n%s", want, xmlText)
		}
	}
}

func TestRenderSystemdUnitEscaping(t *testing.T) {
	cfg := Config{
		BinaryPath:   "/opt/my bin/agentmesh-node",
		DataDir:      "/home/alice/.config/100%agentmesh",
		ConfigPath:   "/home/alice/my config/%h-node.yaml",
		BindAddr:     "127.0.0.1:8080",
		Mode:         "both",
		APITokenPath: "/home/alice/.config/agentmesh/api-token",
		HomeDir:      "/home/alice",
		UID:          1000,
	}
	unit, err := RenderSystemdUnit(cfg)
	if err != nil {
		t.Fatalf("RenderSystemdUnit returned error: %v", err)
	}
	for _, want := range []string{
		"[Unit]",
		"[Service]",
		"[Install]",
		`"/opt/my bin/agentmesh-node"`,
		`/home/alice/.config/100%%agentmesh`,
		`"/home/alice/my config/%%h-node.yaml"`,
		"run --gateway",
		"NoNewPrivileges=true",
		"WantedBy=default.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("systemd unit missing %q:\n%s", want, unit)
		}
	}
}

func TestNormalizeConfigRejectsInjectionAndInvalidInputs(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
	}{
		{"newline in data_dir", Config{BinaryPath: "/bin/node", DataDir: "/tmp/x\nExecStart=/bin/evil"}},
		{"CR in config_path", Config{BinaryPath: "/bin/node", ConfigPath: "/tmp/x\revil"}},
		{"NUL in binary_path", Config{BinaryPath: "/bin/node\x00evil"}},
		{"invalid mode", Config{BinaryPath: "/bin/node", Mode: "bogus"}},
		{"invalid bind_addr", Config{BinaryPath: "/bin/node", BindAddr: "not-a-host-port"}},
		{"out-of-range port", Config{BinaryPath: "/bin/node", BindAddr: "127.0.0.1:99999"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeConfig(tc.cfg); err == nil {
				t.Fatalf("NormalizeConfig(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestRenderWindowsTaskXML(t *testing.T) {
	cfg := Config{
		BinaryPath:   `C:\Program Files\AgentMesh\agentmesh-node.exe`,
		DataDir:      `C:\Users\Alice & Bob\AppData\Roaming\agentmesh|calc&%TEMP%`,
		BindAddr:     "127.0.0.1:8080",
		APITokenPath: `C:\Users\Alice & Bob\AppData\Roaming\agentmesh\api-token`,
		HomeDir:      `C:\Users\Alice & Bob`,
	}
	taskXML, err := RenderWindowsTaskXML(cfg)
	if err != nil {
		t.Fatalf("RenderWindowsTaskXML returned error: %v", err)
	}
	dec := xml.NewDecoder(strings.NewReader(taskXML))
	for {
		if _, err := dec.Token(); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("generated Windows task XML is not valid XML: %v\n%s", err, taskXML)
		}
	}
	for _, want := range []string{
		`<Command>C:\Program Files\AgentMesh\agentmesh-node.exe</Command>`,
		`<RunLevel>LeastPrivilege</RunLevel>`,
		`<MultipleInstancesPolicy>StopExisting</MultipleInstancesPolicy>`,
		`<LogonTrigger>`,
		`Alice &amp; Bob`,
		`%TEMP%`,
	} {
		if !strings.Contains(taskXML, want) {
			t.Errorf("task XML missing %q:\n%s", want, taskXML)
		}
	}
	if strings.Contains(taskXML, "cmd.exe") || strings.Contains(taskXML, "@echo") {
		t.Errorf("task XML must invoke binary directly without cmd.exe:\n%s", taskXML)
	}
	args := BuildWindowsSchtasksCreateArgs(`C:\Users\Alice\AppData\Roaming\agentmesh\agentmesh-node-task.xml`)
	joined := strings.Join(args, " ")
	for _, want := range []string{"/Create", "/TN AgentMeshNode", "/XML ", "/F"} {
		if !strings.Contains(joined, want) {
			t.Errorf("schtasks args missing %q: %s", want, joined)
		}
	}
}

func TestDarwinLifecycle(t *testing.T) {
	home := t.TempDir()
	runner := &fakeRunner{
		fn: func(name string, args []string) ([]byte, error) {
			if name == "launchctl" && len(args) > 0 && args[0] == "print" {
				return []byte("state = running\npid = 4242\n"), nil
			}
			return nil, nil
		},
	}
	mgr := NewManagerForOS("darwin", runner)
	cfg := Config{
		BinaryPath: "/usr/local/bin/agentmesh-node",
		DataDir:    filepath.Join(home, ".config", "agentmesh"),
		HomeDir:    home,
		UID:        501,
	}

	st, err := mgr.Install(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	if !st.Installed || !st.Running || st.Manager != "launchd" {
		t.Fatalf("unexpected install status: %+v", st)
	}
	if _, err := os.Stat(st.UnitPath); err != nil {
		t.Fatalf("expected plist file at %s: %v", st.UnitPath, err)
	}

	st, err = mgr.Status(context.Background(), cfg)
	if err != nil || !st.Installed || !st.Running {
		t.Fatalf("expected installed+running status, got %+v err=%v", st, err)
	}

	if err := mgr.Stop(context.Background(), cfg); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if err := mgr.Start(context.Background(), cfg); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if err := mgr.Uninstall(context.Background(), cfg); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if _, err := os.Stat(st.UnitPath); !os.IsNotExist(err) {
		t.Fatalf("expected plist removed after uninstall, stat err=%v", err)
	}
}

func TestLinuxLifecycle(t *testing.T) {
	home := t.TempDir()
	xdg := filepath.Join(home, "xdg")
	active := true
	runner := &fakeRunner{
		fn: func(name string, args []string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[1] == "is-active" {
				if active {
					return []byte("active\n"), nil
				}
				return []byte("inactive\n"), errors.New("exit status 3")
			}
			return nil, nil
		},
	}
	mgr := NewManagerForOS("linux", runner)
	cfg := Config{
		BinaryPath:   "/usr/bin/agentmesh-node",
		DataDir:      filepath.Join(xdg, "agentmesh"),
		HomeDir:      home,
		XDGConfigDir: xdg,
		UID:          1000,
	}

	st, err := mgr.Install(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	if !st.Installed || !st.Running || st.Manager != "systemd" {
		t.Fatalf("unexpected install status: %+v", st)
	}
	sawEnable, sawRestart := false, false
	for _, c := range runner.calls {
		if c.name == "systemctl" && len(c.args) >= 2 {
			if c.args[1] == "enable" {
				sawEnable = true
			}
			if c.args[1] == "restart" {
				sawRestart = true
			}
		}
	}
	if !sawEnable || !sawRestart {
		t.Fatalf("expected installLinux to run enable and restart, calls=%+v", runner.calls)
	}

	st, err = mgr.Status(context.Background(), cfg)
	if err != nil || !st.Installed || !st.Running {
		t.Fatalf("expected active status, got %+v err=%v", st, err)
	}

	active = false
	if err := mgr.Stop(context.Background(), cfg); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	st, err = mgr.Status(context.Background(), cfg)
	if err != nil || !st.Installed || st.Running {
		t.Fatalf("expected installed+stopped status, got %+v err=%v", st, err)
	}

	if err := mgr.Start(context.Background(), cfg); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if err := mgr.Uninstall(context.Background(), cfg); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if _, err := os.Stat(st.UnitPath); !os.IsNotExist(err) {
		t.Fatalf("expected unit file removed, stat err=%v", err)
	}
}

func TestWindowsLifecycle(t *testing.T) {
	home := t.TempDir()
	dataDir := filepath.Join(home, "agentmesh")
	running := true
	runner := &fakeRunner{
		fn: func(name string, args []string) ([]byte, error) {
			if name == "powershell" {
				if running {
					return []byte("Running\r\n"), nil
				}
				return []byte("Ready\r\n"), nil
			}
			if name == "schtasks" && len(args) > 0 && args[0] == "/Query" {
				if running {
					return []byte("TaskName: \\AgentMeshNode\nStatus: Running\n"), nil
				}
				return []byte("TaskName: \\AgentMeshNode\nStatus: Ready\n"), nil
			}
			return nil, nil
		},
	}
	mgr := NewManagerForOS("windows", runner)
	cfg := Config{
		BinaryPath: `C:\agentmesh\agentmesh-node.exe`,
		DataDir:    dataDir,
		HomeDir:    home,
	}

	st, err := mgr.Install(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	if !st.Installed || !st.Running || st.Manager != "schtasks" {
		t.Fatalf("unexpected install status: %+v", st)
	}

	st, err = mgr.Status(context.Background(), cfg)
	if err != nil || !st.Installed || !st.Running {
		t.Fatalf("expected running status, got %+v err=%v", st, err)
	}

	running = false
	if err := mgr.Stop(context.Background(), cfg); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	st, err = mgr.Status(context.Background(), cfg)
	if err != nil || !st.Installed || st.Running {
		t.Fatalf("expected ready/stopped status, got %+v err=%v", st, err)
	}
	if err := mgr.Start(context.Background(), cfg); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if err := mgr.Uninstall(context.Background(), cfg); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if _, err := os.Stat(st.UnitPath); !os.IsNotExist(err) {
		t.Fatalf("expected launcher script removed, stat err=%v", err)
	}
}

func TestUnsupportedOS(t *testing.T) {
	mgr := NewManagerForOS("plan9", &fakeRunner{})
	if mgr.ManagerName() != "unsupported" {
		t.Fatalf("expected unsupported manager name, got %q", mgr.ManagerName())
	}
	cfg := Config{BinaryPath: "/bin/agentmesh-node", HomeDir: t.TempDir()}
	if _, err := mgr.Install(context.Background(), cfg); !errors.Is(err, ErrUnsupportedOS) {
		t.Fatalf("expected ErrUnsupportedOS, got %v", err)
	}
	if _, err := mgr.Status(context.Background(), cfg); !errors.Is(err, ErrUnsupportedOS) {
		t.Fatalf("expected ErrUnsupportedOS, got %v", err)
	}
	if err := mgr.Start(context.Background(), cfg); !errors.Is(err, ErrUnsupportedOS) {
		t.Fatalf("expected ErrUnsupportedOS, got %v", err)
	}
	if err := mgr.Stop(context.Background(), cfg); !errors.Is(err, ErrUnsupportedOS) {
		t.Fatalf("expected ErrUnsupportedOS, got %v", err)
	}
	if err := mgr.Uninstall(context.Background(), cfg); !errors.Is(err, ErrUnsupportedOS) {
		t.Fatalf("expected ErrUnsupportedOS, got %v", err)
	}
}
