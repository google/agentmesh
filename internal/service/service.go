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

// Package service manages installing, starting, stopping, inspecting, and
// uninstalling agentmesh-node as a user-level OS background service across
// macOS (launchd), Linux (systemd --user), and Windows (Task Scheduler).
package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/google/agentmesh/api"
)

const (
	// ServiceName is the canonical service identifier.
	ServiceName = "agentmesh-node"
	// LaunchdLabel is the macOS LaunchAgent label.
	LaunchdLabel = "com.google.agentmesh.node"
	// SystemdUnitName is the Linux systemd --user unit filename.
	SystemdUnitName = "agentmesh-node.service"
	// WindowsTaskName is the Windows Task Scheduler task name.
	WindowsTaskName = "AgentMeshNode"
	// DefaultBindAddr is the loopback gateway bind address used by the service.
	DefaultBindAddr = "127.0.0.1:8080"
)

// ErrUnsupportedOS is returned when no user service manager exists for the host OS.
var ErrUnsupportedOS = errors.New("OS service management is supported on macOS (launchd), Linux (systemd --user), and Windows (Task Scheduler)")

// Config describes how the background agentmesh-node service should be invoked.
// Secrets must never be placed in Config; pass APITokenPath to reference a file.
type Config struct {
	BinaryPath   string
	DataDir      string
	ConfigPath   string
	BindAddr     string
	Mode         string
	APITokenPath string
	LogPath      string
	HomeDir      string
	XDGConfigDir string
	UID          int
}

// Status reports the installed and running state of the user service.
type Status struct {
	Manager   string
	Installed bool
	Running   bool
	UnitPath  string
	Detail    string
}

// CommandRunner abstracts external service-control CLI invocations so all
// OS managers can be thoroughly unit-tested without touching host state.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput() // #nosec G204 -- fixed OS service control binary
}

// Manager performs user-level OS service lifecycle operations.
type Manager struct {
	goos   string
	runner CommandRunner
}

// NewManager creates a Manager targeting the current operating system.
func NewManager() *Manager {
	return &Manager{goos: runtime.GOOS, runner: execRunner{}}
}

// NewManagerForOS creates a Manager targeting a specific GOOS with a custom runner.
func NewManagerForOS(goos string, runner CommandRunner) *Manager {
	if runner == nil {
		runner = execRunner{}
	}
	return &Manager{goos: goos, runner: runner}
}

// ManagerName returns the service manager name for this Manager's OS.
func (m *Manager) ManagerName() string {
	switch m.goos {
	case "darwin":
		return "launchd"
	case "linux":
		return "systemd"
	case "windows":
		return "schtasks"
	default:
		return "unsupported"
	}
}

// NormalizeConfig fills in safe defaults for unset fields and validates inputs.
func NormalizeConfig(cfg Config) (Config, error) {
	if strings.TrimSpace(cfg.BinaryPath) == "" {
		return Config{}, errors.New("binary path is required")
	}
	for _, field := range []struct {
		name  string
		value string
	}{
		{"binary_path", cfg.BinaryPath},
		{"data_dir", cfg.DataDir},
		{"config_path", cfg.ConfigPath},
		{"bind_addr", cfg.BindAddr},
		{"mode", cfg.Mode},
		{"api_token_path", cfg.APITokenPath},
		{"log_path", cfg.LogPath},
		{"home_dir", cfg.HomeDir},
		{"xdg_config_dir", cfg.XDGConfigDir},
	} {
		if containsControlChar(field.value) {
			return Config{}, fmt.Errorf("invalid %s: control characters are not permitted", field.name)
		}
	}
	if cfg.HomeDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return Config{}, fmt.Errorf("resolving user home directory: %w", err)
		}
		cfg.HomeDir = home
	}
	if cfg.XDGConfigDir == "" {
		cfg.XDGConfigDir = os.Getenv("XDG_CONFIG_HOME")
	}
	if cfg.UID == 0 {
		cfg.UID = os.Getuid()
	}
	if cfg.BindAddr == "" {
		cfg.BindAddr = DefaultBindAddr
	}
	if err := validateBindAddr(cfg.BindAddr); err != nil {
		return Config{}, fmt.Errorf("invalid bind_addr %q: %w", cfg.BindAddr, err)
	}
	if cfg.Mode != "" {
		m, err := api.ParseGatewayMode(cfg.Mode)
		if err != nil || m == api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
			return Config{}, fmt.Errorf("invalid mode %q: want mesh, public, both, or offline", cfg.Mode)
		}
		cfg.Mode = api.GatewayModeString(m)
	}
	if cfg.LogPath == "" && cfg.DataDir != "" {
		cfg.LogPath = filepath.Join(cfg.DataDir, "agentmesh-node.log")
	}
	return cfg, nil
}

func containsControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateBindAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if strings.ContainsAny(host, " \t") {
		return errors.New("host contains whitespace")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid port %q", portStr)
	}
	return nil
}

// BuildRunArgs constructs the command-line arguments passed to agentmesh-node
// when launched by the OS service manager.
func BuildRunArgs(cfg Config) []string {
	args := []string{"run", "--gateway"}
	if cfg.DataDir != "" {
		args = append(args, "--data-dir", cfg.DataDir)
	}
	if cfg.BindAddr != "" {
		args = append(args, "--bind-addr", cfg.BindAddr)
	}
	if cfg.ConfigPath != "" {
		args = append(args, "--config", cfg.ConfigPath)
	}
	if cfg.Mode != "" {
		args = append(args, "--mode", cfg.Mode)
	}
	if cfg.APITokenPath != "" {
		args = append(args, "--api-token-path", cfg.APITokenPath)
	}
	return args
}

// DefaultUnitPath returns the user-level service definition file path for the OS.
func (m *Manager) DefaultUnitPath(cfg Config) (string, error) {
	home := cfg.HomeDir
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolving user home directory: %w", err)
		}
	}
	switch m.goos {
	case "darwin":
		return filepath.Join(home, "Library", "LaunchAgents", LaunchdLabel+".plist"), nil
	case "linux":
		xdg := cfg.XDGConfigDir
		if xdg == "" {
			xdg = filepath.Join(home, ".config")
		}
		return filepath.Join(xdg, "systemd", "user", SystemdUnitName), nil
	case "windows":
		dir := cfg.DataDir
		if dir == "" {
			dir = filepath.Join(home, "AppData", "Roaming", "agentmesh")
		}
		return filepath.Join(dir, "agentmesh-node-task.xml"), nil
	default:
		return "", fmt.Errorf("%w: %s", ErrUnsupportedOS, m.goos)
	}
}

// Install writes the OS service definition and starts the service.
func (m *Manager) Install(ctx context.Context, cfg Config) (Status, error) {
	norm, err := NormalizeConfig(cfg)
	if err != nil {
		return Status{}, err
	}
	switch m.goos {
	case "darwin":
		return m.installDarwin(ctx, norm)
	case "linux":
		return m.installLinux(ctx, norm)
	case "windows":
		return m.installWindows(ctx, norm)
	default:
		return Status{Manager: "unsupported"}, fmt.Errorf("%w: %s", ErrUnsupportedOS, m.goos)
	}
}

// Uninstall stops, unloads, and deletes the user-level OS service definition.
func (m *Manager) Uninstall(ctx context.Context, cfg Config) error {
	if cfg.HomeDir == "" {
		cfg.HomeDir, _ = os.UserHomeDir()
	}
	if cfg.XDGConfigDir == "" {
		cfg.XDGConfigDir = os.Getenv("XDG_CONFIG_HOME")
	}
	if cfg.UID == 0 {
		cfg.UID = os.Getuid()
	}
	switch m.goos {
	case "darwin":
		return m.uninstallDarwin(ctx, cfg)
	case "linux":
		return m.uninstallLinux(ctx, cfg)
	case "windows":
		return m.uninstallWindows(ctx, cfg)
	default:
		return fmt.Errorf("%w: %s", ErrUnsupportedOS, m.goos)
	}
}

// Start starts an already-installed user service.
func (m *Manager) Start(ctx context.Context, cfg Config) error {
	if cfg.HomeDir == "" {
		cfg.HomeDir, _ = os.UserHomeDir()
	}
	if cfg.XDGConfigDir == "" {
		cfg.XDGConfigDir = os.Getenv("XDG_CONFIG_HOME")
	}
	if cfg.UID == 0 {
		cfg.UID = os.Getuid()
	}
	switch m.goos {
	case "darwin":
		return m.startDarwin(ctx, cfg)
	case "linux":
		return m.startLinux(ctx)
	case "windows":
		return m.startWindows(ctx)
	default:
		return fmt.Errorf("%w: %s", ErrUnsupportedOS, m.goos)
	}
}

// Stop stops the user service without uninstalling it.
func (m *Manager) Stop(ctx context.Context, cfg Config) error {
	if cfg.HomeDir == "" {
		cfg.HomeDir, _ = os.UserHomeDir()
	}
	if cfg.XDGConfigDir == "" {
		cfg.XDGConfigDir = os.Getenv("XDG_CONFIG_HOME")
	}
	if cfg.UID == 0 {
		cfg.UID = os.Getuid()
	}
	switch m.goos {
	case "darwin":
		return m.stopDarwin(ctx, cfg)
	case "linux":
		return m.stopLinux(ctx)
	case "windows":
		return m.stopWindows(ctx)
	default:
		return fmt.Errorf("%w: %s", ErrUnsupportedOS, m.goos)
	}
}

// Status reports whether the user service is installed and running.
func (m *Manager) Status(ctx context.Context, cfg Config) (Status, error) {
	if cfg.HomeDir == "" {
		cfg.HomeDir, _ = os.UserHomeDir()
	}
	if cfg.XDGConfigDir == "" {
		cfg.XDGConfigDir = os.Getenv("XDG_CONFIG_HOME")
	}
	if cfg.UID == 0 {
		cfg.UID = os.Getuid()
	}
	switch m.goos {
	case "darwin":
		return m.statusDarwin(ctx, cfg)
	case "linux":
		return m.statusLinux(ctx, cfg)
	case "windows":
		return m.statusWindows(ctx, cfg)
	default:
		return Status{Manager: "unsupported"}, fmt.Errorf("%w: %s", ErrUnsupportedOS, m.goos)
	}
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}
