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

package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/google/agentmesh/internal/node"
	"github.com/google/agentmesh/internal/service"
	"github.com/spf13/cobra"
)

var serviceExecutablePath = os.Executable

func buildServiceConfig(bindAddr, mode string) (service.Config, error) {
	exe, err := serviceExecutablePath()
	if err != nil {
		return service.Config{}, fmt.Errorf("locating agentmesh-node binary: %w", err)
	}
	// Preserve symlinked package-manager paths (e.g. /opt/homebrew/bin/agentmesh-node
	// or Scoop shims) rather than dereferencing via EvalSymlinks, so upgrades do not
	// leave the installed OS service pointing at a removed versioned directory.
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	dataDir := resolveDataDir()
	_, tokenPath, err := ensureDaemonToken(dataDir)
	if err != nil {
		return service.Config{}, err
	}

	cfgPath := ""
	if configFile != "" && configFile != node.DefaultConfigFile {
		if abs, err := filepath.Abs(configFile); err == nil {
			cfgPath = abs
		} else {
			cfgPath = configFile
		}
	} else if _, err := os.Stat(filepath.Join(dataDir, node.DefaultConfigFile)); err == nil {
		cfgPath = filepath.Join(dataDir, node.DefaultConfigFile)
	}

	if bindAddr == "" {
		bindAddr = service.DefaultBindAddr
	}
	return service.Config{
		BinaryPath:   exe,
		DataDir:      dataDir,
		ConfigPath:   cfgPath,
		BindAddr:     bindAddr,
		Mode:         mode,
		APITokenPath: tokenPath,
	}, nil
}

// newServiceCmd manages agentmesh-node as a user-level OS background service
// (launchd on macOS, systemd --user on Linux, Task Scheduler on Windows).
func newServiceCmd() *cobra.Command {
	var svcBindAddr string
	var svcMode string

	svcCmd := &cobra.Command{
		Use:          "service",
		Short:        "Install and manage agentmesh-node as an OS background service (launchd/systemd/Windows)",
		SilenceUsage: true,
	}

	installCmd := &cobra.Command{
		Use:          "install",
		Short:        "Install and start agentmesh-node as a user-level OS background service",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := buildServiceConfig(svcBindAddr, svcMode)
			if err != nil {
				return err
			}
			mgr := service.NewManager()
			st, err := mgr.Install(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			ew := &errWriter{w: cmd.OutOrStdout()}
			ew.printf("Service installed (%s)\n", st.Manager)
			ew.printf("  Unit:      %s\n", st.UnitPath)
			ew.printf("  Data dir:  %s\n", cfg.DataDir)
			ew.printf("  Bind addr: %s\n", cfg.BindAddr)
			ew.printf("  Status:    %s\n", st.Detail)
			return ew.err
		},
	}
	installCmd.Flags().StringVar(&svcBindAddr, "bind-addr", service.DefaultBindAddr, "Loopback TCP address for the gateway HTTP/MCP listener")
	installCmd.Flags().StringVar(&svcMode, "mode", "", "Initial gateway trust-zone mode: mesh, public, both, or offline")

	uninstallCmd := &cobra.Command{
		Use:          "uninstall",
		Short:        "Stop and remove the user-level OS background service",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			mgr := service.NewManager()
			cfg := service.Config{DataDir: resolveDataDir()}
			if err := mgr.Uninstall(cmd.Context(), cfg); err != nil {
				return err
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "Service uninstalled (%s).\n", mgr.ManagerName())
			return err
		},
	}

	startCmd := &cobra.Command{
		Use:          "start",
		Short:        "Start the installed OS background service",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			mgr := service.NewManager()
			cfg := service.Config{DataDir: resolveDataDir()}
			if err := mgr.Start(cmd.Context(), cfg); err != nil {
				return err
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "Service started (%s).\n", mgr.ManagerName())
			return err
		},
	}

	stopCmd := &cobra.Command{
		Use:          "stop",
		Short:        "Stop the OS background service",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			mgr := service.NewManager()
			cfg := service.Config{DataDir: resolveDataDir()}
			if err := mgr.Stop(cmd.Context(), cfg); err != nil {
				return err
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "Service stopped (%s).\n", mgr.ManagerName())
			return err
		},
	}

	statusCmd := &cobra.Command{
		Use:          "status",
		Short:        "Show the status of the OS background service and local operator socket",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			mgr := service.NewManager()
			dataDir := resolveDataDir()
			cfg := service.Config{DataDir: dataDir}
			st, err := mgr.Status(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			opSock := resolveOperatorSocketPath(cmd)
			apiAlive := operatorSocketAlive(opSock)

			ew := &errWriter{w: cmd.OutOrStdout()}
			ew.printf("Manager:    %s\n", st.Manager)
			ew.printf("Installed:  %v\n", st.Installed)
			ew.printf("Running:    %v (%s)\n", st.Running, st.Detail)
			ew.printf("Unit:       %s\n", st.UnitPath)
			ew.printf("Gateway:    %s (reachable=%v)\n", opSock, apiAlive)
			return ew.err
		},
	}

	svcCmd.AddCommand(installCmd, uninstallCmd, startCmd, stopCmd, statusCmd)
	return svcCmd
}
