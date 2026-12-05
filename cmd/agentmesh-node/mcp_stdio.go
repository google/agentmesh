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
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/agentmesh/internal/mcpbridge"
	"github.com/google/agentmesh/internal/node"
	"github.com/spf13/cobra"
)

// newMCPStdioCmd exposes a portable stdio MCP server backed by the running
// local agentmesh-node Streamable HTTP /mcp listener. Used by the portable
// Agent Plugins v1.0.0 manifest (agents/mcp.json) so Antigravity, Claude Code,
// Codex, Cursor, and VS Code can attach with zero hardcoded bearer tokens.
func newMCPStdioCmd() *cobra.Command {
	var endpointFlag string
	var autoStartFlag bool
	var watchIntervalFlag time.Duration

	cmd := &cobra.Command{
		Use:   "mcp-stdio",
		Short: "Run a stdio MCP bridge to the local Agent Mesh gateway daemon",
		Long: "Bridge newline-delimited JSON-RPC over stdin/stdout to the local agentmesh-node /mcp endpoint.\n" +
			"Prefers the owner-only Unix socket (agentmesh.sock) with zero token exposure, falls back to\n" +
			"loopback TCP + <data-dir>/api-token on Windows, inherits wrap session tokens automatically, and\n" +
			"emits notifications/tools/list_changed live when gateway modes or mesh connections change.",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dataDir := resolveDataDir()
			agentSock := filepath.Join(dataDir, node.DefaultSocketName)
			opSock := resolveOperatorSocketPath(cmd)

			if autoStartFlag && endpointFlag == "" {
				if !localEndpointAlive(agentSock, "http://127.0.0.1:8080/healthz") {
					if err := ensureGatewayDaemonRunning(dataDir, opSock); err != nil {
						_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "agentmesh-node mcp-stdio: auto-start skipped (%v)\n", err)
					}
				}
			}

			client, endpoint, token := buildMCPBridgeTransport(endpointFlag, agentSock, dataDir)
			bridge, err := mcpbridge.New(mcpbridge.Options{
				Client:        client,
				Endpoint:      endpoint,
				BearerToken:   token,
				WatchInterval: watchIntervalFlag,
				Stderr:        cmd.ErrOrStderr(),
			})
			if err != nil {
				return err
			}
			return bridge.Run(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&endpointFlag, "endpoint", "", "Explicit HTTP MCP endpoint URL (defaults to local agentmesh.sock or http://127.0.0.1:8080/mcp)")
	cmd.Flags().BoolVar(&autoStartFlag, "auto-start", true, "Automatically start the local gateway daemon if it is not running")
	cmd.Flags().DurationVar(&watchIntervalFlag, "watch-interval", mcpbridge.DefaultWatchInterval, "Poll interval for live notifications/tools/list_changed updates (0 disables)")
	return cmd
}

func localEndpointAlive(agentSock, tcpHealthURL string) bool {
	if agentSock != "" {
		c := &http.Client{
			Timeout: 300 * time.Millisecond,
			Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext(ctx, "unix", agentSock)
				},
			},
		}
		if resp, err := c.Get("http://localhost/healthz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return true
			}
		}
	}
	c := &http.Client{Timeout: 300 * time.Millisecond}
	if resp, err := c.Get(tcpHealthURL); err == nil {
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	return false
}

func buildMCPBridgeTransport(explicitEndpoint, agentSock, dataDir string) (*http.Client, string, string) {
	// Always honor an active wrap session's capability token so trust-zone
	// boundaries stay strictly isolated even over agentmesh.sock.
	wrapToken := mcpbridge.ResolveWrapSessionToken(os.Environ())

	if explicitEndpoint == "" && agentSock != "" {
		if _, err := os.Stat(agentSock); err == nil {
			client := &http.Client{
				Timeout: 60 * time.Second,
				Transport: &http.Transport{
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", agentSock)
					},
				},
			}
			return client, "http://localhost/mcp", wrapToken
		}
	}

	endpoint := strings.TrimSpace(explicitEndpoint)
	if endpoint == "" {
		if gwURL := strings.TrimSpace(os.Getenv("AGENTMESH_GATEWAY_URL")); gwURL != "" {
			endpoint = strings.TrimRight(gwURL, "/") + "/mcp"
		} else {
			endpoint = "http://127.0.0.1:8080/mcp"
		}
	}

	token := wrapToken
	if token == "" {
		token = strings.TrimSpace(os.Getenv("AGENTMESH_API_TOKEN"))
	}
	if token == "" && dataDir != "" {
		if raw, err := os.ReadFile(filepath.Join(dataDir, daemonTokenFile)); err == nil { // #nosec G304 -- dataDir/api-token
			token = strings.TrimSpace(string(raw))
		}
	}
	return &http.Client{Timeout: 60 * time.Second}, endpoint, token
}
