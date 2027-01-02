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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/node"
	"github.com/google/agentmesh/internal/service"
	"github.com/google/agentmesh/internal/skill"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

var (
	gatewayFlag            bool
	gatewayModeFlag        string
	operatorSocketPathFlag string
)

func resolveOperatorSocketPath(cmd *cobra.Command) string {
	if cmd != nil && cmd.Flags().Changed("operator-socket-path") {
		return operatorSocketPathFlag
	}
	if operatorSocketPathFlag != "" {
		return operatorSocketPathFlag
	}
	return node.DefaultOperatorSocketPath(resolveDataDir())
}

func operatorHTTPClient(sockPath string, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func operatorSocketAlive(sockPath string) bool {
	if sockPath == "" {
		return false
	}
	client := operatorHTTPClient(sockPath, 300*time.Millisecond)
	resp, err := client.Get("http://localhost/healthz")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func operatorProtoJSON(ctx context.Context, sockPath, method, path string, reqMsg, respMsg proto.Message, timeout time.Duration) error {
	var body io.Reader
	if reqMsg != nil {
		b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(reqMsg)
		if err != nil {
			return fmt.Errorf("encoding request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, body)
	if err != nil {
		return err
	}
	if reqMsg != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := operatorHTTPClient(sockPath, timeout).Do(req)
	if err != nil {
		return fmt.Errorf("connecting to gateway operator socket %s: %w (is agentmesh-node running? try 'agentmesh-node run --gateway --daemonize')", sockPath, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("reading response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("%s", msg)
	}
	if respMsg != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(raw, respMsg); err != nil {
			return fmt.Errorf("decoding response: %w", err)
		}
	}
	return nil
}

func ensureGatewayDaemonRunning(dataDir, opSock string) error {
	if operatorSocketAlive(opSock) {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locating agentmesh-node binary: %w", err)
	}
	args := []string{"run", "--gateway", "--daemonize", "--data-dir", dataDir}
	if opSock != "" {
		args = append(args, "--operator-socket-path", opSock)
	}
	if configFile != "" && configFile != node.DefaultConfigFile {
		args = append(args, "--config", configFile)
	}
	cmd := exec.Command(exe, args...) // #nosec G204 -- re-executes this same binary
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("auto-starting local gateway daemon failed: %w\n%s", err, strings.TrimSpace(out.String()))
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if operatorSocketAlive(opSock) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("gateway daemon started but operator socket %s did not become ready", opSock)
}

func gatewayBaseURLFromStatus(st *api.GatewayStatusResponse) (string, error) {
	if st != nil && st.GetUiUrl() != "" {
		if u, err := url.Parse(st.GetUiUrl()); err == nil && u.Host != "" {
			scheme := u.Scheme
			if scheme != "http" && scheme != "https" {
				scheme = "http"
			}
			return scheme + "://" + u.Host, nil
		}
	}
	return "", errors.New("gateway TCP listener is disabled; start agentmesh-node with --bind-addr to use wrap")
}

func sessionProtoJSON(ctx context.Context, gwURL, sessToken, path string, respMsg proto.Message, timeout time.Duration) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(gwURL, "/")+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+sessToken)
	client := &http.Client{
		Timeout:   timeout,
		Transport: fipsmode.HTTPTransport(nil),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if respMsg != nil && len(bytes.TrimSpace(raw)) > 0 {
		return (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(raw, respMsg)
	}
	return nil
}

// newModeCmd switches or inspects the active trust-zone routing mode.
func newModeCmd() *cobra.Command {
	var sessionID string
	var preferFlag string
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "mode [mesh|public|both|offline]",
		Short: "Show or switch the gateway trust-zone mode (mesh, public, both, offline)",
		Long: "Show current gateway status or switch between trust-zone modes.\n" +
			"Aliases: private/enterprise/work -> mesh, personal/cloud -> public, hybrid -> both, local/airgap/on-device -> offline.",
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			opSock := resolveOperatorSocketPath(cmd)
			var st api.GatewayStatusResponse
			if len(args) == 0 && preferFlag == "" {
				if err := operatorProtoJSON(cmd.Context(), opSock, http.MethodGet, "/gateway/status", nil, &st, 5*time.Second); err != nil {
					return err
				}
				return printGatewayStatus(cmd.OutOrStdout(), &st, jsonOut)
			}

			req := &api.SetGatewayRouteRequest{SessionId: sessionID}
			if len(args) == 1 {
				m, err := api.ParseGatewayMode(args[0])
				if err != nil {
					return err
				}
				req.Mode = m
			}
			if preferFlag != "" {
				pref, err := api.ParseRoutePreference(preferFlag)
				if err != nil {
					return err
				}
				req.Preference = pref
			}
			if err := operatorProtoJSON(cmd.Context(), opSock, http.MethodPost, "/gateway/route", req, &st, 5*time.Second); err != nil {
				return err
			}
			return printGatewayStatus(cmd.OutOrStdout(), &st, jsonOut)
		},
	}
	cmd.Flags().StringVar(&sessionID, "session", "", "Update only a specific wrap session ID")
	cmd.Flags().StringVar(&preferFlag, "prefer", "", "In 'both' mode, prefer 'mesh' or 'public' providers")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output raw protojson")
	return cmd
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) printf(format string, args ...any) {
	if e.err != nil {
		return
	}
	_, e.err = fmt.Fprintf(e.w, format, args...)
}

func (e *errWriter) println(args ...any) {
	if e.err != nil {
		return
	}
	_, e.err = fmt.Fprintln(e.w, args...)
}

func printGatewayStatus(w io.Writer, st *api.GatewayStatusResponse, jsonOut bool) error {
	if jsonOut {
		b, err := protojson.MarshalOptions{UseProtoNames: true, Multiline: true, Indent: "  "}.Marshal(st)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(b))
		return err
	}
	modeLabel := strings.ToUpper(api.GatewayModeString(st.GetMode()))
	lockTag := ""
	if st.GetOrgLocked() {
		lockTag = " (ORG LOCKED)"
	}
	meshState := "detached"
	if st.GetMeshAttached() {
		if st.GetMeshConnected() {
			meshState = fmt.Sprintf("connected (%d models)", st.GetMeshModelCount())
		} else {
			meshState = "attached (reconnecting)"
		}
	}
	ew := &errWriter{w: w}
	if st.GetMode() == api.GatewayMode_GATEWAY_MODE_BOTH {
		ew.printf("Mode:       %s (%s)%s\n", modeLabel, api.RoutePreferenceString(st.GetPreference()), lockTag)
	} else {
		ew.printf("Mode:       %s%s\n", modeLabel, lockTag)
	}
	ew.printf("Mesh:       %s\n", meshState)
	if st.GetActiveProvider() != "" {
		pin := st.GetActiveProvider()
		if st.GetActiveModel() != "" {
			pin += ":" + st.GetActiveModel()
		}
		ew.printf("Pinned:     %s\n", pin)
	}
	if st.GetLastServedBackend() != "" {
		ew.printf("Last call:  %s/%s\n", st.GetLastServedBackend(), st.GetLastServedModel())
	}
	if st.GetUiUrl() != "" {
		ew.printf("Dashboard:  agentmesh-node ui  (%s)\n", st.GetUiUrl())
	}
	if len(st.GetProviders()) > 0 {
		ew.println("\nProviders:")
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		tew := &errWriter{w: tw}
		tew.println("  NAME\tZONE\tPROTOCOL\tSTATUS\tMODELS")
		for _, p := range st.GetProviders() {
			status := "ready"
			if !api.ModeAllowsTrustZone(st.GetMode(), p.GetTrustZone()) {
				status = "blocked (mode)"
			} else if !p.GetHealthy() {
				status = "unconfigured"
			}
			models := strings.Join(p.GetModels(), ",")
			if len(models) > 48 {
				models = models[:45] + "..."
			}
			tew.printf("  %s\t%s\t%s\t%s\t%s\n", p.GetName(), p.GetTrustZone(), p.GetProtocol(), status, models)
		}
		if err := tw.Flush(); err != nil && ew.err == nil {
			ew.err = err
		}
		if tew.err != nil && ew.err == nil {
			ew.err = tew.err
		}
	}
	if len(st.GetSessions()) > 0 {
		ew.printf("\nActive wrap sessions (%d):\n", len(st.GetSessions()))
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		tew := &errWriter{w: tw}
		tew.println("  SESSION\tCLIENT\tMODE\tPIN\tWORKSPACE")
		for _, s := range st.GetSessions() {
			pin := "-"
			if s.GetPinnedProvider() != "" {
				pin = s.GetPinnedProvider()
				if s.GetPinnedModel() != "" {
					pin += ":" + s.GetPinnedModel()
				}
			}
			tew.printf("  %s\t%s\t%s\t%s\t%s\n", s.GetSessionId(), s.GetClient(), api.GatewayModeString(s.GetMode()), pin, s.GetCwd())
		}
		if err := tw.Flush(); err != nil && ew.err == nil {
			ew.err = err
		}
		if tew.err != nil && ew.err == nil {
			ew.err = tew.err
		}
	}
	return ew.err
}

// newUseCmd pins or clears the active inference provider/model override.
func newUseCmd() *cobra.Command {
	var sessionID string
	var clearFlag bool
	var jsonOut bool

	cmd := &cobra.Command{
		Use:          "use <provider>[:<model>] | auto",
		Short:        "Pin an active inference provider/model or reset to auto",
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			opSock := resolveOperatorSocketPath(cmd)
			req := &api.SetGatewayRouteRequest{SessionId: sessionID}
			if clearFlag || (len(args) == 1 && strings.EqualFold(strings.TrimSpace(args[0]), "auto")) {
				req.ClearOverride = true
			} else if len(args) == 1 {
				prov, model := splitProviderModel(args[0])
				if prov == "" {
					return fmt.Errorf("invalid target %q (expected <provider>[:<model>] or auto)", args[0])
				}
				req.ActiveProvider = prov
				req.ActiveModel = model
			} else {
				return errors.New("specify <provider>[:<model>], 'auto', or --clear")
			}

			var st api.GatewayStatusResponse
			if err := operatorProtoJSON(cmd.Context(), opSock, http.MethodPost, "/gateway/route", req, &st, 5*time.Second); err != nil {
				return err
			}
			return printGatewayStatus(cmd.OutOrStdout(), &st, jsonOut)
		},
	}
	cmd.Flags().StringVar(&sessionID, "session", "", "Update only a specific wrap session ID")
	cmd.Flags().BoolVar(&clearFlag, "clear", false, "Clear any pinned provider override")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output raw protojson")
	return cmd
}

func splitProviderModel(spec string) (string, string) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", ""
	}
	if p, m, ok := strings.Cut(spec, ":"); ok {
		return strings.TrimSpace(p), strings.TrimSpace(m)
	}
	if p, m, ok := strings.Cut(spec, "/"); ok {
		return strings.TrimSpace(p), strings.TrimSpace(m)
	}
	return spec, ""
}

// newUsageCmd renders local token, latency, public spend, and mesh avoided-spend telemetry.
func newUsageCmd() *cobra.Command {
	var sinceFlag string
	var dailyFlag bool
	var blocksFlag bool
	var groupByFlag string
	var zoneFlag string
	var sessionFlag string
	var jsonOut bool
	var resetFlag bool

	cmd := &cobra.Command{
		Use:          "usage",
		Short:        "Show token usage, public spend, and private/on-device avoided spend",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			opSock := resolveOperatorSocketPath(cmd)
			if resetFlag {
				if err := operatorProtoJSON(cmd.Context(), opSock, http.MethodPost, "/gateway/usage/reset", nil, nil, 5*time.Second); err != nil {
					return err
				}
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "Usage history cleared.")
				return err
			}
			groupBy := groupByFlag
			if dailyFlag {
				groupBy = "daily"
				if !cmd.Flags().Changed("since") {
					sinceFlag = "720h" // 30 days
				}
			} else if blocksFlag {
				groupBy = "blocks"
				if !cmd.Flags().Changed("since") {
					sinceFlag = "24h"
				}
			}
			if groupBy == "" {
				groupBy = "provider"
			}

			q := url.Values{}
			if sinceFlag != "" {
				q.Set("since", sinceFlag)
			}
			q.Set("group_by", groupBy)
			if zoneFlag != "" {
				q.Set("zone", api.NormalizeTrustZone(zoneFlag))
			}
			if sessionFlag != "" {
				q.Set("session", sessionFlag)
			}

			var stats api.GatewayStatsResponse
			if err := operatorProtoJSON(cmd.Context(), opSock, http.MethodGet, "/gateway/stats?"+q.Encode(), nil, &stats, 5*time.Second); err != nil {
				return err
			}
			return printUsageStats(cmd.OutOrStdout(), &stats, jsonOut)
		},
	}
	cmd.Flags().StringVar(&sinceFlag, "since", "24h", "Lookback window (e.g. 1h, 5h, 24h, 168h)")
	cmd.Flags().BoolVar(&dailyFlag, "daily", false, "Group usage by calendar day (last 30 days)")
	cmd.Flags().BoolVar(&blocksFlag, "blocks", false, "Group usage into 5-hour billing blocks")
	cmd.Flags().StringVar(&groupByFlag, "by", "provider", "Group by: provider, model, client, session, zone, daily, blocks")
	cmd.Flags().StringVar(&zoneFlag, "zone", "", "Filter by trust zone: private, public, on-device")
	cmd.Flags().StringVar(&sessionFlag, "session", "", "Filter by wrap session ID")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output raw protojson")
	cmd.Flags().BoolVar(&resetFlag, "reset", false, "Clear stored local usage history")
	return cmd
}

func printUsageStats(w io.Writer, stats *api.GatewayStatsResponse, jsonOut bool) error {
	if jsonOut {
		b, err := protojson.MarshalOptions{UseProtoNames: true, Multiline: true, Indent: "  "}.Marshal(stats)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(b))
		return err
	}
	ew := &errWriter{w: w}
	tot := stats.GetTotals()
	ew.printf("Summary (%s):  %d reqs  |  %s in / %s out (%s cache)  |  Public: $%.4f  |  Avoided: ~$%.4f",
		stats.GetGroupBy(),
		tot.GetRequests(),
		formatTokenCount(tot.GetInputTokens()),
		formatTokenCount(tot.GetOutputTokens()),
		formatTokenCount(tot.GetCacheReadTokens()),
		tot.GetEstimatedCostUsd(),
		tot.GetEstimatedSavedUsd(),
	)
	if tot.GetBlocked() > 0 {
		ew.printf("  |  Blocked: %d", tot.GetBlocked())
	}
	ew.println()

	if len(stats.GetBuckets()) == 0 {
		ew.println("  (no requests recorded in this window)")
		return ew.err
	}
	ew.println()
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	tew := &errWriter{w: tw}
	tew.println("KEY\tZONE\tREQS\tIN\tOUT\tCACHE\tSPEND\tSAVED\tTTFT")
	for _, b := range stats.GetBuckets() {
		zone := b.GetTrustZone()
		if zone == "" {
			zone = "-"
		}
		tew.printf("%s\t%s\t%d\t%s\t%s\t%s\t$%.4f\t~$%.4f\t%.0fms\n",
			b.GetKey(),
			zone,
			b.GetRequests(),
			formatTokenCount(b.GetInputTokens()),
			formatTokenCount(b.GetOutputTokens()),
			formatTokenCount(b.GetCacheReadTokens()),
			b.GetEstimatedCostUsd(),
			b.GetEstimatedSavedUsd(),
			b.GetAvgTtftMs(),
		)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if tew.err != nil {
		return tew.err
	}
	return ew.err
}

func formatTokenCount(n int64) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.2fM", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1_000)
	default:
		return fmt.Sprintf("%d", n)
	}
}

// newStatuslineCmd renders an ultra-fast status line for Claude Code or shell prompts.
func newStatuslineCmd() *cobra.Command {
	var claudeMode bool
	var promptMode bool
	var sessionID string

	cmd := &cobra.Command{
		Use:          "statusline",
		Short:        "Print a fast compact status line for Claude Code or shell prompts",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			opSock := resolveOperatorSocketPath(cmd)
			ctx, cancel := context.WithTimeout(cmd.Context(), 250*time.Millisecond)
			defer cancel()

			var ctxPct int
			if claudeMode {
				ctxPct = readClaudeStatuslineContextPct(os.Stdin)
			}

			var st api.GatewayStatusResponse
			var stats api.GatewayStatsResponse
			gwURL := strings.TrimSpace(os.Getenv("AGENTMESH_GATEWAY_URL"))
			sessTok := strings.TrimSpace(os.Getenv("AGENTMESH_SESSION_TOKEN"))
			useSessionEndpoint := gwURL != "" && sessTok != "" && sessionID == ""

			if useSessionEndpoint {
				if err := sessionProtoJSON(ctx, gwURL, sessTok, "/gateway/session-status", &st, 200*time.Millisecond); err != nil {
					// Graceful empty output so Claude Code never displays noisy errors.
					return nil
				}
			} else {
				if err := operatorProtoJSON(ctx, opSock, http.MethodGet, "/gateway/status", nil, &st, 200*time.Millisecond); err != nil {
					// Graceful empty output so shell prompts / Claude Code never display noisy errors.
					return nil
				}
			}

			mode := st.GetMode()
			if sessionID == "" {
				sessionID = os.Getenv("AGENTMESH_SESSION_ID")
			}
			if !useSessionEndpoint && sessionID != "" {
				for _, s := range st.GetSessions() {
					if s.GetSessionId() == sessionID {
						mode = s.GetMode()
						break
					}
				}
			}

			badge := modeBadge(mode)
			if promptMode {
				_, err := fmt.Fprint(cmd.OutOrStdout(), badge)
				return err
			}

			if useSessionEndpoint {
				_ = sessionProtoJSON(ctx, gwURL, sessTok, "/gateway/session-stats?since=5h&group_by=zone", &stats, 200*time.Millisecond)
			} else {
				_ = operatorProtoJSON(ctx, opSock, http.MethodGet, "/gateway/stats?since=5h&group_by=zone", nil, &stats, 200*time.Millisecond)
			}
			line := formatStatuslineText(badge, &st, &stats, ctxPct)
			_, err := fmt.Fprintln(cmd.OutOrStdout(), line)
			return err
		},
	}
	cmd.Flags().BoolVar(&claudeMode, "claude", false, "Read Claude Code statusLine JSON from stdin")
	cmd.Flags().BoolVar(&promptMode, "prompt", false, "Print only the compact trust-zone badge for shell PS1")
	cmd.Flags().StringVar(&sessionID, "session", "", "Show status for a specific wrap session ID")
	return cmd
}

func modeBadge(m api.GatewayMode) string {
	switch m {
	case api.GatewayMode_GATEWAY_MODE_MESH:
		return "[MESH]"
	case api.GatewayMode_GATEWAY_MODE_PUBLIC:
		return "[PUB]"
	case api.GatewayMode_GATEWAY_MODE_BOTH:
		return "[BOTH]"
	case api.GatewayMode_GATEWAY_MODE_OFFLINE:
		return "[OFF]"
	default:
		return "[GW]"
	}
}

func formatStatuslineText(badge string, st *api.GatewayStatusResponse, stats *api.GatewayStatsResponse, ctxPct int) string {
	backend := st.GetLastServedBackend()
	if backend == "" {
		if st.GetActiveProvider() != "" {
			backend = st.GetActiveProvider()
		} else {
			backend = "auto"
		}
	}
	if st.GetLastServedModel() != "" {
		backend += "/" + st.GetLastServedModel()
	} else if st.GetActiveModel() != "" {
		backend += "/" + st.GetActiveModel()
	}

	tot := stats.GetTotals()
	pubCost := tot.GetEstimatedCostUsd()
	saved := tot.GetEstimatedSavedUsd()
	var meshTok int64
	if byZone := stats.GetByTrustZone(); byZone != nil {
		if priv, ok := byZone[api.TrustZonePrivate]; ok {
			meshTok += priv.GetInputTokens() + priv.GetOutputTokens()
		}
		if dev, ok := byZone[api.TrustZoneOnDevice]; ok {
			meshTok += dev.GetInputTokens() + dev.GetOutputTokens()
		}
	}

	parts := []string{badge + " " + backend}
	if meshTok > 0 || saved > 0 {
		parts = append(parts, fmt.Sprintf("5h $%.2f pub · %s mesh (~$%.2f saved)", pubCost, formatTokenCount(meshTok), saved))
	} else {
		parts = append(parts, fmt.Sprintf("5h $%.2f pub", pubCost))
	}
	if ctxPct > 0 {
		parts = append(parts, fmt.Sprintf("ctx %d%%", ctxPct))
	}
	return strings.Join(parts, " | ")
}

func readClaudeStatuslineContextPct(r io.Reader) int {
	if isInteractiveTerminal() {
		return 0
	}
	data, err := io.ReadAll(io.LimitReader(r, 64*1024))
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		return 0
	}
	var payload struct {
		ContextWindow struct {
			UsedPercentage float64 `json:"used_percentage"`
		} `json:"context_window"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return 0
	}
	return int(payload.ContextWindow.UsedPercentage)
}

// newUICmd mints a scoped operator UI session over operator.sock and opens /ui.
func newUICmd() *cobra.Command {
	var noOpen bool
	cmd := &cobra.Command{
		Use:          "ui",
		Short:        "Open the local Agent Mesh Gateway dashboard in your browser",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			opSock := resolveOperatorSocketPath(cmd)
			var resp api.GatewayUISessionResponse
			if err := operatorProtoJSON(cmd.Context(), opSock, http.MethodPost, "/gateway/ui-session", nil, &resp, 5*time.Second); err != nil {
				return err
			}
			if resp.GetUrl() == "" {
				return errors.New("gateway TCP listener is disabled; start agentmesh-node with --bind-addr to use /ui")
			}
			if noOpen {
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "Dashboard URL (single-use, expires in 60s): %s\n", resp.GetUrl())
				return err
			}
			baseUI := resp.GetUrl()
			if u, err := url.Parse(baseUI); err == nil {
				u.RawQuery = ""
				baseUI = u.String()
			}
			if err := openBrowserURL(resp.GetUrl()); err != nil {
				return fmt.Errorf("launching browser for %s: %w (re-run with --no-open to print the one-time URL)", baseUI, err)
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "Opened Agent Mesh Gateway dashboard: %s\n", baseUI)
			return err
		},
	}
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "Print the single-use authenticated dashboard URL to stdout without launching a browser (risk: prints one-time login code to terminal)")
	return cmd
}

func validateLocalDashboardURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty dashboard URL")
	}
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if b <= 0x20 || b == 0x7f || b == '"' || b == '\'' || b == ',' {
			return "", errors.New("dashboard URL contains invalid character")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("dashboard URL must be an http:// or https:// URL")
	}
	if u.User != nil {
		return "", errors.New("dashboard URL must not contain inline credentials")
	}
	if !api.IsLoopbackURL(trimmed) {
		return "", fmt.Errorf("dashboard URL host %q must be loopback", u.Hostname())
	}
	return trimmed, nil
}

func openBrowserURL(target string) error {
	cleanURL, err := validateLocalDashboardURL(target)
	if err != nil {
		return err
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", cleanURL) // #nosec G204 -- validated loopback UI URL
	case "linux":
		cmd = exec.Command("xdg-open", cleanURL) // #nosec G204 -- validated loopback UI URL
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", cleanURL) // #nosec G204 -- validated loopback UI URL
	default:
		return nil
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// newDetachCmd detaches the live mesh session without stopping the local gateway.
func newDetachCmd() *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:          "detach",
		Short:        "Detach the running gateway from the Agent Mesh (keeps local/public routing running)",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			opSock := resolveOperatorSocketPath(cmd)
			var st api.GatewayStatusResponse
			if err := operatorProtoJSON(cmd.Context(), opSock, http.MethodPost, "/gateway/mesh/detach", nil, &st, 10*time.Second); err != nil {
				return err
			}
			return printGatewayStatus(cmd.OutOrStdout(), &st, jsonOut)
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output raw protojson")
	return cmd
}

// newInitCmd runs zero-config local setup: detects CLIs/keys/Ollama, installs
// skills, configures Claude Code statusLine, and starts the gateway daemon.
func newInitCmd() *cobra.Command {
	var noDaemon bool
	var installService bool
	var noClaudeSettings bool
	var noSkills bool

	cmd := &cobra.Command{
		Use:          "init",
		Short:        "Zero-config setup for local Agent Mesh Gateway, skills, and coding agents",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			ew := &errWriter{w: cmd.OutOrStdout()}
			home, _ := os.UserHomeDir()
			dataDir := resolveDataDir()

			ew.println("Agent Mesh Gateway Setup")
			ew.println("------------------------")

			// 1. Detect installed coding agent CLIs.
			var foundCLIs []string
			for _, bin := range []string{"agy", "gemini", "claude", "codex"} {
				if _, err := exec.LookPath(bin); err == nil {
					foundCLIs = append(foundCLIs, bin)
				}
			}
			if len(foundCLIs) > 0 {
				ew.printf("Detected CLIs:        %s\n", strings.Join(foundCLIs, ", "))
			} else {
				ew.println("Detected CLIs:        none on PATH (agy, gemini, claude, codex)")
			}

			// 2. Detect available provider env keys by presence only (never echo values!).
			var foundKeys []string
			for _, kv := range [][2]string{
				{"Anthropic", "ANTHROPIC_API_KEY"},
				{"OpenAI", "OPENAI_API_KEY"},
				{"Gemini", "GEMINI_API_KEY"},
				{"Google", "GOOGLE_API_KEY"},
			} {
				if strings.TrimSpace(os.Getenv(kv[1])) != "" {
					foundKeys = append(foundKeys, fmt.Sprintf("%s (%s)", kv[0], kv[1]))
				}
			}
			if probeLocalOllama() {
				foundKeys = append(foundKeys, "Ollama (127.0.0.1:11434)")
			}
			if len(foundKeys) > 0 {
				ew.printf("Detected Providers:   %s\n", strings.Join(foundKeys, ", "))
			} else {
				ew.println("Detected Providers:   none yet (export OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY, start Ollama, or join a mesh)")
			}

			// 3. Install embedded agent skill into Claude, Antigravity, Gemini CLI, and Codex directories.
			if !noSkills && home != "" {
				installed := 0
				for _, t := range skill.UserTargets(home) {
					if _, err := skill.Install(t); err != nil {
						ew.printf("Agent Skill warning (%s): %v\n", displayPath(home, t.Path()), err)
					} else {
						installed++
					}
				}
				ew.printf("Agent Skills:         installed/current across %d agent directories\n", installed)
			}

			// 4. Configure Claude Code statusLine cleanly (preserving existing keys).
			if !noClaudeSettings && home != "" {
				settingsPath := filepath.Join(home, ".claude", "settings.json")
				updated, err := ensureClaudeStatusLine(settingsPath)
				if err != nil {
					ew.printf("Claude statusLine:    skipped (%v)\n", err)
				} else if updated {
					ew.printf("Claude statusLine:    configured in %s\n", displayPath(home, settingsPath))
				}
			}

			// 5. Start local gateway daemon (or install persistent OS service with --service).
			if installService {
				svcCfg, cfgErr := buildServiceConfig(service.DefaultBindAddr, "")
				if cfgErr != nil {
					ew.printf("OS Service:           failed (%v)\n", cfgErr)
				} else if st, svcErr := service.NewManager().Install(cmd.Context(), svcCfg); svcErr != nil {
					ew.printf("OS Service:           failed (%v)\n", svcErr)
				} else {
					ew.printf("OS Service:           installed & running (%s: %s)\n", st.Manager, st.UnitPath)
				}
			} else if !noDaemon {
				opSock := resolveOperatorSocketPath(cmd)
				if err := ensureGatewayDaemonRunning(dataDir, opSock); err != nil {
					ew.printf("Gateway Daemon:       not started (%v)\n", err)
				} else {
					ew.printf("Gateway Daemon:       running (%s)\n", opSock)
				}
			}

			ew.println("\nNext steps:")
			ew.println("  agentmesh-node wrap -- agy              # Launch Google Antigravity through the gateway")
			ew.println("  agentmesh-node wrap -- claude           # Launch Claude Code through the gateway")
			ew.println("  agentmesh-node wrap -- codex            # Launch Codex CLI through the gateway")
			ew.println("  agentmesh-node mode public|mesh         # Switch trust-zone routing mode")
			ew.println("  agentmesh-node usage                    # View tokens, spend, and avoided spend")
			ew.println("  agentmesh-node ui                       # Open local dashboard")
			ew.println("  agentmesh-node service install          # Keep the gateway running at login (launchd/systemd/Windows)")
			ew.println("  agentmesh-tray                          # Launch menu bar / system tray switcher")
			ew.println("  agentmesh-node join <control-plane-url> # Hot-attach to a private Agent Mesh")
			ew.println("  eval \"$(agentmesh-node shell-init)\"     # Optional: auto-wrap agy/gemini/claude/codex")
			return ew.err
		},
	}
	cmd.Flags().BoolVar(&noDaemon, "no-daemon", false, "Do not start the background gateway daemon")
	cmd.Flags().BoolVar(&installService, "service", false, "Install and start agentmesh-node as a persistent user-level OS service (launchd/systemd/Windows)")
	cmd.Flags().BoolVar(&noClaudeSettings, "no-claude-settings", false, "Do not update ~/.claude/settings.json statusLine")
	cmd.Flags().BoolVar(&noSkills, "no-skills", false, "Do not install agent skills")
	return cmd
}

func probeLocalOllama() bool {
	client := &http.Client{Timeout: 350 * time.Millisecond}
	resp, err := client.Get("http://127.0.0.1:11434/api/tags")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// ensureClaudeStatusLine merges statusLine into ~/.claude/settings.json without
// clobbering any existing settings or overwriting a user-customized statusLine.
func ensureClaudeStatusLine(settingsPath string) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0700); err != nil {
		return false, err
	}
	doc := map[string]any{}
	existing, err := os.ReadFile(settingsPath) // #nosec G304 -- user's Claude settings path
	if err != nil {
		if !os.IsNotExist(err) {
			return false, fmt.Errorf("reading %s: %w", settingsPath, err)
		}
	} else if len(bytes.TrimSpace(existing)) > 0 {
		if err := json.Unmarshal(existing, &doc); err != nil {
			return false, fmt.Errorf("parsing %s: %w", settingsPath, err)
		}
	}
	if _, already := doc["statusLine"]; already {
		return false, nil
	}
	doc["statusLine"] = map[string]any{
		"type":    "command",
		"command": "agentmesh-node statusline --claude",
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return false, err
	}
	b = append(b, '\n')
	if err := os.WriteFile(settingsPath, b, 0600); err != nil {
		return false, err
	}
	return true, nil
}

// newShellInitCmd prints shell wrapper functions for transparent agent wrapping.
func newShellInitCmd() *cobra.Command {
	var aliasFlag bool
	cmd := &cobra.Command{
		Use:          "shell-init",
		Short:        "Print bash/zsh wrapper functions for agy, gemini, claude, and codex",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			ew := &errWriter{w: cmd.OutOrStdout()}
			ew.println("# Agent Mesh Gateway shell wrappers — eval \"$(agentmesh-node shell-init)\"")
			for _, bin := range []string{"agy", "gemini", "claude", "codex"} {
				ew.printf("%s() { agentmesh-node wrap -- command %s \"$@\"; }\n", bin, bin)
			}
			if aliasFlag {
				ew.println("alias am='agentmesh-node'")
			}
			return ew.err
		},
	}
	cmd.Flags().BoolVar(&aliasFlag, "alias", true, "Also define the short 'am' alias for agentmesh-node")
	return cmd
}
