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
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/spf13/cobra"
)

// newWrapCmd wraps a coding agent or arbitrary CLI process with ephemeral
// capability-scoped gateway credentials, workspace trust-zone enforcement,
// crash-proof session revocation, a 1-line launch banner, and an exit receipt.
func newWrapCmd() *cobra.Command {
	var modeFlag string
	var meshShort, pubShort, bothShort, offShort bool
	var providerFlag string
	var proxyAllFlag bool
	var oauthPassthrough bool
	var forceFlag bool
	var noBannerFlag bool

	cmd := &cobra.Command{
		Use:   "wrap [flags] -- <command> [args...]",
		Short: "Launch a coding agent (agy, gemini, claude, codex, ...) routed through the gateway",
		Long: "Launch a coding agent with ephemeral capability-scoped gateway tokens.\n" +
			"Examples:\n" +
			"  agentmesh-node wrap -- agy\n" +
			"  agentmesh-node wrap -m -- agy\n" +
			"  agentmesh-node wrap -p --provider gemini:gemini-2.5-flash -- claude\n" +
			"  agentmesh-node wrap --proxy-all -- codex",
		Args:         cobra.MinimumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Skip leading shell builtin "command" when called from shell-init wrappers.
			if len(args) >= 2 && args[0] == "command" {
				args = args[1:]
			}

			requestedMode, err := resolveWrapModeFlags(modeFlag, meshShort, pubShort, bothShort, offShort)
			if err != nil {
				return err
			}

			pinnedProv, pinnedModel := splitProviderModel(providerFlag)
			dataDir := resolveDataDir()
			opSock := resolveOperatorSocketPath(cmd)

			if err := ensureGatewayDaemonRunning(dataDir, opSock); err != nil {
				return err
			}

			var st api.GatewayStatusResponse
			if err := operatorProtoJSON(cmd.Context(), opSock, http.MethodGet, "/gateway/status", nil, &st, 5*time.Second); err != nil {
				return err
			}

			cwd, _ := os.Getwd()
			clientName := detectClientName(args[0])

			var sess api.CreateWrapSessionResponse
			if err := operatorProtoJSON(cmd.Context(), opSock, http.MethodPost, "/gateway/sessions", &api.CreateWrapSessionRequest{
				Client:              clientName,
				Cwd:                 cwd,
				Mode:                requestedMode,
				PinnedProvider:      pinnedProv,
				PinnedModel:         pinnedModel,
				EnableProxy:         proxyAllFlag,
				AllowPublicOverride: forceFlag,
			}, &sess, 5*time.Second); err != nil {
				return err
			}

			revokeSession := func() {
				_ = operatorProtoJSON(context.Background(), opSock, http.MethodDelete, "/gateway/sessions/"+sess.GetSessionId(), nil, nil, 2*time.Second)
			}

			if oauthPassthrough && (sess.GetEffectiveMode() == api.GatewayMode_GATEWAY_MODE_MESH || sess.GetEffectiveMode() == api.GatewayMode_GATEWAY_MODE_OFFLINE) {
				revokeSession()
				return fmt.Errorf("--oauth-passthrough is only permitted in public or both mode (effective mode is %s)",
					api.GatewayModeString(sess.GetEffectiveMode()))
			}

			// Arm crash-proof revocation stream BEFORE spawning child process.
			holdCtx, holdCancel := context.WithCancel(context.Background())
			holdReady := make(chan error, 1)
			go holdWrapSession(holdCtx, opSock, sess.GetSessionId(), holdReady)
			if err := <-holdReady; err != nil {
				holdCancel()
				revokeSession()
				return fmt.Errorf("arming session control pipe: %w", err)
			}
			var cleanupOnce sync.Once
			cleanup := func() {
				cleanupOnce.Do(func() {
					holdCancel()
					revokeSession()
				})
			}
			defer cleanup()

			gwURL := gatewayBaseURLFromStatus(&st)

			if !noBannerFlag {
				useColor := os.Getenv("NO_COLOR") == "" && isInteractiveTerminal()
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), formatLaunchBanner(
					useColor,
					sess.GetEffectiveMode(),
					clientName,
					cwd,
					pinnedProv,
					pinnedModel,
					proxyAllFlag,
					&st,
				))
			}

			child := exec.Command(args[0], args[1:]...) // #nosec G204 -- user-specified command to wrap
			child.Stdin = os.Stdin
			child.Stdout = os.Stdout
			child.Stderr = os.Stderr
			child.Env = buildWrapEnv(os.Environ(), clientName, gwURL, sess.GetSessionId(), sess.GetLlmToken(), sess.GetProxyToken(), oauthPassthrough)

			start := time.Now()
			if err := child.Start(); err != nil {
				return fmt.Errorf("starting %s: %w", args[0], err)
			}

			// Register child PID so operator.sock blocks the wrapped agent and all its
			// descendants (e.g. Bash tool), while this wrapper process stays authorized
			// to read exit stats and revoke the session cleanly. Fail closed if PID
			// binding fails.
			if err := operatorProtoJSON(context.Background(), opSock, http.MethodPost,
				"/gateway/sessions/"+sess.GetSessionId()+"/pid",
				&api.BindWrapSessionPIDRequest{Pid: int32(child.Process.Pid)},
				nil, 2*time.Second); err != nil {
				_ = child.Process.Kill()
				_ = child.Wait()
				return fmt.Errorf("binding wrapped child PID %d to operator guard: %w", child.Process.Pid, err)
			}

			// Forward interrupts cleanly to the wrapped child.
			sigCh := make(chan os.Signal, 2)
			signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
			doneCh := make(chan struct{})
			go func() {
				for {
					select {
					case sig := <-sigCh:
						if child.Process != nil {
							_ = child.Process.Signal(sig)
						}
					case <-doneCh:
						return
					}
				}
			}()

			waitErr := child.Wait()
			close(doneCh)
			signal.Stop(sigCh)

			if !noBannerFlag {
				var stats api.GatewayStatsResponse
				if err := operatorProtoJSON(context.Background(), opSock, http.MethodGet,
					"/gateway/stats?since=24h&session="+sess.GetSessionId(), nil, &stats, 2*time.Second); err == nil {
					if receipt := formatExitReceipt(sess.GetSessionId(), &stats, time.Since(start)); receipt != "" {
						_, _ = fmt.Fprintln(cmd.ErrOrStderr(), receipt)
					}
				}
			}

			if waitErr != nil {
				var exitErr *exec.ExitError
				if errors.As(waitErr, &exitErr) {
					cleanup()
					os.Exit(exitErr.ExitCode())
				}
				return waitErr
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&modeFlag, "mode", "", "Session trust-zone mode: mesh, public, both, offline")
	cmd.Flags().BoolVarP(&meshShort, "mesh", "m", false, "Shorthand for --mode mesh")
	cmd.Flags().BoolVarP(&pubShort, "public", "p", false, "Shorthand for --mode public")
	cmd.Flags().BoolVarP(&bothShort, "both", "b", false, "Shorthand for --mode both")
	cmd.Flags().BoolVarP(&offShort, "offline", "o", false, "Shorthand for --mode offline")
	cmd.Flags().StringVar(&providerFlag, "provider", "", "Pin provider[:model] for this session")
	cmd.Flags().BoolVar(&proxyAllFlag, "proxy-all", false, "Also route HTTP_PROXY/HTTPS_PROXY traffic through the gateway")
	cmd.Flags().BoolVar(&oauthPassthrough, "oauth-passthrough", false, "For Claude Code public/both mode only: pass wrap token via ANTHROPIC_CUSTOM_HEADERS to forward caller OAuth token upstream (risk: exposes caller OAuth credential to public passthrough provider)")
	cmd.Flags().BoolVar(&forceFlag, "force", false, "Override a user-configured mesh/offline workspace rule to a less restrictive mode (risk: permits prompts from a private workspace to reach public providers; ignored for OS managed policy)")
	cmd.Flags().BoolVar(&noBannerFlag, "no-banner", false, "Suppress launch banner and exit usage receipt")
	return cmd
}

func resolveWrapModeFlags(modeFlag string, mesh, pub, both, off bool) (api.GatewayMode, error) {
	count := 0
	var chosen api.GatewayMode
	if modeFlag != "" {
		m, err := api.ParseGatewayMode(modeFlag)
		if err != nil {
			return api.GatewayMode_GATEWAY_MODE_UNSPECIFIED, err
		}
		chosen = m
		count++
	}
	if mesh {
		chosen = api.GatewayMode_GATEWAY_MODE_MESH
		count++
	}
	if pub {
		chosen = api.GatewayMode_GATEWAY_MODE_PUBLIC
		count++
	}
	if both {
		chosen = api.GatewayMode_GATEWAY_MODE_BOTH
		count++
	}
	if off {
		chosen = api.GatewayMode_GATEWAY_MODE_OFFLINE
		count++
	}
	if count > 1 {
		return api.GatewayMode_GATEWAY_MODE_UNSPECIFIED, errors.New("specify at most one mode flag (-m, -p, -b, -o, or --mode)")
	}
	return chosen, nil
}

func detectClientName(bin string) string {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(bin)))
	switch {
	case strings.Contains(base, "claude"):
		return "claude"
	case strings.Contains(base, "codex"):
		return "codex"
	case strings.Contains(base, "gemini"):
		return "gemini"
	case strings.Contains(base, "agy") || strings.Contains(base, "antigravity"):
		return "antigravity"
	case base == "":
		return "unknown"
	default:
		return base
	}
}

func buildWrapEnv(baseEnv []string, client, gwURL, sessionID, llmTok, proxyTok string, oauthPassthrough bool) []string {
	// Scrub ambient sidecar/enrollment secrets and cross-provider LLM API keys so
	// wrapped coding agents cannot exfiltrate static daemon tokens or bypass the
	// gateway with raw provider keys from the parent shell.
	remove := map[string]bool{
		"AGENTMESH_API_TOKEN":       true,
		"AGENTMESH_BOOTSTRAP_TOKEN": true,
		"AGENTMESH_CLIENT_SECRET":   true,
		"AGENTMESH_JWT":             true,
		"OPENAI_API_KEY":            true,
		"ANTHROPIC_API_KEY":         true,
		"ANTHROPIC_AUTH_TOKEN":      true,
		"GEMINI_API_KEY":            true,
		"GOOGLE_API_KEY":            true,
		"AZURE_OPENAI_API_KEY":      true,
	}
	set := map[string]string{
		"AGENTMESH_SESSION_ID":    sessionID,
		"AGENTMESH_GATEWAY_URL":   gwURL,
		"AGENTMESH_SESSION_TOKEN": llmTok,
	}

	switch client {
	case "antigravity":
		set["AGY_LLM_GATEWAY_URL"] = gwURL
		set["AGY_LLM_GATEWAY_API_KEY"] = llmTok
		if envLookup(baseEnv, "AGY_LLM_GATEWAY_WIRE_PROTOCOL") == "" {
			set["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = "genai"
		}
	case "claude":
		set["ANTHROPIC_BASE_URL"] = gwURL
		if oauthPassthrough {
			set["ANTHROPIC_CUSTOM_HEADERS"] = "X-Mesh-Authentication: Bearer " + llmTok
		} else {
			set["ANTHROPIC_AUTH_TOKEN"] = llmTok
		}
	case "codex":
		set["OPENAI_BASE_URL"] = gwURL + "/v1"
		set["OPENAI_API_KEY"] = llmTok
	case "gemini":
		set["GOOGLE_GEMINI_BASE_URL"] = gwURL
		set["GEMINI_API_KEY"] = llmTok
	default:
		set["OPENAI_BASE_URL"] = gwURL + "/v1"
		set["OPENAI_API_KEY"] = llmTok
		set["ANTHROPIC_BASE_URL"] = gwURL
		set["ANTHROPIC_AUTH_TOKEN"] = llmTok
		set["GOOGLE_GEMINI_BASE_URL"] = gwURL
		set["GEMINI_API_KEY"] = llmTok
	}

	if proxyTok != "" {
		hostPort := strings.TrimPrefix(strings.TrimPrefix(gwURL, "http://"), "https://")
		proxyURL := fmt.Sprintf("http://agentmesh:%s@%s", proxyTok, hostPort)
		set["HTTP_PROXY"] = proxyURL
		set["HTTPS_PROXY"] = proxyURL
		set["http_proxy"] = proxyURL
		set["https_proxy"] = proxyURL
		set["NO_PROXY"] = "127.0.0.1,localhost,::1"
		set["no_proxy"] = "127.0.0.1,localhost,::1"
	} else {
		// Ensure ambient HTTP_PROXY/HTTPS_PROXY never hijacks loopback traffic to the local gateway.
		existingNoProxy := envLookup(baseEnv, "NO_PROXY", "no_proxy")
		mergedNoProxy := mergeLoopbackNoProxy(existingNoProxy)
		set["NO_PROXY"] = mergedNoProxy
		set["no_proxy"] = mergedNoProxy
	}

	out := make([]string, 0, len(baseEnv)+len(set))
	for _, kv := range baseEnv {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if _, replaced := set[k]; replaced {
			continue
		}
		if remove[k] {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range set {
		out = append(out, k+"="+v)
	}
	return out
}

func envLookup(env []string, keys ...string) string {
	for _, want := range keys {
		for _, kv := range env {
			if k, v, ok := strings.Cut(kv, "="); ok && k == want && strings.TrimSpace(v) != "" {
				return v
			}
		}
	}
	return ""
}

func mergeLoopbackNoProxy(existing string) string {
	required := []string{"127.0.0.1", "localhost", "::1"}
	seen := make(map[string]bool)
	var parts []string
	for _, item := range strings.Split(existing, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		lower := strings.ToLower(item)
		if !seen[lower] {
			seen[lower] = true
			parts = append(parts, item)
		}
	}
	for _, req := range required {
		if !seen[req] {
			parts = append(parts, req)
		}
	}
	return strings.Join(parts, ",")
}

func holdWrapSession(ctx context.Context, opSock, sessionID string, ready chan<- error) {
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dctx, "unix", opSock)
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/gateway/sessions/"+sessionID+"/hold", nil)
	if err != nil {
		ready <- err
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		ready <- err
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		ready <- fmt.Errorf("hold returned %s", resp.Status)
		return
	}
	r := bufio.NewReader(resp.Body)
	if _, err := r.ReadString('\n'); err != nil {
		ready <- err
		return
	}
	ready <- nil
	<-ctx.Done()
}

func formatLaunchBanner(useColor bool, mode api.GatewayMode, client, cwd, pinnedProv, pinnedModel string, proxyAll bool, st *api.GatewayStatusResponse) string {
	label := strings.ToUpper(api.GatewayModeString(mode))
	colorStart, colorEnd := "", ""
	if useColor {
		colorEnd = "\033[0m"
		switch mode {
		case api.GatewayMode_GATEWAY_MODE_MESH:
			colorStart = "\033[1;34m"
		case api.GatewayMode_GATEWAY_MODE_PUBLIC:
			colorStart = "\033[1;33m"
		case api.GatewayMode_GATEWAY_MODE_BOTH:
			colorStart = "\033[1;36m"
		case api.GatewayMode_GATEWAY_MODE_OFFLINE:
			colorStart = "\033[1;32m"
		}
	}
	parts := []string{fmt.Sprintf("%s[Agent Mesh: %s]%s %s", colorStart, label, colorEnd, client)}
	if pinnedProv != "" {
		pin := pinnedProv
		if pinnedModel != "" {
			pin += ":" + pinnedModel
		}
		parts = append(parts, "pin="+pin)
	}
	if proxyAll {
		parts = append(parts, "proxy=all")
	}
	if st != nil && st.GetOrgLocked() {
		parts = append(parts, "ORG-LOCKED")
	}
	if cwd != "" {
		parts = append(parts, filepath.Base(cwd))
	}
	return strings.Join(parts, " · ")
}

func formatExitReceipt(sessionID string, stats *api.GatewayStatsResponse, elapsed time.Duration) string {
	tot := stats.GetTotals()
	if tot.GetRequests() == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\nAgent Mesh Session Receipt (%s, %s)\n", sessionID, elapsed.Round(time.Second))
	fmt.Fprintf(&b, "  Requests: %d  |  Tokens: %s in / %s out (%s cache)\n",
		tot.GetRequests(),
		formatTokenCount(tot.GetInputTokens()),
		formatTokenCount(tot.GetOutputTokens()),
		formatTokenCount(tot.GetCacheReadTokens()),
	)
	fmt.Fprintf(&b, "  Public spend: $%.4f  |  Avoided spend: ~$%.4f",
		tot.GetEstimatedCostUsd(),
		tot.GetEstimatedSavedUsd(),
	)
	if tot.GetBlocked() > 0 {
		fmt.Fprintf(&b, "  |  Blocked: %d", tot.GetBlocked())
	}
	return b.String()
}
