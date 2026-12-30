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
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/acp"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/mcpbridge"
	"github.com/libp2p/go-libp2p/core/peer"
	qrcode "github.com/skip2/go-qrcode"
	"github.com/spf13/cobra"
)

const maxAttachBodyBytes = 8 * 1024 * 1024

// newPairCmd exposes `agentmesh-node pair` as a top-level ergonomic workflow
// for printing the mobile PWA pairing QR code and deep link.
func newPairCmd() *cobra.Command {
	var (
		serviceName     string
		sessionID       string
		webappURL       string
		requirePairCode bool
		ttl             time.Duration
		noQR            bool
	)

	cmd := &cobra.Command{
		Use:   "pair",
		Short: "Print a QR code and deep link to pair your phone with this box's ACP supervisor",
		Long: "Mint a pairing deep link (and optional one-time pairing code) for your ACP web app.\n" +
			"Your phone connects over the encrypted libp2p mesh using its mesh Biscuit identity and\n" +
			"attaches to this box's supervised coding agents without opening any inbound ports.",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opSock := resolveOperatorSocketPath(cmd)
			if webappURL == "" {
				webappURL = strings.TrimSpace(os.Getenv("AGENTMESH_WEBAPP_URL"))
			}
			var resp api.ACPPairResponse
			if err := operatorProtoJSON(cmd.Context(), opSock, http.MethodPost, "/acp/pair", &api.ACPPairRequest{
				ServiceName:     serviceName,
				SessionId:       sessionID,
				RequirePairCode: requirePairCode,
				TtlSeconds:      int32(ttl.Seconds()),
				WebappUrl:       webappURL,
			}, &resp, 5*time.Second); err != nil {
				return err
			}
			if resp.GetPeerId() == "" {
				return fmt.Errorf("node is not joined to an Agent Mesh; run 'agentmesh-node join <control-plane-url>' first")
			}
			return renderACPPairOutput(cmd.OutOrStdout(), &resp, noQR)
		},
	}

	cmd.Flags().StringVar(&serviceName, "service", "", "ACP service name to pair (defaults to the first registered ACP service)")
	cmd.Flags().StringVar(&sessionID, "session", "", "Optional running ACP session ID to deep-link directly into")
	cmd.Flags().StringVar(&webappURL, "webapp-url", "", "Web app URL (defaults to $AGENTMESH_WEBAPP_URL or <control-plane>/node/)")
	cmd.Flags().BoolVar(&requirePairCode, "require-pair-code", false, "Verify supervisor enforces pair codes and mint a single-use short-lived pairing code")
	cmd.Flags().DurationVar(&ttl, "ttl", 10*time.Minute, "Pairing code lifetime when pair codes are enabled (max 1h)")
	cmd.Flags().BoolVar(&noQR, "no-qr", false, "Print the deep-link URL without drawing a terminal QR code")
	return cmd
}

// newACPCmd groups native ACP remote supervision commands: serve, attach, status, pair.
func newACPCmd() *cobra.Command {
	acpCmd := &cobra.Command{
		Use:   "acp",
		Short: "Supervise and remotely steer local ACP coding agents (agy, claude, codex, gemini) over the mesh",
	}
	acpCmd.AddCommand(newACPServeCmd())
	acpCmd.AddCommand(newACPAttachCmd())
	acpCmd.AddCommand(newACPStatusCmd())
	acpCmd.AddCommand(newPairCmd())
	return acpCmd
}

func newACPServeCmd() *cobra.Command {
	var (
		agents              []string
		allAgents           bool
		dirFlag             string
		nameFlag            string
		modeFlag            string
		ntfyURL             string
		ntfyTokenPath       string
		requirePairCode     bool
		allowRemoteMCPTools bool
		webappURL           string
		noQR                bool
	)

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Expose a directory-scoped ACP coding-agent supervisor on the mesh and print a pairing QR",
		Long: "Start an ad-hoc ACP supervisor scoped strictly to --dir (default: current directory),\n" +
			"advertise it as acp://<name> on your mesh, and print a QR code for your phone.\n" +
			"Examples:\n" +
			"  agentmesh-node acp serve --agent claude --dir .\n" +
			"  agentmesh-node acp serve --all --dir . --ntfy-url https://ntfy.sh/my-topic",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			absDir, err := filepath.Abs(dirFlag)
			if err != nil {
				return fmt.Errorf("resolving --dir %q: %w", dirFlag, err)
			}
			fi, err := os.Stat(absDir)
			if err != nil || !fi.IsDir() {
				return fmt.Errorf("--dir %q must be an existing directory", absDir)
			}

			svcName := strings.TrimSpace(nameFlag)
			if svcName == "" {
				svcName = api.SanitizeACPServiceName(filepath.Base(absDir))
			}

			var gwMode api.GatewayMode
			if modeFlag != "" {
				gwMode, err = api.ParseGatewayMode(modeFlag)
				if err != nil {
					return err
				}
			}

			var agentFilter []string
			if !allAgents && len(agents) > 0 {
				agentFilter = agents
			}

			dataDir := resolveDataDir()
			opSock := resolveOperatorSocketPath(cmd)
			if err := ensureGatewayDaemonRunning(dataDir, opSock); err != nil {
				return err
			}

			var serveResp api.ACPServeResponse
			if err := operatorProtoJSON(cmd.Context(), opSock, http.MethodPost, "/acp/serve", &api.ACPServeRequest{
				ServiceName:         svcName,
				Dir:                 absDir,
				Agents:              agentFilter,
				GatewayMode:         gwMode,
				NtfyUrl:             strings.TrimSpace(ntfyURL),
				NtfyTokenPath:       strings.TrimSpace(ntfyTokenPath),
				RequirePairCode:     requirePairCode,
				AllowRemoteMcpTools: allowRemoteMCPTools,
			}, &serveResp, 10*time.Second); err != nil {
				return err
			}

			cleanup := func() {
				cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = operatorProtoJSON(cleanCtx, opSock, http.MethodDelete, "/acp/serve/"+url.PathEscape(serveResp.GetServiceName()), nil, nil, 5*time.Second)
			}
			defer cleanup()

			if serveResp.GetPeerId() == "" {
				return fmt.Errorf("node is not joined to an Agent Mesh; run 'agentmesh-node join <control-plane-url>' first")
			}

			holdCtx, holdCancel := context.WithCancel(cmd.Context())
			defer holdCancel()
			holdReady := make(chan error, 1)
			go holdACPServe(holdCtx, opSock, serveResp.GetServiceName(), holdReady)
			select {
			case hErr := <-holdReady:
				if hErr != nil {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning: failed to establish crash-cleanup hold stream: %v\n", hErr)
				}
			case <-time.After(2 * time.Second):
			}

			if webappURL == "" {
				webappURL = strings.TrimSpace(os.Getenv("AGENTMESH_WEBAPP_URL"))
			}
			var pairResp api.ACPPairResponse
			if err := operatorProtoJSON(cmd.Context(), opSock, http.MethodPost, "/acp/pair", &api.ACPPairRequest{
				ServiceName:     serveResp.GetServiceName(),
				RequirePairCode: requirePairCode,
				WebappUrl:       webappURL,
			}, &pairResp, 5*time.Second); err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "ACP supervisor active: acp://%s\n", serveResp.GetServiceName())
			_, _ = fmt.Fprintf(out, "Workspace root:        %s\n", absDir)
			if gwMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
				_, _ = fmt.Fprintf(out, "Gateway mode ceiling:  %s\n", api.GatewayModeString(gwMode))
			}
			detected := serveResp.GetInfo().GetDetectedAgents()
			if len(detected) == 0 {
				_, _ = fmt.Fprintf(out, "Detected agents:       none (install agy, claude-agent-acp, codex-acp, or gemini on PATH)\n")
			} else {
				_, _ = fmt.Fprintf(out, "Detected agents:       %s\n", strings.Join(detected, ", "))
			}
			_, _ = fmt.Fprintln(out)
			if err := renderACPPairOutput(out, &pairResp, noQR); err != nil {
				return err
			}
			_, _ = fmt.Fprintln(out, "\nPress Ctrl-C to stop advertising this directory-scoped ACP service.")

			<-cmd.Context().Done()
			return nil
		},
	}

	cmd.Flags().StringSliceVar(&agents, "agent", nil, "Agent ID(s) to expose (e.g. claude, agy, codex, gemini); omit or pass --all for every installed agent")
	cmd.Flags().BoolVar(&allAgents, "all", false, "Expose every installed ACP agent on PATH for --dir")
	cmd.Flags().StringVar(&dirFlag, "dir", ".", "Allowed workspace directory for this ad-hoc ACP supervisor")
	cmd.Flags().StringVar(&nameFlag, "name", "", "Service name advertised as acp://<name> (defaults to sanitized directory name)")
	cmd.Flags().StringVar(&modeFlag, "mode", "", "Default and ceiling gateway trust-zone mode for sessions: mesh, public, both, offline")
	cmd.Flags().StringVar(&ntfyURL, "ntfy-url", "", "Optional HTTPS ntfy topic URL for strictly content-free permission wake-up pushes")
	cmd.Flags().StringVar(&ntfyTokenPath, "ntfy-token-path", "", "Path to file containing Bearer token for --ntfy-url (never pass tokens inline)")
	cmd.Flags().BoolVar(&requirePairCode, "require-pair-code", false, "Require a one-time pairing code in addition to mesh Biscuit and owner identity")
	cmd.Flags().BoolVar(&allowRemoteMCPTools, "allow-remote-mcp-tools", false, "Expose remote mesh MCP tools (call_remote_tool) to child agents (risk: child uses host node identity; default exposes read-only local gateway stats only)")
	cmd.Flags().StringVar(&webappURL, "webapp-url", "", "Web app URL for the QR code")
	cmd.Flags().BoolVar(&noQR, "no-qr", false, "Print deep link only without drawing a terminal QR code")
	return cmd
}

func holdACPServe(ctx context.Context, opSock, serviceName string, ready chan<- error) {
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dctx, "unix", opSock)
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/acp/serve/"+url.PathEscape(serviceName)+"/hold", nil)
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
	_, _ = io.Copy(io.Discard, r)
}

func newACPStatusCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:          "status",
		Aliases:      []string{"list", "ls"},
		Short:        "Show local ACP supervisor services, detected agents, and active sessions",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opSock := resolveOperatorSocketPath(cmd)
			var st api.ACPStatusResponse
			if err := operatorProtoJSON(cmd.Context(), opSock, http.MethodGet, "/acp/status", nil, &st, 5*time.Second); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(st.GetServices()) == 0 {
				_, _ = fmt.Fprintln(out, "No ACP services are currently active on this node.")
				_, _ = fmt.Fprintln(out, "Enable `acp.enabled: true` in agentmesh-node.yaml or run `agentmesh-node acp serve --dir .`.")
				return nil
			}
			for _, svc := range st.GetServices() {
				_, _ = fmt.Fprintf(out, "Service: acp://%s (peer: %s)\n", svc.GetServiceName(), svc.GetPeerId())
				if len(svc.GetAllowedRoots()) > 0 {
					_, _ = fmt.Fprintf(out, "  Allowed roots: %s\n", strings.Join(svc.GetAllowedRoots(), ", "))
				}
				if len(svc.GetDetectedAgents()) == 0 {
					_, _ = fmt.Fprintln(out, "  Agents:        none detected")
				} else {
					_, _ = fmt.Fprintf(out, "  Agents:        %s\n", strings.Join(svc.GetDetectedAgents(), ", "))
				}
				if len(svc.GetSessions()) == 0 {
					_, _ = fmt.Fprintln(out, "  Sessions:      (none)")
				} else {
					tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
					_, _ = fmt.Fprintln(tw, "  SESSION\tAGENT\tSTATUS\tPENDING_PERMS\tLAST_SEQ\tCWD")
					for _, sess := range svc.GetSessions() {
						_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%d\t%d\t%s\n",
							sess.GetSessionId(),
							sess.GetAgentId(),
							sess.GetStatus(),
							sess.GetPendingPermissions(),
							sess.GetLastSeq(),
							sess.GetCwd(),
						)
					}
					_ = tw.Flush()
				}
			}
			return nil
		},
	}
	return cmd
}

func newACPAttachCmd() *cobra.Command {
	var (
		serviceFlag      string
		sessionFlag      string
		agentFlag        string
		cwdFlag          string
		pairCodePathFlag string
		afterSeqFlag     uint64
		sockFlag         string
		apiAddrFlag      string
		tokenPath        string
	)

	cmd := &cobra.Command{
		Use:   "attach <peer-id/service | acp://service>",
		Short: "Stdio ACP bridge so Zed, JetBrains, or VS Code can attach to a remote supervised session",
		Long: "Speaks standard line-delimited ACP JSON-RPC 2.0 on stdin/stdout and bridges it over your\n" +
			"local agentmesh-node to a remote acp://<service> HTTP+SSE endpoint. Replays buffered updates\n" +
			"and forwards session/request_permission prompts transparently.\n\n" +
			"Examples:\n" +
			"  agentmesh-node acp attach 12D3KooW.../devbox --session acp_1234abcd\n" +
			"  agentmesh-node acp attach acp://devbox --agent claude --cwd /home/me/src/repo",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			peerID, svcName, err := parseACPAttachTarget(args[0], serviceFlag)
			if err != nil {
				return err
			}
			pairCode, err := resolvePairCode(pairCodePathFlag)
			if err != nil {
				return err
			}
			tok, err := resolveForwardToken(tokenPath)
			if err != nil {
				return err
			}
			client, baseURL, err := newLocalSidecarHTTPClient(cmd, sockFlag, apiAddrFlag)
			if err != nil {
				return err
			}
			if peerID == "" {
				peerID, err = discoverACPPeer(cmd.Context(), client, baseURL, tok, svcName)
				if err != nil {
					return err
				}
			}
			remoteEndpoint := fmt.Sprintf("%s/mesh/%s/acp/%s/acp", strings.TrimRight(baseURL, "/"), url.PathEscape(peerID), url.PathEscape(svcName))
			bridge := &acpStdioAttachBridge{
				client:         client,
				remoteEndpoint: remoteEndpoint,
				apiToken:       tok,
				pairCode:       pairCode,
				sessionID:      strings.TrimSpace(sessionFlag),
				agentID:        strings.TrimSpace(agentFlag),
				defaultCWD:     strings.TrimSpace(cwdFlag),
				afterSeq:       afterSeqFlag,
				in:             cmd.InOrStdin(),
				out:            cmd.OutOrStdout(),
				errOut:         cmd.ErrOrStderr(),
			}
			return bridge.Run(cmd.Context())
		},
	}

	cmd.Flags().StringVar(&serviceFlag, "service", "", "Remote ACP service name when target is a bare peer ID")
	cmd.Flags().StringVar(&sessionFlag, "session", "", "Attach to an existing remote ACP session ID instead of spawning a new one")
	cmd.Flags().StringVar(&agentFlag, "agent", "", "Remote agent ID when creating a new session (e.g. claude, agy, codex, gemini)")
	cmd.Flags().StringVar(&cwdFlag, "cwd", "", "Remote workspace directory when creating a new session (overrides the IDE's local cwd)")
	cmd.Flags().StringVar(&pairCodePathFlag, "pair-code-path", "", "Path to file containing one-time pairing code (or set $AGENTMESH_ACP_PAIR_CODE)")
	cmd.Flags().Uint64Var(&afterSeqFlag, "after-seq", 0, "Replay buffered events strictly after this sequence number")
	cmd.Flags().StringVar(&sockFlag, "socket-path", "", "Unix socket of the local running agentmesh-node")
	cmd.Flags().StringVar(&apiAddrFlag, "api-addr", "", "TCP address of the local running agentmesh-node sidecar")
	cmd.Flags().StringVar(&tokenPath, "api-token-path", "", "Path to file containing Bearer token for local sidecar auth")
	return cmd
}

func resolvePairCode(pathFlag string) (string, error) {
	if p := strings.TrimSpace(pathFlag); p != "" {
		f, err := os.Open(p) // #nosec G304 -- operator-supplied pair-code file path
		if err != nil {
			return "", fmt.Errorf("reading --pair-code-path: %w", err)
		}
		defer func() { _ = f.Close() }()
		b, err := io.ReadAll(io.LimitReader(f, 4096))
		if err != nil {
			return "", fmt.Errorf("reading --pair-code-path: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return strings.TrimSpace(os.Getenv("AGENTMESH_ACP_PAIR_CODE")), nil
}

func renderACPPairOutput(w io.Writer, resp *api.ACPPairResponse, noQR bool) error {
	link := resp.GetDeepLinkUrl()
	if !noQR && link != "" {
		code, err := qrcode.New(link, qrcode.Medium)
		if err != nil {
			return fmt.Errorf("generating QR code: %w", err)
		}
		_, _ = fmt.Fprintln(w, "Scan with your phone to pair:")
		_, _ = fmt.Fprintln(w)
		_, _ = io.WriteString(w, code.ToSmallString(false))
		_, _ = fmt.Fprintln(w)
	}
	_, _ = fmt.Fprintf(w, "Deep link:    %s\n", link)
	if resp.GetPeerId() != "" {
		_, _ = fmt.Fprintf(w, "Service URI:  acp://%s (peer %s)\n", resp.GetServiceName(), resp.GetPeerId())
		attachCmd := fmt.Sprintf("agentmesh-node acp attach %s/%s", resp.GetPeerId(), resp.GetServiceName())
		if resp.GetSessionId() != "" {
			attachCmd += " --session " + resp.GetSessionId()
		}
		_, _ = fmt.Fprintf(w, "IDE attach:   %s\n", attachCmd)
	}
	if resp.GetPairCode() != "" {
		expStr := ""
		if resp.GetExpireTime().IsValid() {
			expStr = fmt.Sprintf(" (single-use, expires %s)", resp.GetExpireTime().AsTime().Local().Format(time.RFC3339))
		}
		_, _ = fmt.Fprintf(w, "Pair code:    %s%s\n", resp.GetPairCode(), expStr)
	}
	return nil
}

func parseACPAttachTarget(raw, explicitService string) (peerID, serviceName string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", fmt.Errorf("target is required (<peer-id>/<service> or acp://<service>)")
	}
	if strings.HasPrefix(trimmed, api.ACPServicePrefix) {
		name := strings.TrimPrefix(trimmed, api.ACPServicePrefix)
		name = strings.Trim(name, "/")
		if name == "" {
			return "", "", fmt.Errorf("invalid target %q: missing service name", raw)
		}
		return "", name, nil
	}
	if p, s, ok := strings.Cut(trimmed, "/"); ok {
		pid, decErr := peer.Decode(strings.TrimSpace(p))
		if decErr != nil {
			return "", "", fmt.Errorf("invalid peer ID %q: %w", p, decErr)
		}
		svc := strings.TrimSpace(s)
		if svc == "" {
			svc = strings.TrimSpace(explicitService)
		}
		if svc == "" {
			return "", "", fmt.Errorf("service name is required (use <peer-id>/<service> or --service)")
		}
		return pid.String(), svc, nil
	}
	if pid, decErr := peer.Decode(trimmed); decErr == nil {
		svc := strings.TrimSpace(explicitService)
		if svc == "" {
			return "", "", fmt.Errorf("service name is required when passing a bare peer ID (use --service or <peer-id>/<service>)")
		}
		return pid.String(), svc, nil
	}
	return "", trimmed, nil
}

func newLocalSidecarHTTPClient(cmd *cobra.Command, sockFlag, apiAddrFlag string) (*http.Client, string, error) {
	apiAddr := strings.TrimSpace(apiAddrFlag)
	if apiAddr == "" {
		apiAddr = strings.TrimSpace(os.Getenv("AGENTMESH_API_ADDR"))
	}
	if apiAddr != "" {
		if !strings.HasPrefix(apiAddr, "http://") && !strings.HasPrefix(apiAddr, "https://") {
			apiAddr = "http://" + apiAddr
		}
		if err := mcpbridge.ValidateEndpointURL(apiAddr); err != nil {
			return nil, "", fmt.Errorf("invalid --api-addr %q: %w", apiAddr, err)
		}
		return &http.Client{
			Transport: fipsmode.HTTPTransport(nil),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}, strings.TrimRight(apiAddr, "/"), nil
	}
	sock := strings.TrimSpace(sockFlag)
	if sock == "" {
		sock = resolveSocketPath(cmd)
	}
	if sock == "" {
		return nil, "", fmt.Errorf("local agentmesh-node socket path is required (--socket-path or --api-addr)")
	}
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", sock)
			},
		},
	}, "http://localhost", nil
}

func discoverACPPeer(ctx context.Context, client *http.Client, baseURL, apiToken, serviceName string) (string, error) {
	u := fmt.Sprintf("%s/mesh/service/discover?type=acp&name=%s", strings.TrimRight(baseURL, "/"), url.QueryEscape(serviceName))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	if apiToken != "" {
		req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+apiToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("discovering acp://%s via local node: %w", serviceName, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("discovering acp://%s failed (%s): %s", serviceName, resp.Status, strings.TrimSpace(string(body)))
	}
	var providers []struct {
		PeerID string `json:"peer_id"`
	}
	if err := json.Unmarshal(body, &providers); err != nil {
		return "", fmt.Errorf("decoding discover response: %w", err)
	}
	if len(providers) == 0 || providers[0].PeerID == "" {
		return "", fmt.Errorf("no peers advertising acp://%s found on the mesh", serviceName)
	}
	return providers[0].PeerID, nil
}

// acpStdioAttachBridge translates line-delimited ACP JSON-RPC 2.0 on stdin/stdout
// directly to a remote ACP supervisor's standard HTTP POST + SSE endpoint.
type acpStdioAttachBridge struct {
	client         *http.Client
	remoteEndpoint string
	apiToken       string
	pairCode       string
	sessionID      string
	agentID        string
	defaultCWD     string
	afterSeq       uint64

	in     io.Reader
	out    io.Writer
	errOut io.Writer

	outMu            sync.Mutex
	metaMu           sync.RWMutex
	remoteSingleRoot string
	sseMu            sync.Mutex
	sseStop          context.CancelFunc
	sseBound         string
	sseGen           uint64
	wg               sync.WaitGroup
}

func (b *acpStdioAttachBridge) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer func() {
		cancel()
		b.stopSSE()
		b.wg.Wait()
	}()

	br := bufio.NewReaderSize(b.in, 64*1024)
	for {
		line, truncated, err := readBoundedAttachLine(br, maxAttachBodyBytes)
		if truncated {
			_, _ = fmt.Fprintf(b.errOut, "acp attach: dropped oversized stdin line (>%d bytes)\n", maxAttachBodyBytes)
		} else {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				b.handleStdinLine(runCtx, trimmed)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func (b *acpStdioAttachBridge) writeStdoutJSON(raw []byte) {
	b.outMu.Lock()
	defer b.outMu.Unlock()
	_, _ = b.out.Write(raw)
	_, _ = b.out.Write([]byte{'\n'})
}

func (b *acpStdioAttachBridge) writeJSONRPCError(id json.RawMessage, code int, msg string) {
	resp := map[string]any{
		"jsonrpc": "2.0",
		"error":   map[string]any{"code": code, "message": msg},
	}
	if len(id) > 0 && string(bytes.TrimSpace(id)) != "null" {
		resp["id"] = id
	} else {
		resp["id"] = nil
	}
	raw, _ := json.Marshal(resp)
	b.writeStdoutJSON(raw)
}

func (b *acpStdioAttachBridge) applyHeaders(req *http.Request) {
	if b.apiToken != "" {
		req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+b.apiToken)
	}
	if b.pairCode != "" {
		req.Header.Set(acp.HeaderPairCode, b.pairCode)
	}
}

func (b *acpStdioAttachBridge) postRPC(ctx context.Context, payload []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.remoteEndpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	b.applyHeaders(req)
	resp, err := b.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAttachBodyBytes))
	return resp.StatusCode, body, err
}

func (b *acpStdioAttachBridge) handleStdinLine(ctx context.Context, raw []byte) {
	var env struct {
		ID     json.RawMessage `json:"id,omitempty"`
		Method string          `json:"method,omitempty"`
		Params json.RawMessage `json:"params,omitempty"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		_, _ = fmt.Fprintf(b.errOut, "acp attach: ignoring invalid JSON line: %v\n", err)
		return
	}

	hasID := len(env.ID) > 0 && string(bytes.TrimSpace(env.ID)) != "null"

	// Standard ACP client->agent response (for example session/request_permission).
	if env.Method == "" && hasID {
		b.wg.Add(1)
		go func(payload []byte) {
			defer b.wg.Done()
			st, body, err := b.postRPC(ctx, payload)
			if err != nil {
				_, _ = fmt.Fprintf(b.errOut, "acp attach: forwarding response failed: %v\n", err)
				return
			}
			if st < 200 || st >= 300 {
				_, _ = fmt.Fprintf(b.errOut, "acp attach: remote rejected response (%d): %s\n", st, strings.TrimSpace(string(body)))
			}
		}(append([]byte(nil), raw...))
		return
	}

	switch env.Method {
	case "initialize":
		b.handleInitialize(ctx, env.ID, raw)
	case "session/new":
		b.handleSessionNew(ctx, env.ID, env.Params)
	case "session/load":
		b.handleSessionLoad(ctx, env.ID, env.Params, raw)
	case "session/prompt":
		// Run prompts asynchronously so permission responses and session/cancel
		// can still arrive on stdin while the turn runs.
		b.wg.Add(1)
		go func(id json.RawMessage, payload []byte) {
			defer b.wg.Done()
			b.forwardSync(ctx, id, payload)
		}(append(json.RawMessage(nil), env.ID...), append([]byte(nil), raw...))
	default:
		b.forwardSync(ctx, env.ID, raw)
	}
}

func (b *acpStdioAttachBridge) forwardSync(ctx context.Context, id json.RawMessage, payload []byte) {
	st, body, err := b.postRPC(ctx, payload)
	if err != nil {
		if len(id) > 0 {
			b.writeJSONRPCError(id, -32000, err.Error())
		}
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && json.Valid(trimmed) {
		b.writeStdoutJSON(trimmed)
		return
	}
	if st < 200 || st >= 300 {
		if len(id) > 0 {
			b.writeJSONRPCError(id, -32000, fmt.Sprintf("HTTP %d: %s", st, string(trimmed)))
		}
	}
}

func (b *acpStdioAttachBridge) handleInitialize(ctx context.Context, id json.RawMessage, payload []byte) {
	st, body, err := b.postRPC(ctx, payload)
	if err != nil {
		if len(id) > 0 {
			b.writeJSONRPCError(id, -32000, err.Error())
		}
		return
	}
	trimmed := bytes.TrimSpace(body)
	if st >= 200 && st < 300 && len(trimmed) > 0 {
		var parsed struct {
			Result struct {
				Meta struct {
					AgentMesh struct {
						AllowedRoots []string `json:"allowedRoots"`
					} `json:"agentmesh"`
				} `json:"_meta"`
			} `json:"result"`
		}
		if json.Unmarshal(trimmed, &parsed) == nil && len(parsed.Result.Meta.AgentMesh.AllowedRoots) == 1 {
			b.metaMu.Lock()
			b.remoteSingleRoot = strings.TrimRight(parsed.Result.Meta.AgentMesh.AllowedRoots[0], "/")
			b.metaMu.Unlock()
		}
	}
	if len(trimmed) > 0 && json.Valid(trimmed) {
		b.writeStdoutJSON(trimmed)
		return
	}
	if st < 200 || st >= 300 {
		if len(id) > 0 {
			b.writeJSONRPCError(id, -32000, fmt.Sprintf("HTTP %d: %s", st, string(trimmed)))
		}
	}
}

func (b *acpStdioAttachBridge) handleSessionNew(ctx context.Context, id, rawParams json.RawMessage) {
	// If the user explicitly passed --session <id>, transparently attach via
	// session/load so IDEs that always start with session/new land directly on
	// the running supervised session.
	if b.sessionID != "" {
		loadReq, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "session/load",
			"params":  map[string]any{"sessionId": b.sessionID},
		})
		b.handleSessionLoad(ctx, id, json.RawMessage(`{"sessionId":`+strconvQuote(b.sessionID)+`}`), loadReq)
		return
	}

	pMap := make(map[string]any)
	if len(rawParams) > 0 && string(bytes.TrimSpace(rawParams)) != "null" {
		_ = json.Unmarshal(rawParams, &pMap)
	}
	if b.defaultCWD != "" {
		// Explicit --cwd always overrides the IDE's local workspace path.
		pMap["cwd"] = b.defaultCWD
	} else {
		b.metaMu.RLock()
		singleRoot := b.remoteSingleRoot
		b.metaMu.RUnlock()
		if singleRoot != "" {
			ideCWD, _ := pMap["cwd"].(string)
			cleanIDE := strings.TrimRight(strings.TrimSpace(ideCWD), "/")
			if cleanIDE == "" || (cleanIDE != singleRoot && !strings.HasPrefix(cleanIDE, singleRoot+"/")) {
				if cleanIDE != "" {
					_, _ = fmt.Fprintf(b.errOut, "acp attach: remapping IDE cwd %q to remote workspace root %q\n", ideCWD, singleRoot)
				}
				pMap["cwd"] = singleRoot
			}
		}
	}
	if b.agentID != "" {
		meta, _ := pMap["_meta"].(map[string]any)
		if meta == nil {
			meta = make(map[string]any)
		}
		meta["agentId"] = b.agentID
		pMap["_meta"] = meta
	}

	reqBytes, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "session/new",
		"params":  pMap,
	})
	st, body, err := b.postRPC(ctx, reqBytes)
	if err != nil {
		b.writeJSONRPCError(id, -32000, err.Error())
		return
	}
	trimmed := bytes.TrimSpace(body)
	if st >= 200 && st < 300 {
		var parsed struct {
			Result struct {
				SessionID string `json:"sessionId"`
			} `json:"result"`
		}
		if json.Unmarshal(trimmed, &parsed) == nil && parsed.Result.SessionID != "" {
			b.startSSE(ctx, parsed.Result.SessionID, 0)
		}
	}
	if len(trimmed) > 0 && json.Valid(trimmed) {
		b.writeStdoutJSON(trimmed)
	} else {
		b.writeJSONRPCError(id, -32000, fmt.Sprintf("HTTP %d: %s", st, string(trimmed)))
	}
}

func (b *acpStdioAttachBridge) handleSessionLoad(ctx context.Context, id, rawParams json.RawMessage, origPayload []byte) {
	var p struct {
		SessionID string `json:"sessionId"`
	}
	_ = json.Unmarshal(rawParams, &p)
	sessID := strings.TrimSpace(p.SessionID)
	if sessID == "" {
		sessID = b.sessionID
	}

	st, body, err := b.postRPC(ctx, origPayload)
	if err != nil {
		b.writeJSONRPCError(id, -32000, err.Error())
		return
	}
	trimmed := bytes.TrimSpace(body)
	if st >= 200 && st < 300 && sessID != "" {
		var parsed struct {
			Error json.RawMessage `json:"error"`
		}
		if json.Unmarshal(trimmed, &parsed) == nil && (len(parsed.Error) == 0 || string(bytes.TrimSpace(parsed.Error)) == "null") {
			b.startSSE(ctx, sessID, b.afterSeq)
		}
	}
	if len(trimmed) > 0 && json.Valid(trimmed) {
		b.writeStdoutJSON(trimmed)
	} else {
		b.writeJSONRPCError(id, -32000, fmt.Sprintf("HTTP %d: %s", st, string(trimmed)))
	}
}

func (b *acpStdioAttachBridge) stopSSE() {
	b.sseMu.Lock()
	stop := b.sseStop
	b.sseStop = nil
	b.sseBound = ""
	b.sseMu.Unlock()
	if stop != nil {
		stop()
	}
}

func (b *acpStdioAttachBridge) startSSE(ctx context.Context, sessionID string, afterSeq uint64) {
	b.sseMu.Lock()
	if b.sseBound == sessionID && b.sseStop != nil {
		b.sseMu.Unlock()
		return
	}
	if b.sseStop != nil {
		b.sseStop()
	}
	sseCtx, cancel := context.WithCancel(ctx)
	b.sseStop = cancel
	b.sseBound = sessionID
	b.sseGen++
	myGen := b.sseGen
	b.sseMu.Unlock()

	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		defer func() {
			b.sseMu.Lock()
			if b.sseGen == myGen {
				b.sseStop = nil
				b.sseBound = ""
			}
			b.sseMu.Unlock()
		}()

		lastSeq := afterSeq
		backoff := 250 * time.Millisecond
		const maxBackoff = 5 * time.Second

		for sseCtx.Err() == nil {
			gotEvent, fatal, err := b.runSSEOnce(sseCtx, sessionID, &lastSeq)
			if sseCtx.Err() != nil || fatal {
				return
			}
			if gotEvent {
				backoff = 250 * time.Millisecond
			}
			_, _ = fmt.Fprintf(b.errOut, "acp attach: SSE stream disconnected (%v); reconnecting from seq %d\n", err, lastSeq)
			select {
			case <-sseCtx.Done():
				return
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}()
}

func (b *acpStdioAttachBridge) runSSEOnce(sseCtx context.Context, sessionID string, lastSeq *uint64) (gotEvent bool, fatal bool, err error) {
	u := fmt.Sprintf("%s?sessionId=%s&afterSeq=%d", b.remoteEndpoint, url.QueryEscape(sessionID), *lastSeq)
	req, err := http.NewRequestWithContext(sseCtx, http.MethodGet, u, nil)
	if err != nil {
		return false, true, err
	}
	req.Header.Set("Accept", "text/event-stream")
	b.applyHeaders(req)
	resp, err := b.client.Do(req)
	if err != nil {
		return false, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_, _ = fmt.Fprintf(b.errOut, "acp attach: SSE rejected (%s): %s\n", resp.Status, strings.TrimSpace(string(rawErr)))
		isFatal := resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound
		return false, isFatal, fmt.Errorf("HTTP %s", resp.Status)
	}
	br := bufio.NewReaderSize(resp.Body, 64*1024)
	for {
		line, truncated, rErr := readBoundedAttachLine(br, maxAttachBodyBytes)
		if truncated {
			_, _ = fmt.Fprintf(b.errOut, "acp attach: dropped oversized SSE line (>%d bytes)\n", maxAttachBodyBytes)
		} else if len(line) > 0 {
			gotEvent = true
			s := strings.TrimRight(string(line), "\r\n")
			if idStr, ok := strings.CutPrefix(s, "id:"); ok {
				if seq, pErr := strconv.ParseUint(strings.TrimSpace(idStr), 10, 64); pErr == nil && seq > *lastSeq {
					*lastSeq = seq
				}
			} else if data, ok := strings.CutPrefix(s, "data: "); ok && data != "" {
				b.writeStdoutJSON([]byte(data))
			}
		}
		if rErr != nil {
			return gotEvent, false, rErr
		}
	}
}

func readBoundedAttachLine(br *bufio.Reader, limit int) (line []byte, truncated bool, err error) {
	var buf []byte
	for {
		frag, rErr := br.ReadSlice('\n')
		if len(buf)+len(frag) <= limit {
			buf = append(buf, frag...)
		} else {
			remain := limit - len(buf)
			if remain > 0 {
				buf = append(buf, frag[:remain]...)
			}
			truncated = true
		}
		if rErr == nil || !errors.Is(rErr, bufio.ErrBufferFull) {
			return buf, truncated, rErr
		}
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
