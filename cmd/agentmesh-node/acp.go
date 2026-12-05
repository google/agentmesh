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
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/acp"
	"github.com/libp2p/go-libp2p/core/peer"
	qrcode "github.com/skip2/go-qrcode"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	acpPermBridgeIDPrefix = "agentmesh_perm:"
	maxAttachBodyBytes    = 8 * 1024 * 1024
)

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
		Long: "Mint a pairing deep link (and optional one-time pairing code) for the Agent Mesh Connect PWA.\n" +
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
	cmd.Flags().StringVar(&webappURL, "webapp-url", "", "Agent Mesh Connect PWA URL (defaults to $AGENTMESH_WEBAPP_URL or <control-plane>/node/)")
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

			// Hold an operator.sock stream open for the lifetime of this process so
			// SIGKILL or a dropped SSH session automatically unregisters the ad-hoc service.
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
			var detected []string
			for _, a := range serveResp.GetInfo().GetAgents() {
				if a.GetDetected() {
					detected = append(detected, a.GetId())
				}
			}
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
	cmd.Flags().StringVar(&webappURL, "webapp-url", "", "Agent Mesh Connect PWA URL for the QR code")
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
				var avail []string
				for _, a := range svc.GetAgents() {
					state := "missing"
					if a.GetDetected() {
						state = "ready"
					}
					avail = append(avail, fmt.Sprintf("%s(%s)", a.GetId(), state))
				}
				_, _ = fmt.Fprintf(out, "  Agents:        %s\n", strings.Join(avail, ", "))
				if len(svc.GetSessions()) == 0 {
					_, _ = fmt.Fprintln(out, "  Sessions:      (none)")
				} else {
					tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
					_, _ = fmt.Fprintln(tw, "  SESSION\tAGENT\tSTATUS\tPENDING_PERMS\tLAST_SEQ\tCWD")
					for _, sess := range svc.GetSessions() {
						_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%d\t%d\t%s\n",
							sess.GetSessionId(),
							sess.GetAgentId(),
							strings.TrimPrefix(sess.GetStatus().String(), "ACP_SESSION_STATUS_"),
							len(sess.GetPendingPermissions()),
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
			"local agentmesh-node to a remote acp://<service> box. Replays buffered updates and forwards\n" +
			"session/request_permission prompts transparently.\n\n" +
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
			remoteBase := fmt.Sprintf("%s/mesh/%s/acp/%s", strings.TrimRight(baseURL, "/"), url.PathEscape(peerID), url.PathEscape(svcName))
			bridge := &acpStdioAttachBridge{
				client:     client,
				remoteBase: remoteBase,
				apiToken:   tok,
				pairCode:   pairCode,
				sessionID:  strings.TrimSpace(sessionFlag),
				agentID:    strings.TrimSpace(agentFlag),
				defaultCWD: strings.TrimSpace(cwdFlag),
				afterSeq:   afterSeqFlag,
				in:         cmd.InOrStdin(),
				out:        cmd.OutOrStdout(),
				errOut:     cmd.ErrOrStderr(),
			}
			return bridge.Run(cmd.Context())
		},
	}

	cmd.Flags().StringVar(&serviceFlag, "service", "", "Remote ACP service name when target is a bare peer ID")
	cmd.Flags().StringVar(&sessionFlag, "session", "", "Attach to an existing remote ACP session ID instead of spawning a new one")
	cmd.Flags().StringVar(&agentFlag, "agent", "", "Remote agent ID when creating a new session (e.g. claude, agy, codex, gemini)")
	cmd.Flags().StringVar(&cwdFlag, "cwd", "", "Remote workspace directory when creating a new session")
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
		_, _ = fmt.Fprintln(w, "Scan with your phone to open Agent Mesh Connect:")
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
		return &http.Client{}, strings.TrimRight(apiAddr, "/"), nil
	}
	sock := strings.TrimSpace(sockFlag)
	if sock == "" {
		sock = resolveSocketPath(cmd)
	}
	if sock == "" {
		return nil, "", fmt.Errorf("no local socket or --api-addr configured")
	}
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(dctx, "unix", sock)
			},
		},
	}, "http://localhost", nil
}

func discoverACPPeer(ctx context.Context, client *http.Client, baseURL, apiToken, serviceName string) (string, error) {
	discURL := fmt.Sprintf("%s/mesh/service/discover?type=%s&name=%s",
		strings.TrimRight(baseURL, "/"),
		url.QueryEscape(api.ServiceTypeStringACP),
		url.QueryEscape(serviceName),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return "", err
	}
	if apiToken != "" {
		req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+apiToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("discovering acp://%s: %w", serviceName, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("discovering acp://%s failed (%s): %s", serviceName, resp.Status, strings.TrimSpace(string(raw)))
	}
	var providers []*api.DiscoveredProvider
	if err := json.Unmarshal(raw, &providers); err != nil {
		return "", fmt.Errorf("decoding discovery response: %w", err)
	}
	if len(providers) == 0 {
		return "", fmt.Errorf("no peer found advertising acp://%s", serviceName)
	}
	pid, err := peer.Decode(providers[0].GetPeerId())
	if err != nil {
		return "", fmt.Errorf("invalid discovered peer ID: %w", err)
	}
	return pid.String(), nil
}

// acpStdioAttachBridge translates local ACP JSON-RPC 2.0 on stdin/stdout to
// a remote agentmesh-node ACP supervisor over /mesh/<peer>/acp/<service>.
type acpStdioAttachBridge struct {
	client     *http.Client
	remoteBase string
	apiToken   string
	pairCode   string
	sessionID  string
	agentID    string
	defaultCWD string
	afterSeq   uint64

	in     io.Reader
	out    io.Writer
	errOut io.Writer

	outMu      sync.Mutex
	mu         sync.Mutex
	sseStarted bool
	sseCancel  context.CancelFunc
	lastSeq    uint64
	openPerms  map[string]bool // currently displayed permission IDs in IDE
	remoteInfo *api.ACPServiceInfoResponse

	wg sync.WaitGroup
}

func (b *acpStdioAttachBridge) logErr(format string, args ...any) {
	if b.errOut != nil {
		_, _ = fmt.Fprintf(b.errOut, "[acp-attach] "+format+"\n", args...)
	}
}

func (b *acpStdioAttachBridge) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	b.mu.Lock()
	b.lastSeq = b.afterSeq
	if b.openPerms == nil {
		b.openPerms = make(map[string]bool)
	}
	b.mu.Unlock()

	defer func() {
		cancel()
		b.mu.Lock()
		if b.sseCancel != nil {
			b.sseCancel()
		}
		b.mu.Unlock()
		b.wg.Wait()
	}()

	type readResult struct {
		line []byte
		err  error
	}
	lines := make(chan readResult, 4)
	go func() {
		defer close(lines)
		br := bufio.NewReaderSize(b.in, 64*1024)
		for {
			line, truncated, err := readAttachBoundedLine(br, maxAttachBodyBytes)
			if truncated {
				b.logErr("dropping stdin JSON-RPC line exceeding %d bytes", maxAttachBodyBytes)
			} else if len(line) > 0 {
				lines <- readResult{line: line}
			}
			if err != nil {
				lines <- readResult{err: err}
				return
			}
		}
	}()

	for {
		select {
		case <-runCtx.Done():
			return nil
		case res, ok := <-lines:
			if !ok {
				return nil
			}
			if len(res.line) > 0 {
				trimmed := bytes.TrimSpace(res.line)
				if len(trimmed) > 0 {
					if hErr := b.handleStdinLine(runCtx, trimmed); hErr != nil {
						return hErr
					}
				}
			}
			if res.err != nil {
				if errors.Is(res.err, io.EOF) {
					return nil
				}
				return res.err
			}
		}
	}
}

func (b *acpStdioAttachBridge) writeStdout(payload []byte) error {
	b.outMu.Lock()
	defer b.outMu.Unlock()
	line := make([]byte, len(payload)+1)
	copy(line, payload)
	line[len(payload)] = '\n'
	_, err := b.out.Write(line)
	return err
}

func (b *acpStdioAttachBridge) writeJSON(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return b.writeStdout(raw)
}

func (b *acpStdioAttachBridge) handleStdinLine(ctx context.Context, line []byte) error {
	var env struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(line, &env); err != nil {
		return nil
	}

	// IDE response to a forwarded session/request_permission prompt.
	if env.Method == "" && len(env.ID) > 0 {
		var idStr string
		if err := json.Unmarshal(env.ID, &idStr); err == nil && strings.HasPrefix(idStr, acpPermBridgeIDPrefix) {
			permID := strings.TrimPrefix(idStr, acpPermBridgeIDPrefix)
			b.mu.Lock()
			delete(b.openPerms, permID)
			b.mu.Unlock()
			if err := b.forwardPermissionResolution(ctx, permID, env.Result, env.Error); err != nil {
				b.logErr("permission resolution failed for %s: %v", permID, err)
			}
		}
		return nil
	}

	switch env.Method {
	case "initialize":
		// Probe remote box up front so auth/connectivity/gateway-mode errors
		// surface clearly during IDE initialize instead of later on prompt.
		info, err := b.fetchRemoteInfo(ctx)
		if err != nil {
			return b.writeJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      env.ID,
				"error": map[string]any{
					"code":    -32000,
					"message": err.Error(),
				},
			})
		}
		b.mu.Lock()
		b.remoteInfo = info
		b.mu.Unlock()
		return b.writeJSON(map[string]any{
			"jsonrpc": "2.0",
			"id":      env.ID,
			"result": map[string]any{
				"protocolVersion": 1,
				"agentInfo": map[string]any{
					"name":    "agentmesh-acp-bridge (" + info.GetServiceName() + ")",
					"version": "1.0.0",
				},
				"agentCapabilities": map[string]any{
					"loadSession": true,
				},
			},
		})

	case "session/list":
		info, err := b.fetchRemoteInfo(ctx)
		if err != nil {
			return b.writeJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      env.ID,
				"error":   map[string]any{"code": -32000, "message": err.Error()},
			})
		}
		sessions := make([]map[string]any, 0, len(info.GetSessions()))
		for _, s := range info.GetSessions() {
			sessions = append(sessions, map[string]any{
				"sessionId": s.GetSessionId(),
				"cwd":       s.GetCwd(),
				"title":     s.GetTitle(),
			})
		}
		return b.writeJSON(map[string]any{
			"jsonrpc": "2.0",
			"id":      env.ID,
			"result": map[string]any{
				"sessions": sessions,
			},
		})

	case "session/new", "session/load":
		var p struct {
			CWD       string `json:"cwd"`
			SessionID string `json:"sessionId"`
		}
		_ = json.Unmarshal(env.Params, &p)

		b.mu.Lock()
		pinnedID := b.sessionID
		info := b.remoteInfo
		b.mu.Unlock()

		targetID := ""
		if env.Method == "session/load" {
			targetID = strings.TrimSpace(p.SessionID)
			if targetID == "" {
				targetID = pinnedID
			}
		} else if pinnedID != "" && !b.sseStarted {
			// When launched with --session, the first IDE session/new attaches to that session.
			targetID = pinnedID
		}

		if targetID != "" {
			latestInfo, err := b.fetchRemoteInfo(ctx)
			if err != nil {
				return b.writeJSON(map[string]any{
					"jsonrpc": "2.0",
					"id":      env.ID,
					"error":   map[string]any{"code": -32000, "message": err.Error()},
				})
			}
			var found *api.ACPSessionSummary
			for _, s := range latestInfo.GetSessions() {
				if s.GetSessionId() == targetID {
					found = s
					break
				}
			}
			if found == nil {
				return b.writeJSON(map[string]any{
					"jsonrpc": "2.0",
					"id":      env.ID,
					"error":   map[string]any{"code": -32002, "message": fmt.Sprintf("remote ACP session %q not found", targetID)},
				})
			}
			b.mu.Lock()
			b.sessionID = targetID
			b.remoteInfo = latestInfo
			b.mu.Unlock()
			b.ensureSSE(ctx, targetID, found)
			return b.writeJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      env.ID,
				"result": map[string]any{
					"sessionId": targetID,
				},
			})
		}

		cwd := strings.TrimSpace(b.defaultCWD)
		if cwd == "" {
			cwd = chooseRemoteCWD(strings.TrimSpace(p.CWD), info)
		}
		created, err := b.createRemoteSession(ctx, cwd)
		if err != nil {
			return b.writeJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      env.ID,
				"error": map[string]any{
					"code":    -32000,
					"message": err.Error(),
				},
			})
		}
		sid := created.GetSession().GetSessionId()
		b.mu.Lock()
		b.sessionID = sid
		b.mu.Unlock()
		b.ensureSSE(ctx, sid, created.GetSession())

		// Preserve child's native modes/models/configOptions while presenting the supervisor sessionId.
		resMap := map[string]any{"sessionId": sid}
		if rawNew := strings.TrimSpace(created.GetSessionNewResultJson()); rawNew != "" {
			var childRes map[string]any
			if json.Unmarshal([]byte(rawNew), &childRes) == nil && childRes != nil {
				childRes["sessionId"] = sid
				resMap = childRes
			}
		}
		return b.writeJSON(map[string]any{
			"jsonrpc": "2.0",
			"id":      env.ID,
			"result":  resMap,
		})

	case "session/cancel":
		b.mu.Lock()
		sid := b.sessionID
		b.mu.Unlock()
		if sid == "" {
			return nil
		}
		if err := b.cancelRemoteTurn(ctx, sid); err != nil {
			b.logErr("cancel turn failed: %v", err)
		}
		return nil

	default:
		b.mu.Lock()
		sid := b.sessionID
		b.mu.Unlock()
		if sid == "" {
			if len(env.ID) > 0 {
				return b.writeJSON(map[string]any{
					"jsonrpc": "2.0",
					"id":      env.ID,
					"error":   map[string]any{"code": -32002, "message": "no active ACP session attached"},
				})
			}
			return nil
		}
		b.ensureSSE(ctx, sid, nil)
		// Run RPC asynchronously so permission responses can arrive on stdin while a turn runs.
		payloadCopy := append([]byte(nil), line...)
		idCopy := append(json.RawMessage(nil), env.ID...)
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			respRaw, err := b.sendRemoteRPC(ctx, sid, payloadCopy)
			if err != nil {
				if len(idCopy) > 0 {
					_ = b.writeJSON(map[string]any{
						"jsonrpc": "2.0",
						"id":      idCopy,
						"error":   map[string]any{"code": -32000, "message": err.Error()},
					})
				}
				return
			}
			if len(respRaw) > 0 {
				_ = b.writeStdout(respRaw)
			}
		}()
		return nil
	}
}

func chooseRemoteCWD(ideCWD string, info *api.ACPServiceInfoResponse) string {
	if info == nil || len(info.GetAllowedRoots()) == 0 {
		return ideCWD
	}
	for _, root := range info.GetAllowedRoots() {
		if ideCWD == root || strings.HasPrefix(ideCWD, strings.TrimRight(root, "/")+"/") {
			return ideCWD
		}
	}
	if len(info.GetAllowedRoots()) == 1 {
		return info.GetAllowedRoots()[0]
	}
	return ideCWD
}

func (b *acpStdioAttachBridge) applyHeaders(req *http.Request) {
	if b.apiToken != "" {
		req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+b.apiToken)
	}
	if b.pairCode != "" {
		req.Header.Set(acp.HeaderPairCode, b.pairCode)
	}
}

func (b *acpStdioAttachBridge) fetchRemoteInfo(ctx context.Context) (*api.ACPServiceInfoResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.remoteBase+"/acp/v1/info", nil)
	if err != nil {
		return nil, err
	}
	b.applyHeaders(req)
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connecting to remote ACP box: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxAttachBodyBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("remote ACP info failed (%s): %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	var out api.ACPServiceInfoResponse
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (b *acpStdioAttachBridge) createRemoteSession(ctx context.Context, cwd string) (*api.ACPCreateSessionResponse, error) {
	body, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&api.ACPCreateSessionRequest{
		AgentId: b.agentID,
		Cwd:     cwd,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.remoteBase+"/acp/v1/sessions", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	b.applyHeaders(req)
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxAttachBodyBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("remote create session failed (%s): %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	var out api.ACPCreateSessionResponse
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (b *acpStdioAttachBridge) cancelRemoteTurn(ctx context.Context, sessionID string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		b.remoteBase+"/acp/v1/sessions/"+url.PathEscape(sessionID)+"/cancel", nil)
	if err != nil {
		return err
	}
	b.applyHeaders(req)
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("remote cancel failed (%s)", resp.Status)
	}
	return nil
}

func (b *acpStdioAttachBridge) sendRemoteRPC(ctx context.Context, sessionID string, payload []byte) ([]byte, error) {
	reqBody, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&api.ACPRPCRequest{
		SessionId:      sessionID,
		JsonrpcPayload: payload,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		b.remoteBase+"/acp/v1/sessions/"+url.PathEscape(sessionID)+"/rpc", bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	b.applyHeaders(req)
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxAttachBodyBytes))
	var out api.ACPRPCResponse
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, &out); err != nil {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("remote RPC failed (%s): %s", resp.Status, strings.TrimSpace(string(raw)))
		}
		return nil, err
	}
	if out.GetErrorMessage() != "" {
		return nil, errors.New(out.GetErrorMessage())
	}
	return out.GetJsonrpcPayload(), nil
}

func (b *acpStdioAttachBridge) forwardPermissionResolution(ctx context.Context, permID string, resultRaw, errRaw json.RawMessage) error {
	b.mu.Lock()
	sid := b.sessionID
	b.mu.Unlock()
	if sid == "" {
		return nil
	}
	cancelled := len(errRaw) > 0 && string(bytes.TrimSpace(errRaw)) != "null"
	var optionID string
	if !cancelled && len(resultRaw) > 0 {
		var parsed struct {
			Outcome struct {
				Outcome  string `json:"outcome"`
				OptionID string `json:"optionId"`
			} `json:"outcome"`
		}
		if err := json.Unmarshal(resultRaw, &parsed); err == nil {
			if parsed.Outcome.Outcome == "cancelled" || parsed.Outcome.OptionID == "" {
				cancelled = true
			} else {
				optionID = parsed.Outcome.OptionID
			}
		}
	}
	body, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&api.ACPResolvePermissionRequest{
		SessionId:    sid,
		PermissionId: permID,
		OptionId:     optionID,
		Cancelled:    cancelled,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		fmt.Sprintf("%s/acp/v1/sessions/%s/permissions/%s", b.remoteBase, url.PathEscape(sid), url.PathEscape(permID)),
		bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	b.applyHeaders(req)
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("remote resolve permission failed (%s): %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (b *acpStdioAttachBridge) ensureSSE(ctx context.Context, sessionID string, initialSummary *api.ACPSessionSummary) {
	b.mu.Lock()
	if b.sseStarted {
		b.mu.Unlock()
		return
	}
	b.sseStarted = true
	sseCtx, cancel := context.WithCancel(ctx)
	b.sseCancel = cancel
	b.mu.Unlock()

	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		b.streamEventsLoop(sseCtx, sessionID, initialSummary)
	}()
}

func (b *acpStdioAttachBridge) streamEventsLoop(ctx context.Context, sessionID string, initialSummary *api.ACPSessionSummary) {
	// Track which historical permissions are still pending at attach time so we
	// never re-pop already-resolved dialogs during history replay.
	initialCutoffSeq := uint64(0)
	pendingAtAttach := map[string]bool{}
	if initialSummary != nil {
		initialCutoffSeq = initialSummary.GetLastSeq()
		for _, p := range initialSummary.GetPendingPermissions() {
			pendingAtAttach[p.GetPermissionId()] = true
		}
	}

	backoff := 250 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		b.mu.Lock()
		cursor := b.lastSeq
		b.mu.Unlock()

		evURL := fmt.Sprintf("%s/acp/v1/sessions/%s/events?after_seq=%d", b.remoteBase, url.PathEscape(sessionID), cursor)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, evURL, nil)
		if err != nil {
			return
		}
		req.Header.Set("Accept", "text/event-stream")
		b.applyHeaders(req)
		resp, err := b.client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			b.logErr("SSE connect error (retrying in %s): %v", backoff, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 5*time.Second {
				backoff *= 2
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			b.logErr("SSE returned %s: %s", resp.Status, strings.TrimSpace(string(raw)))
			if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 5*time.Second {
				backoff *= 2
			}
			continue
		}

		backoff = 250 * time.Millisecond
		br := bufio.NewReaderSize(resp.Body, 64*1024)
		for {
			lineBytes, truncated, rErr := readAttachBoundedLine(br, maxAttachBodyBytes)
			if !truncated && len(lineBytes) > 0 {
				line := string(lineBytes)
				if strings.HasPrefix(line, "data:") {
					data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
					if data != "" {
						var ev api.ACPEvent
						if uErr := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(data), &ev); uErr == nil {
							b.mu.Lock()
							if ev.GetSeq() > b.lastSeq {
								b.lastSeq = ev.GetSeq()
							}
							b.mu.Unlock()
							b.emitEventToIDE(sessionID, &ev, initialCutoffSeq, pendingAtAttach)
						}
					}
				}
			}
			if rErr != nil {
				break
			}
		}
		_ = resp.Body.Close()
		if ctx.Err() != nil {
			return
		}
		// Refresh session status before reconnecting; stop if session exited cleanly.
		if info, err := b.fetchRemoteInfo(ctx); err == nil {
			for _, s := range info.GetSessions() {
				if s.GetSessionId() == sessionID {
					st := s.GetStatus()
					if st == api.ACPSessionStatus_ACP_SESSION_STATUS_EXITED || st == api.ACPSessionStatus_ACP_SESSION_STATUS_ERROR {
						return
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
	}
}

func (b *acpStdioAttachBridge) emitEventToIDE(sessionID string, ev *api.ACPEvent, initialCutoffSeq uint64, pendingAtAttach map[string]bool) {
	switch ev.GetKind() {
	case api.ACPEventKind_ACP_EVENT_KIND_USER_PROMPT:
		if text := extractPromptText(ev.GetJsonrpcPayload()); text != "" {
			_ = b.writeJSON(map[string]any{
				"jsonrpc": "2.0",
				"method":  "session/update",
				"params": map[string]any{
					"sessionId": sessionID,
					"update": map[string]any{
						"sessionUpdate": "user_message_chunk",
						"content": map[string]any{
							"type": "text",
							"text": text,
						},
					},
				},
			})
		}

	case api.ACPEventKind_ACP_EVENT_KIND_SESSION_UPDATE:
		if len(ev.GetJsonrpcPayload()) > 0 {
			_ = b.writeStdout(rewriteSessionIDInUpdate(ev.GetJsonrpcPayload(), sessionID))
		}

	case api.ACPEventKind_ACP_EVENT_KIND_PERMISSION_REQUESTED:
		perm := ev.GetPermission()
		if perm == nil {
			return
		}
		// Skip historical permissions that were already resolved before this IDE attached.
		if initialCutoffSeq > 0 && ev.GetSeq() <= initialCutoffSeq && !pendingAtAttach[perm.GetPermissionId()] {
			return
		}
		b.mu.Lock()
		if b.openPerms[perm.GetPermissionId()] {
			b.mu.Unlock()
			return
		}
		b.openPerms[perm.GetPermissionId()] = true
		b.mu.Unlock()

		var paramsObj map[string]any
		if rawParams := strings.TrimSpace(perm.GetRawParamsJson()); rawParams != "" {
			_ = json.Unmarshal([]byte(rawParams), &paramsObj)
		}
		if paramsObj == nil {
			paramsObj = map[string]any{}
			if perm.GetToolCallJson() != "" {
				var tc any
				if json.Unmarshal([]byte(perm.GetToolCallJson()), &tc) == nil && tc != nil {
					paramsObj["toolCall"] = tc
				}
			}
			if perm.GetOptionsJson() != "" {
				var opts any
				if json.Unmarshal([]byte(perm.GetOptionsJson()), &opts) == nil && opts != nil {
					paramsObj["options"] = opts
				}
			}
		}
		paramsObj["sessionId"] = sessionID
		_ = b.writeJSON(map[string]any{
			"jsonrpc": "2.0",
			"id":      acpPermBridgeIDPrefix + perm.GetPermissionId(),
			"method":  "session/request_permission",
			"params":  paramsObj,
		})

	case api.ACPEventKind_ACP_EVENT_KIND_PERMISSION_RESOLVED:
		perm := ev.GetPermission()
		if perm == nil {
			return
		}
		b.mu.Lock()
		wasOpen := b.openPerms[perm.GetPermissionId()]
		delete(b.openPerms, perm.GetPermissionId())
		b.mu.Unlock()
		if wasOpen {
			// Dismiss open IDE approval dialog if resolved remotely (e.g. from phone).
			_ = b.writeJSON(map[string]any{
				"jsonrpc": "2.0",
				"method":  "$/cancel_request",
				"params": map[string]any{
					"id": acpPermBridgeIDPrefix + perm.GetPermissionId(),
				},
			})
		}
	}
}

func extractPromptText(raw []byte) string {
	var env struct {
		Params struct {
			Prompt []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"prompt"`
		} `json:"params"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return ""
	}
	var parts []string
	for _, blk := range env.Params.Prompt {
		if blk.Text != "" {
			parts = append(parts, blk.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func rewriteSessionIDInUpdate(raw []byte, sessionID string) []byte {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return raw
	}
	if params, ok := m["params"].(map[string]any); ok {
		params["sessionId"] = sessionID
		if out, err := json.Marshal(m); err == nil {
			return out
		}
	}
	return raw
}

func readAttachBoundedLine(br *bufio.Reader, limit int) (line []byte, truncated bool, err error) {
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
			for errors.Is(rErr, bufio.ErrBufferFull) {
				_, rErr = br.ReadSlice('\n')
			}
			return buf, true, rErr
		}
		if !errors.Is(rErr, bufio.ErrBufferFull) {
			return buf, false, rErr
		}
	}
}
