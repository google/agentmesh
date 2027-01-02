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
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/logging"
	"github.com/google/agentmesh/internal/node"
	"github.com/google/agentmesh/internal/pprofserver"
	"github.com/google/agentmesh/internal/secrets"
	"github.com/google/agentmesh/internal/tlsconfig"
	"github.com/google/agentmesh/internal/version"
	golog "github.com/ipfs/go-log/v2"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/mattn/go-isatty"
	"github.com/multiformats/go-multiaddr"
	madns "github.com/multiformats/go-multiaddr-dns"
	"github.com/spf13/cobra"
)

func init() {
	if dnsServer := os.Getenv("AGENTMESH_TEST_DNS_SERVER"); dnsServer != "" {
		customResolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 5 * time.Second}
				return d.DialContext(ctx, "udp", dnsServer)
			},
		}
		net.DefaultResolver = customResolver
		madns.DefaultResolver, _ = madns.NewResolver(madns.WithDefaultResolver(customResolver))
	}
}

var (
	controlPlaneAddr             string
	joinFlag                     bool
	jwtFlag                      string
	jwtPathFlag                  string
	bootstrapTokenFlag           string
	clientIDFlag                 string
	clientSecretFlag             string
	controlPlanePublicKeyFlag    string
	bindAddrFlag                 string
	metricsAddrFlag              string
	pprofAddrFlag                string
	socketPathFlag               string
	discoveryIntervalFlag        string
	listenAddrs                  []string
	enableRelayFlag              bool
	configFile                   string
	oidcIssuerFlag               string
	deviceAuthURLFlag            string
	audienceFlag                 string
	dataDirFlag                  string
	headlessFlag                 bool
	authModeFlag                 string
	insecureControlPlaneFlag     bool
	caCertFlag                   string
	daemonizeFlag                bool
	resetAllFlag                 bool
	assumeYesFlag                bool
	offlineAccessFlag            bool
	logLevelFlag                 string
	logFormatFlag                string
	keyGracePeriodFlag           time.Duration
	allowLoopbackFlag            bool
	announcePrivateFlag          bool
	reachabilityFlag             string
	routersFlag                  int
	routerSelectorFlags          []string
	routerPreferFlags            []string
	monitorBootstrapFlag         time.Duration
	monitorCheckIntervalFlag     time.Duration
	autoRelayMinIntervalFlag     time.Duration
	autoRelayBootDelayFlag       time.Duration
	autoRelayBackoffFlag         time.Duration
	routerConnectTimeoutFlag     time.Duration
	apiTokenFlag                 string
	apiTokenPathFlag             string
	bootstrapTokenPathFlag       string
	clientSecretPathFlag         string
	tlsCertFlag                  string
	tlsKeyFlag                   string
	tlsCAFlag                    string
	dhtLookupLimitFlag           int
	discoveryConcurrencyFlag     int
	backendProbeTimeoutFlag      time.Duration
	secretsDirFlag               string
	controlPlaneSyncIntervalFlag time.Duration
	cloudProviderFlag            string
	fipsFlag                     bool
)

var logger = golog.Logger("agentmesh-node-cli")

// resolveSecretFlag folds a --<name>-path file variant into its value flag
// and warns when the secret was passed on the command line, where it leaks
// via /proc/<pid>/cmdline, shell history, and pod specs.
func resolveSecretFlag(name, value, path string) string {
	if value != "" {
		logger.Warnw("Secret passed on the command line; prefer the -path flag", "flag", "--"+name, "use_instead", "--"+name+"-path")
	}
	secret, err := secrets.Resolve(name, value, path)
	if err != nil {
		logger.Fatalf("%v", err)
	}
	return secret
}

// resolveDaemonSecret resolves a secret that lives for the daemon's whole
// lifetime: file (recommended) or environment variable, never a flag value.
func resolveDaemonSecret(name, path, envVar string) string {
	secret, err := secrets.FromPathOrEnv(name, path, envVar)
	if err != nil {
		logger.Fatalf("%v", err)
	}
	return secret
}

// isInteractiveTerminal reports whether stdin is a real terminal (not just a
// character device like /dev/null), so --join knows it can safely block on
// an interactive OIDC login prompt.
func isInteractiveTerminal() bool {
	fd := os.Stdin.Fd()
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

// defaultControlPlane resolves which control plane to use when none was
// explicitly passed: the previously stored one, or "" when this node has
// never been pointed at a mesh (joining then requires --control-plane).
func defaultControlPlane(store *node.Store, explicit string) string {
	if explicit != "" {
		return explicit
	}
	if h, err := store.LoadControlPlaneURL(); err == nil && h != "" {
		return h
	}
	return ""
}

// isYesResponse reports whether a raw prompt answer is an explicit "y"/"yes"
// (case/whitespace-insensitive). Anything else, including a blank answer, is
// a "no".
func isYesResponse(response string) bool {
	switch strings.ToLower(strings.TrimSpace(response)) {
	case "y", "yes":
		return true
	default:
		return false
	}
}

// joinAction is the outcome of deciding what "--join" should do, given the
// node's current identity state and how it was invoked. Deciding this is
// pure/side-effect-free so it can be unit tested directly, instead of only
// through slow end-to-end runs of the CLI across every flag combination.
type joinAction int

const (
	// joinSkip: a usable identity is already stored; --join is a no-op.
	joinSkip joinAction = iota
	// joinFatalMismatchNoTTY: --control-plane conflicts with the stored
	// mesh and there's no terminal to confirm switching; must fail fast.
	joinFatalMismatchNoTTY
	// joinFallbackNoTTY: no usable identity and no terminal to run an
	// interactive login; fall back to the unauthenticated MCP sidecar.
	joinFallbackNoTTY
	// joinNeedsConfirmSwitch: --control-plane conflicts with the stored
	// mesh; an interactive terminal must confirm resetting and rejoining.
	joinNeedsConfirmSwitch
	// joinNeedsControlPlane: no explicit or stored control plane; the
	// user must pass --control-plane for the mesh this node should join.
	joinNeedsControlPlane
	// joinProceed: enough is known to go straight to interactiveJoin.
	joinProceed
)

// decideJoinAction is the decision table behind "--join": given the node's
// identity state (identityExists, hasPubKey), whether stdin is a real
// terminal, and the explicit vs. stored control planes, it picks exactly one
// of the joinAction outcomes above. It has no side effects.
func decideJoinAction(identityExists, hasPubKey, interactive bool, controlPlaneAddr, stored string) joinAction {
	mismatched := identityExists && controlPlaneAddr != "" && stored != "" &&
		!controlPlanesMatch(controlPlaneAddr, stored)
	hasUsableIdentity := identityExists && hasPubKey && !mismatched

	switch {
	case hasUsableIdentity:
		return joinSkip
	case mismatched && !interactive:
		return joinFatalMismatchNoTTY
	case !interactive:
		return joinFallbackNoTTY
	case mismatched:
		return joinNeedsConfirmSwitch
	case controlPlaneAddr == "" && stored == "":
		return joinNeedsControlPlane
	default:
		return joinProceed
	}
}

// bootstrapRunAction is the outcome of deciding what a run whose only
// credential is a bootstrap token should do with the identity already in the
// store. Like joinAction it is decided without side effects.
type bootstrapRunAction int

const (
	// bootstrapEnroll: there is no complete stored identity for a known
	// control plane, so the token is spent on enrollment.
	bootstrapEnroll bootstrapRunAction = iota
	// bootstrapReuseStored: take the stored-identity path and leave the
	// token unused, so a fixed command line (systemd, a container spec)
	// restarts after its single-use token is spent. A --control-plane for
	// another mesh without --join also lands here, and that path fails
	// closed on the mismatch rather than enrolling over the identity.
	bootstrapReuseStored
	// bootstrapFatalMismatchNoTTY: --join asks to switch to another mesh
	// and there is no terminal to confirm it, the same as joinFatalMismatchNoTTY.
	bootstrapFatalMismatchNoTTY
	// bootstrapConfirmSwitch: --join asks to switch to another mesh; a
	// terminal confirms, the stored identity is reset, and the token enrolls.
	bootstrapConfirmSwitch
)

// decideBootstrapRun picks the bootstrapRunAction for a run with a bootstrap
// token, given the node's identity state (identityExists, hasPubKey), whether
// --join was passed, whether stdin is a real terminal, and the explicit vs.
// stored control planes. It has no side effects.
func decideBootstrapRun(identityExists, hasPubKey, join, interactive bool, controlPlaneAddr, stored string) bootstrapRunAction {
	switch {
	case !identityExists || !hasPubKey || stored == "":
		return bootstrapEnroll
	case controlPlaneAddr == "" || controlPlanesMatch(controlPlaneAddr, stored) || !join:
		return bootstrapReuseStored
	case !interactive:
		return bootstrapFatalMismatchNoTTY
	default:
		return bootstrapConfirmSwitch
	}
}

// meshSwitchNeedsTerminal is the error for a --join that would switch this
// node to another mesh when there is no terminal to confirm it.
func meshSwitchNeedsTerminal(controlPlaneAddr, stored string) error {
	return fmt.Errorf("--control-plane %q does not match the mesh this node is enrolled with (%s); switching meshes needs to be confirmed interactively. Run %q first, or re-run this interactively", controlPlaneAddr, stored, "agentmesh-node reset")
}

// confirmMeshSwitch asks on the terminal before this node leaves the mesh it
// is enrolled with (stored) for target, and clears the stored identity once
// the OS managed policy allows the switch and the user agrees.
func confirmMeshSwitch(store *node.Store, mp *api.ManagedPolicy, stored, target string) error {
	if err := checkManagedMeshSwitchAllowed(mp, stored, target); err != nil {
		return err
	}
	fmt.Printf("This node is currently enrolled with %s. Switching to %s replaces its stored identity (keeping the same PeerID). Continue? [y/N]: ", stored, target)
	resp, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if !isYesResponse(resp) {
		return errors.New("aborted: not switching meshes")
	}
	if err := store.ResetMeshIdentity(); err != nil {
		return fmt.Errorf("failed to reset stored identity: %w", err)
	}
	return nil
}

// controlPlanesMatch reports whether two control plane addresses name the
// same mesh. URLs are compared as api.ControlPlaneURLMatches does (scheme and
// host case, default ports, a trailing dot, trailing slashes); an address
// that is not a URL, such as a multiaddr, is compared after
// normalizeControlPlaneURL.
func controlPlanesMatch(a, b string) bool {
	return api.ControlPlaneURLMatches(a, b) || normalizeControlPlaneURL(a) == normalizeControlPlaneURL(b)
}

// normalizeControlPlaneURL adds the https:// scheme if missing (matching an
// existing http:// or https:// in any case) and drops any trailing slash.
func normalizeControlPlaneURL(url string) string {
	if !hasPrefixFold(url, "http://") && !hasPrefixFold(url, "https://") {
		url = "https://" + url
	}
	return strings.TrimSuffix(url, "/")
}

// hasPrefixFold reports whether s begins with prefix, ignoring ASCII case.
func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// parseRouterAddrs keeps the stored router addresses that still parse.
func parseRouterAddrs(addrs []string) []multiaddr.Multiaddr {
	out := make([]multiaddr.Multiaddr, 0, len(addrs))
	for _, s := range addrs {
		ma, err := multiaddr.NewMultiaddr(s)
		if err != nil {
			logger.Warnw("Ignoring stored router address", "address", s, "error", err)
			continue
		}
		out = append(out, ma)
	}
	return out
}

// interactiveJoin discovers a control plane's OIDC settings and completes an
// interactive browser/device-code login against it. Shared by "join" and
// "run --join"; targetControlPlane must already be a normalized URL. When store
// is nil and --offline-access is requested, a temporary store captures the
// refresh token so daemon-assisted join can pass it to the running daemon.
func interactiveJoin(ctx context.Context, store *node.Store, targetControlPlane string) (string, *api.ControlPlaneInfoResponse, string, error) {
	loginStore := store
	var tmpStore *node.Store
	if loginStore == nil && offlineAccessFlag {
		tmpDir, mkErr := os.MkdirTemp("", "agentmesh-join-*")
		if mkErr != nil {
			return "", nil, "", fmt.Errorf("creating temporary login store: %w", mkErr)
		}
		defer func() { _ = os.RemoveAll(tmpDir) }()
		var openErr error
		tmpStore, openErr = node.NewStore(tmpDir)
		if openErr != nil {
			return "", nil, "", fmt.Errorf("opening temporary login store: %w", openErr)
		}
		defer func() { _ = tmpStore.Close() }()
		loginStore = tmpStore
	}
	dummyNode := &node.AgentMeshNode{Store: loginStore}

	fmt.Printf("Discovering control plane info from %s...\n", targetControlPlane)
	info, err := node.FetchControlPlaneInfo(ctx, targetControlPlane)
	if err != nil {
		return "", nil, "", fmt.Errorf("failed to discover control plane info: %w", err)
	}

	fmt.Printf("OIDC Issuer discovered: %s\n", info.OidcIssuer)
	fmt.Printf("Client ID discovered: %s\n", info.ClientId)

	logger.Info("Discovering OIDC endpoints...")
	endpoints, err := dummyNode.DiscoverEndpointsWithDevice(ctx, info.OidcIssuer)
	if err != nil {
		return "", nil, "", fmt.Errorf("failed to discover OIDC endpoints: %w", err)
	}
	deviceAuthURL := endpoints.DeviceAuthURL
	if deviceAuthURLFlag != "" {
		deviceAuthURL = deviceAuthURLFlag
	}

	mode, err := node.ParseAuthMode(authModeFlag)
	if err != nil {
		return "", nil, "", fmt.Errorf("invalid --auth-mode: %w", err)
	}

	jwtStr, err := dummyNode.InteractiveLoginWithMode(ctx, endpoints.AuthURL, endpoints.TokenURL, deviceAuthURL, info.ClientId, info.Audience, offlineAccessFlag, headlessFlag, mode)
	if err != nil {
		return "", nil, "", fmt.Errorf("failed to get token: %w", err)
	}
	var refreshTok string
	if loginStore != nil {
		refreshTok, _ = loginStore.LoadRefreshToken()
	}
	return jwtStr, info, refreshTok, nil
}

func main() {
	rootCmd := &cobra.Command{
		Use:     "agentmesh-node",
		Short:   "Agent Mesh Node",
		Version: version.FullString(),
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			fipsRequired, err := fipsmode.ResolveFlag(fipsFlag)
			if err != nil {
				return err
			}
			if err := fipsmode.Validate(fipsRequired); err != nil {
				return err
			}
			node.SetAllowInsecureControlPlane(insecureControlPlaneFlag)
			if err := node.SetCACertPath(caCertFlag); err != nil {
				return err
			}
			// The stored URL is checked at request time by the same policy;
			// this only turns a flag-supplied URL into an immediate error.
			if controlPlaneAddr != "" {
				normalized := normalizeControlPlaneURL(controlPlaneAddr)
				if err := tlsconfig.ValidateCACertURL(caCertFlag, normalized); err != nil {
					return err
				}
				return api.ValidateControlPlaneTransport(normalized, insecureControlPlaneFlag)
			}
			return nil
		},
	}

	// RUN COMMAND: Start the Mesh
	runCmd := &cobra.Command{
		Use:   "run",
		Short: "Start the mesh node",
		Run: func(cmd *cobra.Command, args []string) {
			ctx := cmd.Context()
			if daemonizeFlag {
				if err := daemonizeRun(resolveSocketPath(cmd)); err != nil {
					fmt.Fprintln(os.Stderr, err)
					os.Exit(1)
				}
				return
			}
			// Duplicate logs to the ring buffer served by /debug/logs.
			logging.Setup(logging.Options{Level: logLevelFlag, Format: logFormatFlag, RingBuffer: true})
			logger.Infof("Agent Mesh Node starting (version=%s, fips: %s)", version.String(), fipsmode.Summary())

			apiTokenFlag = resolveDaemonSecret("api-token", apiTokenPathFlag, "AGENTMESH_API_TOKEN")
			bootstrapTokenFlag = resolveSecretFlag("bootstrap-token", bootstrapTokenFlag, bootstrapTokenPathFlag)
			clientSecretFlag = resolveDaemonSecret("client-secret", clientSecretPathFlag, "AGENTMESH_CLIENT_SECRET")
			if jwtFlag != "" {
				logger.Warn("--jwt passes a secret on the command line; prefer --jwt-path")
			}

			store, err := node.NewStore(resolveDataDir())
			if err != nil {
				logger.Fatalf("Failed to open store: %v", err)
			}

			if err := node.EnableChildSubreaper(); err != nil {
				logger.Warnw("Unable to enable Linux child subreaper", "error", err.Error())
			}

			nodeConfig, err := node.LoadNodeConfig(configFile)
			if err != nil {
				logger.Fatalf("Failed to load node config: %v", err)
			}
			managedPolicy, err := node.LoadManagedPolicy(node.DefaultManagedPolicyPath)
			if err != nil {
				logger.Fatalf("Failed to load managed policy %s: %v", node.DefaultManagedPolicyPath, err)
			}
			storedCP, _ := store.LoadControlPlaneURL()
			if controlPlaneAddr != "" {
				if err := checkManagedControlPlane(managedPolicy, controlPlaneAddr); err != nil {
					logger.Fatalf("%v", err)
				}
			}
			if storedCP != "" {
				if err := checkManagedControlPlane(managedPolicy, storedCP); err != nil {
					logger.Fatalf("Stored mesh enrollment conflicts with OS managed policy: %v", err)
				}
			}
			if controlPlaneAddr == "" && storedCP == "" && managedPolicy != nil && strings.TrimSpace(managedPolicy.ControlPlaneURL) != "" {
				controlPlaneAddr = normalizeControlPlaneURL(managedPolicy.ControlPlaneURL)
			}
			if gatewayModeFlag != "" {
				parsedMode, mErr := api.ParseGatewayMode(gatewayModeFlag)
				if mErr != nil {
					logger.Fatalf("Invalid --mode %q: %v", gatewayModeFlag, mErr)
				}
				nodeConfig.Gateway.Mode = api.GatewayModeString(parsedMode)
			}
			wantLocalGateway := gatewayFlag || gatewayModeFlag != "" || nodeConfig.Gateway.Enabled || nodeConfig.Gateway.Mode != "" || len(nodeConfig.Gateway.Providers) > 0
			defer func() {
				if err := store.Close(); err != nil {
					logger.Errorw("Failed to close store", "error", err)
				}
			}()

			var controlPlanePubKey ed25519.PublicKey
			var routerAddrs []multiaddr.Multiaddr

			// What the last run left behind; the node itself pulls what the
			// control plane knows now before it starts (SyncControlPlane).
			storedPubKey, storedAddrs, err := store.LoadMeshConfig()
			if err != nil {
				logger.Warnw("Failed to load stored mesh config", "error", err)
			}
			if len(storedPubKey) > 0 {
				controlPlanePubKey = storedPubKey
				routerAddrs = parseRouterAddrs(storedAddrs)
			}

			if controlPlanePublicKeyFlag != "" {
				pubBytes, err := hex.DecodeString(strings.TrimSpace(controlPlanePublicKeyFlag))
				if err != nil {
					logger.Fatalf("Invalid control plane public key: %v", err)
				}
				controlPlanePubKey = pubBytes
			}

			var meshNode *node.AgentMeshNode

			var jwtStr string
			var controlPlaneInfo *api.ControlPlaneInfoResponse
			var liveTokenSource node.TokenSource

			if jwtFlag != "" {
				jwtStr = jwtFlag
			} else if jwtPathFlag != "" || oidcIssuerFlag != "" || cloudProviderFlag != "" {
				src, continuous, err := node.ResolveTokenSource(ctx, node.TokenSourceConfig{
					IssuerURL:     oidcIssuerFlag,
					ClientID:      clientIDFlag,
					ClientSecret:  clientSecretFlag,
					JWTPath:       jwtPathFlag,
					CloudProvider: cloudProviderFlag,
					Audience:      audienceFlag,
				})
				if err != nil {
					logger.Fatalf("Invalid token source configuration: %v", err)
				}
				if continuous {
					liveTokenSource = src
					jwtStr, err = src.FetchToken(ctx)
					if err != nil {
						logger.Fatalf("Failed to fetch platform JWT: %v", err)
					}
				}
			}

			if jwtStr == "" && bootstrapTokenFlag == "" && joinFlag {
				token, _ := store.LoadIdentity()
				identityExists := len(token) > 0
				stored, _ := store.LoadControlPlaneURL()
				mismatched := identityExists && controlPlaneAddr != "" && stored != "" && !controlPlanesMatch(controlPlaneAddr, stored)

				switch decideJoinAction(identityExists, len(controlPlanePubKey) > 0, isInteractiveTerminal(), controlPlaneAddr, stored) {
				case joinSkip:
					logger.Debug("--join set but a usable identity is already stored; ignoring")
				case joinFatalMismatchNoTTY:
					logger.Fatalf("%v", meshSwitchNeedsTerminal(controlPlaneAddr, stored))
				case joinFallbackNoTTY:
					logger.Warn("--join set but no interactive terminal available; falling back to out-of-band enrollment via the unauthenticated MCP sidecar")
				case joinNeedsConfirmSwitch:
					if err := confirmMeshSwitch(store, managedPolicy, stored, controlPlaneAddr); err != nil {
						logger.Fatalf("%v", err)
					}
					fallthrough
				case joinNeedsControlPlane, joinProceed:
					if !mismatched && identityExists && len(controlPlanePubKey) == 0 {
						logger.Warn("Stored identity is missing its control plane public key; re-joining")
					}
					if controlPlaneAddr == "" && stored == "" {
						logger.Fatal("No control plane specified: pass --control-plane <url> for the mesh this node should join.")
					}
					targetControlPlane := normalizeControlPlaneURL(defaultControlPlane(store, controlPlaneAddr))
					if err := tlsconfig.ValidateCACertURL(caCertFlag, targetControlPlane); err != nil {
						logger.Fatalf("Invalid --ca-cert configuration: %v", err)
					}
					jwtStr, controlPlaneInfo, _, err = interactiveJoin(ctx, store, targetControlPlane)
					if err != nil {
						logger.Fatalf("Failed to join: %v", err)
					}
					controlPlaneAddr = targetControlPlane
				}
			}

			routerSelector, err := api.ParseLabelFlags(routerSelectorFlags)
			if err != nil {
				logger.Fatalf("Invalid --router-selector: %v", err)
			}
			routerPrefer, err := api.ParseLabelFlags(routerPreferFlags)
			if err != nil {
				logger.Fatalf("Invalid --router-prefer: %v", err)
			}

			buildRuntimeNodeOptions := func(priv crypto.PrivKey, cpPub ed25519.PublicKey, rAddrs []multiaddr.Multiaddr) node.Options {
				return node.Options{
					PrivKey:                  priv,
					ControlPlanePubKey:       cpPub,
					RouterAddrs:              rAddrs,
					Store:                    store,
					DiscoveryInterval:        discoveryIntervalFlag,
					ListenAddrs:              listenAddrs,
					EnableRelay:              enableRelayFlag,
					NodeConfig:               nodeConfig,
					KeyGracePeriod:           keyGracePeriodFlag,
					AllowLoopback:            allowLoopbackFlag,
					AnnouncePrivateAddrs:     &announcePrivateFlag,
					Reachability:             node.Reachability(reachabilityFlag),
					Routers:                  routersFlag,
					RouterSelector:           routerSelector,
					RouterPrefer:             routerPrefer,
					MonitorBootstrap:         monitorBootstrapFlag,
					MonitorInterval:          monitorCheckIntervalFlag,
					AutoRelayMinInterval:     autoRelayMinIntervalFlag,
					FIPS:                     fipsFlag || fipsmode.Active(),
					AutoRelayBootDelay:       autoRelayBootDelayFlag,
					AutoRelayBackoff:         autoRelayBackoffFlag,
					RouterConnectTimeout:     routerConnectTimeoutFlag,
					RequiredRole:             api.RoleNode,
					ControlPlaneSyncInterval: controlPlaneSyncIntervalFlag,
					BootstrapTokenPath:       bootstrapTokenPathFlag,
					DHTLookupLimit:           dhtLookupLimitFlag,
					DiscoveryConcurrency:     discoveryConcurrencyFlag,
					BackendProbeTimeout:      backendProbeTimeoutFlag,
					SecretsDir:               secretsDirFlag,
					CACertPath:               caCertFlag,
					ManagedPolicy:            managedPolicy,
				}
			}

			attachMeshFromRequest := func(attachCtx context.Context, req *api.GatewayMeshAttachRequest) (*node.AgentMeshNode, error) {
				priv := node.GetOrGenerateKey(store)

				// Allow 1-click reconnect (e.g. from agentmesh-tray) using the already-stored
				// mesh identity when neither a new JWT nor a bootstrap token is supplied.
				if req.GetJwt() == "" && req.GetBootstrapToken() == "" {
					storedID, idErr := store.LoadIdentity()
					if idErr != nil || len(storedID) == 0 {
						return nil, fmt.Errorf("no stored mesh identity; run 'agentmesh-node join <control-plane-url>' first")
					}
					cpPub, addrs, cfgErr := store.LoadMeshConfig()
					if cfgErr != nil || len(cpPub) == 0 {
						return nil, fmt.Errorf("stored mesh configuration is incomplete; run 'agentmesh-node join <control-plane-url>'")
					}
					attached, err := node.NewAgentMeshNode(buildRuntimeNodeOptions(priv, cpPub, parseRouterAddrs(addrs)))
					if err != nil {
						return nil, fmt.Errorf("initializing reconnected mesh node: %w", err)
					}
					if err := attached.SyncControlPlane(attachCtx); err != nil {
						logger.Warnw("Control plane sync on reconnect failed (using stored config)", "error", err)
					}
					if err := attached.Start(attachCtx); err != nil {
						return nil, fmt.Errorf("starting reconnected mesh node: %w", err)
					}
					if nodeConfig != nil && len(nodeConfig.Services) > 0 {
						if err := attached.RegisterStaticServices(attachCtx, nodeConfig.Services); err != nil {
							logger.Warnw("Failed to register static services on reconnect", "error", err)
						}
					}
					attached.StartRenewalLoop(attachCtx, oidcIssuerFlag, clientIDFlag, clientSecretFlag, jwtPathFlag)
					return attached, nil
				}

				targetCP := normalizeControlPlaneURL(req.GetControlPlaneUrl())
				if targetCP == "" {
					return nil, fmt.Errorf("control_plane_url is required")
				}
				if err := api.ValidateControlPlaneTransport(targetCP, insecureControlPlaneFlag); err != nil {
					return nil, err
				}
				enrollCtx, enrollCancel := context.WithTimeout(attachCtx, 2*time.Minute)
				enrollNode, err := node.NewAgentMeshNode(buildRuntimeNodeOptions(priv, nil, nil))
				if err != nil {
					enrollCancel()
					return nil, fmt.Errorf("initializing enrollment node: %w", err)
				}
				if err := enrollNode.Start(enrollCtx); err != nil {
					enrollCancel()
					return nil, fmt.Errorf("starting enrollment node: %w", err)
				}
				if req.GetBootstrapToken() != "" {
					err = enrollNode.EnrollBootstrap(enrollCtx, targetCP, req.GetBootstrapToken())
				} else if req.GetJwt() != "" {
					err = enrollNode.EnrollWithRecovery(enrollCtx, targetCP, req.GetJwt())
				} else {
					err = fmt.Errorf("either jwt or bootstrap_token is required")
				}
				_ = enrollNode.Teardown()
				enrollCancel()
				if err != nil {
					return nil, fmt.Errorf("enrollment failed: %w", err)
				}
				if err := store.SaveControlPlaneURL(targetCP); err != nil {
					logger.Warnw("Failed to persist control plane URL after attach", "error", err)
				}
				persistAttachOIDCSession(store, req.GetOidcSession())
				cpPub, addrs, err := store.LoadMeshConfig()
				if err != nil {
					return nil, fmt.Errorf("loading mesh config after enrollment: %w", err)
				}
				attached, err := node.NewAgentMeshNode(buildRuntimeNodeOptions(priv, cpPub, parseRouterAddrs(addrs)))
				if err != nil {
					return nil, fmt.Errorf("initializing attached mesh node: %w", err)
				}
				if err := attached.SyncControlPlane(attachCtx); err != nil {
					logger.Warnw("Control plane sync after attach failed (using enrollment config)", "error", err)
				}
				if err := attached.Start(attachCtx); err != nil {
					return nil, fmt.Errorf("starting attached mesh node: %w", err)
				}
				if nodeConfig != nil && len(nodeConfig.Services) > 0 {
					if err := attached.RegisterStaticServices(attachCtx, nodeConfig.Services); err != nil {
						logger.Warnw("Failed to register static services on attach", "error", err)
					}
				}
				attached.StartRenewalLoop(attachCtx, oidcIssuerFlag, clientIDFlag, clientSecretFlag, jwtPathFlag)
				return attached, nil
			}

			// A bootstrap token is spent on enrollment, so on a restart the
			// identity it bought is reused rather than enrolling again.
			// JWT and continuous token sources keep enrolling as before.
			reuseStoredIdentity := false
			if jwtStr == "" && bootstrapTokenFlag != "" {
				token, _ := store.LoadIdentity()
				switch decideBootstrapRun(len(token) > 0, len(controlPlanePubKey) > 0, joinFlag, isInteractiveTerminal(), controlPlaneAddr, storedCP) {
				case bootstrapReuseStored:
					reuseStoredIdentity = true
				case bootstrapFatalMismatchNoTTY:
					logger.Fatalf("%v", meshSwitchNeedsTerminal(controlPlaneAddr, storedCP))
				case bootstrapConfirmSwitch:
					if err := confirmMeshSwitch(store, managedPolicy, storedCP, controlPlaneAddr); err != nil {
						logger.Fatalf("%v", err)
					}
					controlPlanePubKey, routerAddrs = nil, nil
				case bootstrapEnroll:
				}
			}

			if (jwtStr == "" && bootstrapTokenFlag == "") || reuseStoredIdentity {
				token, idErr := store.LoadIdentity()
				if idErr != nil && !errors.Is(idErr, node.ErrNoIdentity) {
					logger.Warnw("Failed to load stored identity", "error", idErr)
				}
				if len(token) == 0 {
					if wantLocalGateway {
						dataDir := resolveDataDir()
						if apiTokenFlag == "" && bindAddrFlag != "" && tlsCAFlag == "" {
							_, tokPath, tokErr := ensureDaemonToken(dataDir)
							if tokErr != nil {
								logger.Fatalf("Failed to ensure gateway API token: %v", tokErr)
							}
							if tokPath != "" {
								rawTok, rErr := os.ReadFile(tokPath) // #nosec G304 -- daemon token file inside dataDir
								if rErr != nil {
									logger.Fatalf("Failed to read gateway API token %s: %v", tokPath, rErr)
								}
								apiTokenFlag = strings.TrimSpace(string(rawTok))
								if apiTokenFlag == "" {
									logger.Fatalf("Gateway API token file %s is empty", tokPath)
								}
							}
						}
						rt, rtErr := node.NewGatewayRuntime(ctx, node.GatewayRuntimeOptions{
							DataDir:       dataDir,
							Store:         store,
							NodeConfig:    nodeConfig,
							ManagedPolicy: managedPolicy,
							AttachFn:      attachMeshFromRequest,
							UsePresets:    true,
							ProbeOllama:   true,
						})
						if rtErr != nil {
							logger.Fatalf("Failed to initialize local gateway runtime: %v", rtErr)
						}
						acpCtrl, acpErr := newACPController(rt)
						if acpErr != nil {
							_ = rt.Close(context.Background())
							logger.Fatalf("Failed to initialize ACP supervisor controller: %v", acpErr)
						}
						rt.SetACPController(acpCtrl)
						agentSrv, opSrv, srvErr := node.StartGatewaySidecarServer(rt, bindAddrFlag, resolveSocketPath(cmd), resolveOperatorSocketPath(cmd), apiTokenFlag, tlsCertFlag, tlsKeyFlag, tlsCAFlag)
						if srvErr != nil {
							_ = rt.Close(context.Background())
							logger.Fatalf("Failed to start gateway server: %v", srvErr)
						}
						defer func() {
							shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
							defer shutdownCancel()
							_ = agentSrv.Shutdown(shutdownCtx)
							if opSrv != nil {
								_ = opSrv.Shutdown(shutdownCtx)
							}
							_ = rt.Close(shutdownCtx)
						}()
						scheme := "http"
						if rt.BoundTLS {
							scheme = "https"
						}
						fmt.Printf("Agent Mesh Gateway Online (local-first).\nMode: %s\nEndpoint: %s://%s\nOperator Socket: %s\n",
							api.GatewayModeString(rt.Gateway().Mode()), scheme, rt.BoundHTTPAddr, rt.BoundOperatorSocketPath)
						<-ctx.Done()
						fmt.Println("Shutting down...")
						return
					}

					// Explicit-or-stored only: never suggest the public testnet
					// as a join target without the user's explicit ack.
					displayControlPlane := controlPlaneAddr
					if displayControlPlane == "" {
						if h, err := store.LoadControlPlaneURL(); err == nil && h != "" {
							displayControlPlane = h
						}
					}
					logger.Info("No identity found. Starting unauthenticated sidecar for enrollment over MCP...")
					unauthSrv, err := node.StartUnauthSidecarServer(displayControlPlane, bindAddrFlag, resolveSocketPath(cmd), tlsCertFlag, tlsKeyFlag)
					if err != nil {
						logger.Fatalf("Failed to start unauthenticated sidecar: %v", err)
					}
					defer func() {
						_ = unauthSrv.Close()
					}()
					<-ctx.Done()
					return
				}
				logger.Infoln("Using stored identity.")

				stored, _ := store.LoadControlPlaneURL()
				if controlPlaneAddr != "" {
					if stored != "" && !controlPlanesMatch(controlPlaneAddr, stored) {
						logger.Fatalf("--control-plane %q does not match the mesh this node's stored identity was enrolled with (%s). A node's identity is only valid for the mesh that issued it: re-run with --join to switch interactively (%q clears it non-interactively), rather than pointing this one at a different mesh.", controlPlaneAddr, stored, "agentmesh-node reset")
					}
				}
				if err := tlsconfig.ValidateCACertURL(caCertFlag, stored); err != nil {
					logger.Fatalf("%v (run %q and re-enroll against https://)", err, "agentmesh-node reset")
				}

				if len(controlPlanePubKey) == 0 {
					logger.Fatal("Control plane public key not found in store and not provided. Re-run with --join to re-enroll, or pass --control-plane-public-key explicitly.")
				}
				if reuseStoredIdentity {
					logger.Infow("Reusing the stored identity for this control plane; the bootstrap token was not used", "control_plane", stored)
				}
				priv := node.GetOrGenerateKey(store)
				meshNode, err = node.NewAgentMeshNode(buildRuntimeNodeOptions(priv, controlPlanePubKey, routerAddrs))
				if err != nil {
					logger.Fatalf("Failed to initialize mesh node: %v", err)
				}
				if err := meshNode.SyncControlPlane(ctx); err != nil {
					logger.Warnw("Control plane sync before start failed (using stored config)", "error", err)
				}
				if err := meshNode.Start(ctx); err != nil {
					logger.Fatalf("Failed to start mesh node: %v", err)
				}
			} else {
				// We have a new JWT (from flag or interactive login), need to enroll
				// Enrolling with another mesh is a switch: the OS managed
				// policy must allow it, and nothing of the old mesh may stay
				// behind for the enrollment node to refresh against or sync
				// back. A switch confirmed above has already cleared it.
				if stored, _ := store.LoadControlPlaneURL(); stored != "" && controlPlaneAddr != "" && !controlPlanesMatch(controlPlaneAddr, stored) {
					if err := checkManagedMeshSwitchAllowed(managedPolicy, stored, controlPlaneAddr); err != nil {
						logger.Fatalf("%v", err)
					}
					if err := store.ResetMeshIdentity(); err != nil {
						logger.Fatalf("Failed to reset stored identity before switching meshes: %v", err)
					}
					routerAddrs = nil
				}
				var initRouterAddrs []multiaddr.Multiaddr
				if !strings.HasPrefix(controlPlaneAddr, "http://") && !strings.HasPrefix(controlPlaneAddr, "https://") {
					ma, err := multiaddr.NewMultiaddr(controlPlaneAddr)
					if err == nil {
						initRouterAddrs = []multiaddr.Multiaddr{ma}
					} else {
						// Try parsing as host:port
						host, port, err := net.SplitHostPort(controlPlaneAddr)
						if err == nil {
							ip := net.ParseIP(host)
							var maddr multiaddr.Multiaddr
							var parseErr error
							if ip != nil {
								maddr, parseErr = multiaddr.NewMultiaddr(fmt.Sprintf("/ip4/%s/tcp/%s", host, port))
							} else {
								maddr, parseErr = multiaddr.NewMultiaddr(fmt.Sprintf("/dns4/%s/tcp/%s", host, port))
							}
							if parseErr != nil {
								logger.Fatalf("Failed to parse multiaddr: %v", parseErr)
							}
							initRouterAddrs = []multiaddr.Multiaddr{maddr}
						} else {
							if len(routerAddrs) > 0 {
								initRouterAddrs = routerAddrs
							} else {
								logger.Fatalf("Invalid control plane address and no stored config: %v. Pass --control-plane <url> for the mesh this node should join", err)
							}
						}
					}
				}

				priv := node.GetOrGenerateKey(store)
				enrollCtx, enrollCancel := context.WithCancel(context.Background())
				meshNode, err = node.NewAgentMeshNode(buildRuntimeNodeOptions(priv, nil, initRouterAddrs))
				if err != nil {
					enrollCancel()
					logger.Fatalf("Failed to initialize node for enrollment: %v", err)
				}
				if err := meshNode.Start(enrollCtx); err != nil {
					enrollCancel()
					logger.Fatalf("Failed to start node for enrollment: %v", err)
				}

				if bootstrapTokenFlag != "" {
					err = meshNode.EnrollBootstrap(enrollCtx, controlPlaneAddr, bootstrapTokenFlag)
				} else {
					err = meshNode.EnrollWithRecovery(enrollCtx, controlPlaneAddr, jwtStr)
				}
				if err != nil {
					if teardownErr := meshNode.Teardown(); teardownErr != nil {
						logger.Errorw("Teardown failed during enrollment error cleanup", "error", teardownErr)
					}
					enrollCancel()
					logger.Fatalf("Enrollment failed: %v", err)
				}
				if err := store.SaveControlPlaneURL(controlPlaneAddr); err != nil {
					logger.Warnw("Failed to save control plane URL", "error", err)
				}
				if controlPlaneInfo != nil {
					if err := store.SaveOIDCConfig(controlPlaneInfo.OidcIssuer, controlPlaneInfo.ClientId, controlPlaneInfo.Audience); err != nil {
						logger.Warnw("Failed to save OIDC config", "error", err)
					}
				}

				if teardownErr := meshNode.Teardown(); teardownErr != nil {
					logger.Errorw("Failed to teardown enrollment node", "error", teardownErr)
				}
				enrollCancel()

				// Enrollment stored the control plane key and the router
				// addresses it answered with; the node built from them pulls
				// the rest before it starts.
				controlPlanePubKey, storedAddrs, err = store.LoadMeshConfig()
				if err != nil {
					logger.Fatalf("Failed to load mesh config after enrollment: %v", err)
				}

				logger.Debugw("Initializing node after enrollment", "listen_addrs", listenAddrs, "allow_loopback", allowLoopbackFlag)
				meshNode, err = node.NewAgentMeshNode(buildRuntimeNodeOptions(priv, controlPlanePubKey, parseRouterAddrs(storedAddrs)))
				if err != nil {
					logger.Fatalf("Failed to initialize node after enrollment: %v", err)
				}
				if err := meshNode.SyncControlPlane(ctx); err != nil {
					logger.Warnw("Control plane sync after enrollment failed (using enrollment config)", "error", err)
				}
				if err := meshNode.Start(ctx); err != nil {
					logger.Fatalf("Failed to start node after enrollment: %v", err)
				}
			}

			// Register static services from config
			if nodeConfig != nil && len(nodeConfig.Services) > 0 {
				if err := meshNode.RegisterStaticServices(ctx, nodeConfig.Services); err != nil {
					logger.Fatalf("Failed to register static services: %v", err)
				}
			}

			// Start renewal loop
			if liveTokenSource != nil {
				meshNode.SetTokenSource(liveTokenSource)
				meshNode.StartRenewalLoopWithSource(ctx, liveTokenSource)
			} else {
				meshNode.StartRenewalLoop(ctx, oidcIssuerFlag, clientIDFlag, clientSecretFlag, jwtPathFlag)
			}

			// Initialize GatewayRuntime wrapping the live mesh node and start both
			// the agent-facing sidecar+LLM gateway and the operator-only socket.
			dataDir := resolveDataDir()
			if wantLocalGateway && apiTokenFlag == "" && bindAddrFlag != "" && tlsCAFlag == "" {
				_, tokPath, tokErr := ensureDaemonToken(dataDir)
				if tokErr != nil {
					logger.Fatalf("Failed to ensure gateway API token: %v", tokErr)
				}
				if tokPath != "" {
					rawTok, rErr := os.ReadFile(tokPath) // #nosec G304 -- daemon token file inside dataDir
					if rErr != nil {
						logger.Fatalf("Failed to read gateway API token %s: %v", tokPath, rErr)
					}
					apiTokenFlag = strings.TrimSpace(string(rawTok))
					if apiTokenFlag == "" {
						logger.Fatalf("Gateway API token file %s is empty", tokPath)
					}
				}
			}
			rt, err := node.NewGatewayRuntime(ctx, node.GatewayRuntimeOptions{
				DataDir:       dataDir,
				Store:         store,
				NodeConfig:    nodeConfig,
				ManagedPolicy: managedPolicy,
				InitialNode:   meshNode,
				AttachFn:      attachMeshFromRequest,
				UsePresets:    true,
				ProbeOllama:   wantLocalGateway,
			})
			if err != nil {
				logger.Fatalf("Failed to initialize gateway runtime: %v", err)
			}
			acpCtrl, err := newACPController(rt)
			if err != nil {
				_ = rt.Close(context.Background())
				logger.Fatalf("Failed to initialize ACP supervisor controller: %v", err)
			}
			rt.SetACPController(acpCtrl)

			sidecarSrv, opSrv, err := node.StartGatewaySidecarServer(rt, bindAddrFlag, resolveSocketPath(cmd), resolveOperatorSocketPath(cmd), apiTokenFlag, tlsCertFlag, tlsKeyFlag, tlsCAFlag)
			if err != nil {
				_ = rt.Close(context.Background())
				logger.Fatalf("Failed to start sidecar server: %v", err)
			}
			defer func() {
				shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer shutdownCancel()
				_ = sidecarSrv.Shutdown(shutdownCtx)
				if opSrv != nil {
					_ = opSrv.Shutdown(shutdownCtx)
				}
				_ = rt.Close(shutdownCtx)
			}()

			if metricsAddrFlag != "" {
				metricsSrv, err := node.StartMetricsServer(meshNode, metricsAddrFlag)
				if err != nil {
					logger.Fatalf("Failed to start metrics server: %v", err)
				}
				defer func() {
					shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer shutdownCancel()
					_ = metricsSrv.Shutdown(shutdownCtx)
				}()
			}
			if pprofAddrFlag != "" {
				pprofSrv, err := pprofserver.Serve(pprofAddrFlag)
				if err != nil {
					logger.Fatalf("Failed to serve profiles on %s: %v", pprofAddrFlag, err)
				}
				defer func() { _ = pprofSrv.Close() }()
				logger.Infow("Serving profiles", "url", "http://"+pprofSrv.Addr+"/debug/pprof/")
			}

			fmt.Printf("Agent Mesh Node Online.\nPeerID: %s\nListening on: %v\n", meshNode.Host.ID(), meshNode.Host.Addrs())

			// Block forever
			<-ctx.Done()
			fmt.Println("Shutting down...")
		},
	}

	joinCmd := &cobra.Command{
		Use:   "join <control-plane-url>",
		Short: "Join the Agent Mesh",
		Args:  cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			ctx := cmd.Context()
			managedPolicy, err := node.LoadManagedPolicy(node.DefaultManagedPolicyPath)
			if err != nil {
				logger.Fatalf("Failed to load managed policy %s: %v", node.DefaultManagedPolicyPath, err)
			}
			targetControlPlane := ""
			if len(args) > 0 {
				targetControlPlane = args[0]
			}
			if targetControlPlane == "" && managedPolicy != nil && strings.TrimSpace(managedPolicy.ControlPlaneURL) != "" {
				targetControlPlane = managedPolicy.ControlPlaneURL
			}

			if targetControlPlane == "" {
				logger.Fatal("No control plane specified: agentmesh-node join <control-plane-url>")
			}

			targetControlPlane = normalizeControlPlaneURL(targetControlPlane)
			if err := checkManagedControlPlane(managedPolicy, targetControlPlane); err != nil {
				logger.Fatalf("%v", err)
			}
			if err := tlsconfig.ValidateCACertURL(caCertFlag, targetControlPlane); err != nil {
				logger.Fatalf("Invalid --ca-cert configuration: %v", err)
			}
			if err := api.ValidateControlPlaneTransport(targetControlPlane, insecureControlPlaneFlag); err != nil {
				logger.Fatalf("%v", err)
			}

			bootstrapTokenFlag = resolveSecretFlag("bootstrap-token", bootstrapTokenFlag, bootstrapTokenPathFlag)

			// If a local gateway daemon is already running on operator.sock, run
			// daemon-assisted hot attach so agent.db never suffers a bbolt lock
			// collision and running coding agents switch to mesh mode live.
			opSock := resolveOperatorSocketPath(cmd)
			if operatorSocketAlive(opSock) {
				var jwtStr, refreshTok string
				var cpInfo *api.ControlPlaneInfoResponse
				if bootstrapTokenFlag == "" {
					var loginErr error
					jwtStr, cpInfo, refreshTok, loginErr = interactiveJoin(ctx, nil, targetControlPlane)
					if loginErr != nil {
						logger.Fatalf("Failed to join: %v", loginErr)
					}
				}
				initialMode := api.GatewayMode_GATEWAY_MODE_MESH
				if gatewayModeFlag != "" {
					m, mErr := api.ParseGatewayMode(gatewayModeFlag)
					if mErr != nil {
						logger.Fatalf("Invalid --mode %q: %v", gatewayModeFlag, mErr)
					}
					initialMode = m
				}
				attachReq := &api.GatewayMeshAttachRequest{
					ControlPlaneUrl: targetControlPlane,
					Jwt:             jwtStr,
					BootstrapToken:  bootstrapTokenFlag,
					InitialMode:     initialMode,
				}
				if cpInfo != nil {
					attachReq.OidcSession = &api.OIDCSession{
						Issuer:       cpInfo.GetOidcIssuer(),
						ClientId:     cpInfo.GetClientId(),
						Audience:     cpInfo.GetAudience(),
						RefreshToken: refreshTok,
					}
				}
				var st api.GatewayStatusResponse
				if err := operatorProtoJSON(ctx, opSock, "POST", "/gateway/mesh/attach", attachReq, &st, 30*time.Second); err != nil {
					logger.Fatalf("Failed to attach running gateway to mesh: %v", err)
				}
				fmt.Printf("Successfully attached running gateway to Agent Mesh!\nMode: %s\nPeerID: %s\n",
					strings.ToUpper(api.GatewayModeString(st.GetMode())), st.GetPeerId())
				return
			}

			store, err := node.NewStore(resolveDataDir())
			if err != nil {
				logger.Fatalf("Failed to open store: %v", err)
			}
			if storedCP, _ := store.LoadControlPlaneURL(); storedCP != "" {
				if err := checkManagedMeshSwitchAllowed(managedPolicy, storedCP, targetControlPlane); err != nil {
					_ = store.Close()
					logger.Fatalf("%v", err)
				}
			}

			nodeConfig, err := node.LoadNodeConfig(configFile)
			if err != nil {
				logger.Fatalf("Failed to load node config: %v", err)
			}
			defer func() {
				if err := store.Close(); err != nil {
					logger.Errorw("Failed to close store", "error", err)
				}
			}()

			var jwtStr string
			var controlPlaneInfo *api.ControlPlaneInfoResponse
			if bootstrapTokenFlag == "" {
				jwtStr, controlPlaneInfo, _, err = interactiveJoin(ctx, store, targetControlPlane)
				if err != nil {
					logger.Fatalf("Failed to join: %v", err)
				}
			}

			// Override global controlPlaneAddr with targetControlPlane for enrollment
			controlPlaneAddr = targetControlPlane

			// Connect to control plane and enroll
			var initRouterAddrs []multiaddr.Multiaddr
			if !strings.HasPrefix(controlPlaneAddr, "http://") && !strings.HasPrefix(controlPlaneAddr, "https://") {
				ma, err := multiaddr.NewMultiaddr(controlPlaneAddr)
				if err == nil {
					initRouterAddrs = []multiaddr.Multiaddr{ma}
				} else {
					host, port, err := net.SplitHostPort(controlPlaneAddr)
					if err == nil {
						ip := net.ParseIP(host)
						var maddr multiaddr.Multiaddr
						var parseErr error
						if ip != nil {
							maddr, parseErr = multiaddr.NewMultiaddr(fmt.Sprintf("/ip4/%s/tcp/%s", host, port))
						} else {
							maddr, parseErr = multiaddr.NewMultiaddr(fmt.Sprintf("/dns4/%s/tcp/%s", host, port))
						}
						if parseErr != nil {
							logger.Fatalf("Failed to parse multiaddr: %v", parseErr)
						}
						initRouterAddrs = []multiaddr.Multiaddr{maddr}
					} else {
						logger.Fatalf("Invalid control plane address: %v", err)
					}
				}
			}

			priv := node.GetOrGenerateKey(store)
			meshNode, err := node.NewAgentMeshNode(node.Options{
				PrivKey:                  priv,
				RouterAddrs:              initRouterAddrs,
				Store:                    store,
				DiscoveryInterval:        discoveryIntervalFlag,
				ListenAddrs:              []string{"/ip4/0.0.0.0/udp/0/quic-v1", "/ip4/0.0.0.0/tcp/0"},
				EnableRelay:              enableRelayFlag,
				NodeConfig:               nodeConfig,
				KeyGracePeriod:           keyGracePeriodFlag,
				AllowLoopback:            allowLoopbackFlag,
				AnnouncePrivateAddrs:     &announcePrivateFlag,
				MonitorBootstrap:         2 * time.Minute,
				MonitorInterval:          1 * time.Minute,
				AutoRelayMinInterval:     30 * time.Second,
				AutoRelayBootDelay:       0 * time.Second,
				AutoRelayBackoff:         3 * time.Second,
				RouterConnectTimeout:     routerConnectTimeoutFlag,
				RequiredRole:             api.RoleNode,
				ControlPlaneSyncInterval: controlPlaneSyncIntervalFlag,
				BootstrapTokenPath:       bootstrapTokenPathFlag,
				CACertPath:               caCertFlag,
				FIPS:                     fipsFlag || fipsmode.Active(),
			})
			if err != nil {
				logger.Fatalf("Failed to initialize node for enrollment: %v", err)
			}
			if err := meshNode.Start(ctx); err != nil {
				logger.Fatalf("Failed to start node for enrollment: %v", err)
			}
			defer func() {
				if err := meshNode.Teardown(); err != nil {
					logger.Warnw("Error during mesh node teardown", "error", err)
				}
			}()

			if bootstrapTokenFlag != "" {
				err = meshNode.EnrollBootstrap(ctx, targetControlPlane, bootstrapTokenFlag)
			} else {
				err = meshNode.EnrollWithRecovery(ctx, targetControlPlane, jwtStr)
			}
			if err != nil {
				logger.Fatalf("Enrollment failed: %v", err)
			}
			if err := store.SaveControlPlaneURL(targetControlPlane); err != nil {
				logger.Warnw("Failed to save control plane URL", "error", err)
			}
			if bootstrapTokenFlag == "" {
				if err := store.SaveOIDCConfig(controlPlaneInfo.OidcIssuer, controlPlaneInfo.ClientId, controlPlaneInfo.Audience); err != nil {
					logger.Warnw("Failed to save OIDC config", "error", err)
				}
			}

			fmt.Println("Successfully joined the Agent Mesh!")
		},
	}

	resetCmd := &cobra.Command{
		Use:   "reset",
		Short: "Clear this node's stored mesh identity so it can join a different mesh",
		Long: "Clear this node's stored mesh identity so it can join a different mesh.\n" +
			"The node keeps its PeerID and any generated API token.\n\n" +
			"Use --all for a clean slate instead: it deletes every file the node keeps\n" +
			"in its data directory, including the key behind its PeerID, so the next\n" +
			"start behaves like a first start.",
		Run: func(cmd *cobra.Command, args []string) {
			managedPolicy, err := node.LoadManagedPolicy(node.DefaultManagedPolicyPath)
			if err != nil {
				logger.Fatalf("Failed to load managed policy %s: %v", node.DefaultManagedPolicyPath, err)
			}
			if err := checkManagedResetAllowed(managedPolicy); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			dataDir := resolveDataDir()
			if resetAllFlag {
				if err := confirmPurge(dataDir); err != nil {
					fmt.Fprintln(os.Stderr, err)
					os.Exit(1)
				}
				removed, err := purgeDataDir(dataDir)
				if err != nil {
					fmt.Fprintln(os.Stderr, err)
					os.Exit(1)
				}
				if len(removed) == 0 {
					fmt.Printf("No local node state found in %s.\n", dataDir)
					return
				}
				fmt.Println("Deleted all local node state:")
				for _, path := range removed {
					fmt.Printf("  %s\n", path)
				}
				fmt.Println("The next start generates a new PeerID and needs to enroll again.")
				return
			}
			store, err := node.NewStore(dataDir)
			if err != nil {
				logger.Fatalf("Failed to open store: %v", err)
			}
			defer func() {
				if err := store.Close(); err != nil {
					logger.Errorw("Failed to close store", "error", err)
				}
			}()
			if err := store.ResetMeshIdentity(); err != nil {
				logger.Fatalf("Failed to reset stored identity: %v", err)
			}
			fmt.Println("Cleared stored mesh identity (PeerID unchanged). Run 'agentmesh-node join <control-plane-url>' or 'agentmesh-node run --join' to enroll again.")
		},
	}
	resetCmd.Flags().BoolVar(&resetAllFlag, "all", false, "Delete every file the node keeps in its data directory, not just the mesh identity")
	resetCmd.Flags().BoolVar(&assumeYesFlag, "yes", false, "Skip the confirmation prompt for --all")

	// Configure Flags
	runCmd.Flags().StringSliceVar(&listenAddrs, "listen", []string{"/ip4/0.0.0.0/udp/5001/quic-v1", "/ip4/0.0.0.0/tcp/5002"}, "libp2p Listen Addrs")
	runCmd.Flags().StringVar(&jwtFlag, "jwt", "", "Pre-fetched JWT token")
	runCmd.Flags().StringVar(&jwtPathFlag, "jwt-path", "", "Path to file containing JWT token")
	runCmd.Flags().StringVar(&cloudProviderFlag, "cloud-provider", "", "Platform metadata identity provider for enrollment and renewal: gcp or auto")
	runCmd.Flags().BoolVar(&joinFlag, "join", false, "Enroll interactively on first run if no identity exists yet (requires --control-plane or a previously stored mesh); a no-op on later restarts")
	runCmd.Flags().StringVar(&bootstrapTokenFlag, "bootstrap-token", "", "Pre-shared bootstrap token for enrollment")
	runCmd.Flags().StringVar(&bootstrapTokenPathFlag, "bootstrap-token-path", "", "Path to file containing the bootstrap token (recommended over --bootstrap-token)")
	runCmd.Flags().StringVar(&clientIDFlag, "client-id", "", "OIDC Client ID for M2M")
	runCmd.Flags().StringVar(&clientSecretPathFlag, "client-secret-path", "", "Path to file containing the OIDC client secret (or env AGENTMESH_CLIENT_SECRET)")
	runCmd.Flags().StringVar(&controlPlanePublicKeyFlag, "control-plane-public-key", "", "Control plane public key (32-byte Hex)")
	runCmd.Flags().StringVar(&bindAddrFlag, "bind-addr", "127.0.0.1:8080", "Local TCP address for the HTTP server (MCP and Sidecar API); pass an empty value to serve only on the Unix socket")
	runCmd.Flags().StringVar(&socketPathFlag, "socket-path", "", "Unix socket serving the same API, where the socket's owner-only permissions replace the API token (defaults to <data-dir>/"+node.DefaultSocketName+"; pass an empty value to disable)")
	runCmd.Flags().BoolVar(&gatewayFlag, "gateway", false, "Start local-first multi-protocol LLM gateway mode even before joining a mesh")
	runCmd.Flags().StringVar(&gatewayModeFlag, "mode", "", "Initial gateway trust-zone mode: mesh, public, both, or offline")
	runCmd.Flags().StringVar(&metricsAddrFlag, "metrics-addr", "", "Serve Prometheus /metrics, /healthz and /readyz on this address without authentication (e.g. 0.0.0.0:9090), for scrapers and probes that hold no API token; off by default")
	runCmd.Flags().StringVar(&pprofAddrFlag, "pprof-addr", "", "Serve Go runtime profiles under /debug/pprof/ on this address (e.g. 127.0.0.1:6060); unauthenticated and a heap profile is a memory dump, so bind it to loopback and reach it through a port-forward; off by default")
	runCmd.Flags().StringVar(&discoveryIntervalFlag, "discovery-interval", node.DefaultDiscoveryInterval, "Delay before the first announcement of this node's services to the DHT, capped at 5s; they are re-announced every reprovide interval of the mesh after that (agentmesh-control-plane --dht-reprovide-interval)")
	runCmd.Flags().DurationVar(&monitorBootstrapFlag, "monitor-bootstrap", 2*time.Minute, "Initial wait before monitoring router connection")
	runCmd.Flags().DurationVar(&monitorCheckIntervalFlag, "monitor-interval", 1*time.Minute, "Interval for checking router connection")
	runCmd.Flags().DurationVar(&autoRelayMinIntervalFlag, "autorelay-min-interval", 30*time.Second, "AutoRelay Min Interval")
	runCmd.Flags().DurationVar(&autoRelayBootDelayFlag, "autorelay-boot-delay", 0*time.Second, "AutoRelay Boot Delay")
	runCmd.Flags().DurationVar(&autoRelayBackoffFlag, "autorelay-backoff", 3*time.Second, "AutoRelay Backoff")
	runCmd.Flags().DurationVar(&routerConnectTimeoutFlag, "router-connect-timeout", node.DefaultRouterConnectTimeout, "Timeout for dialing each router address")
	runCmd.Flags().BoolVar(&enableRelayFlag, "enable-relay", false, "Allow this node to serve as a relay for others")
	runCmd.Flags().BoolVar(&daemonizeFlag, "daemonize", false, "Run the node in the background and return once its local API answers (writes agentmesh-node.log and agentmesh-node.pid to the data directory, and generates an API token there if none is configured)")
	runCmd.Flags().StringVar(&logLevelFlag, "log-level", "info", "Log level (debug, info, warn, error)")
	runCmd.Flags().StringVar(&logFormatFlag, "log-format", "text", "Log format (text, json)")
	runCmd.Flags().DurationVar(&keyGracePeriodFlag, "key-grace-period", 24*time.Hour, "Key grace period for old keys (e.g. 24h)")
	runCmd.Flags().BoolVar(&allowLoopbackFlag, "allow-loopback", false, "Allow publishing and connecting to loopback/link-local addresses")
	runCmd.Flags().BoolVar(&announcePrivateFlag, "announce-private", true, "Publish this host's private (RFC1918/ULA) addresses to the mesh; keep enabled for LAN or on-premises meshes, disable when peers are only reachable through routers or public addresses")
	runCmd.Flags().StringVar(&reachabilityFlag, "reachability", string(node.ReachabilityPrivate), "private: always hold a relay reservation and be reached through the routers, which works behind any NAT. auto: let AutoNAT v2 decide; a node the routers can dial on a public address advertises it and skips the relay. Use auto only where the routers are on the public side of every NAT this node is behind")
	runCmd.Flags().IntVar(&routersFlag, "routers", node.DefaultRouters, "Routers to keep a session with, out of those the control plane lists (every router when there are fewer); one is enough to be on the mesh, the others are there for when it restarts")
	runCmd.Flags().StringArrayVar(&routerSelectorFlags, "router-selector", nil, "Attach only to routers that attest this key=value label, repeatable, every pair required (e.g. --router-selector region=eu)")
	runCmd.Flags().StringArrayVar(&routerPreferFlags, "router-prefer", nil, "Attach to routers that attest this key=value label before others, repeatable, the more pairs attested the earlier (e.g. --router-prefer zone=eu-a)")
	runCmd.Flags().BoolVar(&offlineAccessFlag, "offline-access", false, "With --join, request OIDC offline access/refresh token for automatic renewal")
	joinCmd.Flags().BoolVar(&allowLoopbackFlag, "allow-loopback", false, "Allow publishing and connecting to loopback/link-local addresses")
	joinCmd.Flags().BoolVar(&announcePrivateFlag, "announce-private", true, "Publish this host's private (RFC1918/ULA) addresses to the mesh; keep enabled for LAN or on-premises meshes, disable when peers are only reachable through routers or public addresses")
	joinCmd.Flags().DurationVar(&routerConnectTimeoutFlag, "router-connect-timeout", node.DefaultRouterConnectTimeout, "Timeout for dialing each router address")
	joinCmd.Flags().BoolVar(&offlineAccessFlag, "offline-access", false, "Request OIDC offline access/refresh token for automatic renewal")
	joinCmd.Flags().StringVar(&bootstrapTokenFlag, "bootstrap-token", "", "Pre-shared bootstrap token for enrollment")
	joinCmd.Flags().StringVar(&bootstrapTokenPathFlag, "bootstrap-token-path", "", "Path to file containing the bootstrap token (recommended over --bootstrap-token)")
	joinCmd.Flags().StringVar(&gatewayModeFlag, "mode", "", "Initial gateway mode when hot-attaching a running daemon (defaults to mesh)")
	runCmd.Flags().StringVar(&apiTokenPathFlag, "api-token-path", "", "Path to file containing the static Bearer token for API authorization (or env AGENTMESH_API_TOKEN)")
	runCmd.Flags().StringVar(&tlsCertFlag, "tls-cert", "", "Path to TLS certificate for sidecar API")
	runCmd.Flags().StringVar(&tlsKeyFlag, "tls-key", "", "Path to TLS key for sidecar API")
	runCmd.Flags().StringVar(&tlsCAFlag, "tls-ca", "", "Path to TLS CA for sidecar API mTLS")
	runCmd.Flags().IntVar(&dhtLookupLimitFlag, "dht-lookup-limit", 0, "Maximum number of providers to query from the DHT (0 uses default 20)")
	runCmd.Flags().IntVar(&discoveryConcurrencyFlag, "discovery-concurrency", 0, "Max concurrent catalog fetches during discovery (0 uses default 10)")
	runCmd.Flags().DurationVar(&controlPlaneSyncIntervalFlag, "control-plane-sync-interval", node.DefaultControlPlaneSyncInterval, "How often signing keys, bans, router addresses and mesh policy are pulled from the control plane. Keep it well below the control plane's --key-grace-period; raise it on large meshes.")
	runCmd.Flags().DurationVar(&backendProbeTimeoutFlag, "backend-probe-timeout", 0, "Timeout for probing a command-spawned service backend before advertising it (0 uses default 2s); raise this for backends with slower cold-start times")
	runCmd.Flags().StringVar(&secretsDirFlag, "secrets-dir", node.DefaultSecretsDir, "Directory holding the credentials named by the control plane's egress destinations, one file per credential name")
	rootCmd.PersistentFlags().StringVar(&controlPlaneAddr, "control-plane", "", "Control plane URL")
	rootCmd.PersistentFlags().BoolVar(&insecureControlPlaneFlag, "insecure-control-plane", false, "Accept a plaintext http:// control plane URL to a non-loopback host (whoever answers it becomes this node's trust root; only for networks you already trust)")
	rootCmd.PersistentFlags().StringVar(&caCertFlag, "ca-cert", "", "Path to PEM CA certificate bundle used to verify mesh control plane and router TLS certificates (applies to mesh connections only; does not affect OIDC or egress)")
	rootCmd.PersistentFlags().StringVar(&configFile, "config", node.DefaultConfigFile, "Path to agentmesh-node.yaml configuration file")
	rootCmd.PersistentFlags().StringVar(&oidcIssuerFlag, "oidc-issuer", "", "OIDC Issuer URL")
	rootCmd.PersistentFlags().StringVar(&deviceAuthURLFlag, "device-auth-url", "", "OIDC Device Authorization URL")
	rootCmd.PersistentFlags().StringVar(&audienceFlag, "audience", api.DefaultAudience, "OIDC Audience")
	rootCmd.PersistentFlags().StringVar(&dataDirFlag, "data-dir", "", "Override directory for the agent store (defaults to OS user config dir)")
	rootCmd.PersistentFlags().StringVar(&operatorSocketPathFlag, "operator-socket-path", "", "Operator-only Unix socket for gateway control commands (defaults to <data-dir>/"+node.DefaultOperatorSocketName+"; pass an empty value to disable)")
	rootCmd.PersistentFlags().BoolVar(&headlessFlag, "headless", false, "Force headless out-of-band (OOB) authentication flow")
	rootCmd.PersistentFlags().StringVar(&authModeFlag, "auth-mode", "auto", "Interactive enrollment auth mode: auto, device, oob, or browser")
	rootCmd.PersistentFlags().BoolVar(&fipsFlag, "fips", fipsmode.BuildStrict(), "Require strict FIPS 140-3 runtime enforcement (or env AGENTMESH_FIPS=true); requires a validated Go cryptographic module (GOFIPS140=v1.26.0) and GODEBUG=fips140=only")

	rootCmd.AddCommand(runCmd)
	rootCmd.AddCommand(joinCmd)
	rootCmd.AddCommand(resetCmd)
	rootCmd.AddCommand(newInitCmd())
	rootCmd.AddCommand(newModeCmd())
	rootCmd.AddCommand(newUseCmd())
	rootCmd.AddCommand(newWrapCmd())
	rootCmd.AddCommand(newUsageCmd())
	rootCmd.AddCommand(newUICmd())
	rootCmd.AddCommand(newStatuslineCmd())
	rootCmd.AddCommand(newDetachCmd())
	rootCmd.AddCommand(newShellInitCmd())
	rootCmd.AddCommand(newStateCmd())
	rootCmd.AddCommand(newSkillCmd())
	rootCmd.AddCommand(newServiceCmd())
	rootCmd.AddCommand(newMCPStdioCmd())
	rootCmd.AddCommand(newDebugCmd())
	rootCmd.AddCommand(newForwardCmd())
	rootCmd.AddCommand(newPairCmd())
	rootCmd.AddCommand(newACPCmd())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		_, _ = fmt.Fprintln(os.Stderr, "\n[Signal] Received interrupt, shutting down...")
		cancel()
		signal.Stop(sigChan)
	}()

	if err := rootCmd.ExecuteContext(ctx); err != nil {
		os.Exit(1)
	}
}

// resolveDataDir honors --data-dir / $AGENTMESH_DATA_DIR if set, else falls back to GetDefaultDataDir().
func resolveDataDir() string {
	var dir string
	if dataDirFlag != "" {
		dir = dataDirFlag
	} else if envDir := strings.TrimSpace(os.Getenv("AGENTMESH_DATA_DIR")); envDir != "" {
		dir = envDir
	} else {
		d, err := node.GetDefaultDataDir()
		if err != nil {
			logger.Fatalf("Failed to get default data directory: %v", err)
		}
		dir = d
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		logger.Fatalf("Failed to create data directory: %v", err)
	}
	return dir
}

// resolveSocketPath places the local API socket in the data directory unless
// the operator names another path, or asks for no socket with --socket-path "".
func resolveSocketPath(cmd *cobra.Command) string {
	if cmd.Flags().Changed("socket-path") {
		return socketPathFlag
	}
	return filepath.Join(resolveDataDir(), node.DefaultSocketName)
}

func persistAttachOIDCSession(store *node.Store, oidc *api.OIDCSession) {
	if store == nil || oidc == nil {
		return
	}
	if oidc.GetIssuer() != "" {
		if err := store.SaveOIDCConfig(oidc.GetIssuer(), oidc.GetClientId(), oidc.GetAudience()); err != nil {
			logger.Warnw("Failed to persist OIDC config after attach", "error", err)
		}
	}
	if oidc.GetRefreshToken() != "" {
		if err := store.SaveRefreshToken(oidc.GetRefreshToken()); err != nil {
			logger.Warnw("Failed to persist OIDC refresh token after attach", "error", err)
		}
	}
}

func checkManagedControlPlane(mp *api.ManagedPolicy, targetURL string) error {
	if mp == nil || strings.TrimSpace(mp.ControlPlaneURL) == "" {
		return nil
	}
	if !api.ControlPlaneURLMatches(targetURL, mp.ControlPlaneURL) {
		return fmt.Errorf("control plane %q is forbidden by OS managed policy (required: %s)", targetURL, mp.ControlPlaneURL)
	}
	return nil
}

func checkManagedResetAllowed(mp *api.ManagedPolicy) error {
	if mp != nil && mp.ForbidMeshDetach {
		return fmt.Errorf("reset is forbidden by OS managed policy (forbid_mesh_detach is set)")
	}
	return nil
}

func checkManagedMeshSwitchAllowed(mp *api.ManagedPolicy, storedURL, targetURL string) error {
	if err := checkManagedControlPlane(mp, targetURL); err != nil {
		return err
	}
	if mp != nil && mp.ForbidMeshDetach && storedURL != "" && !api.ControlPlaneURLMatches(storedURL, targetURL) {
		return fmt.Errorf("switching from enrolled mesh %q to %q is forbidden by OS managed policy (forbid_mesh_detach is set)", storedURL, targetURL)
	}
	return nil
}
