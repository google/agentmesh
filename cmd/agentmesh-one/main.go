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

// agentmesh-one is the all-in-one Agent Mesh distribution: control plane, libp2p router
// and storage in a single binary serving a single public port.
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/controlplane"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/logging"
	"github.com/google/agentmesh/internal/router"
	"github.com/google/agentmesh/internal/standalone"
	"github.com/google/agentmesh/internal/tunnel"
	"github.com/google/agentmesh/internal/version"
	golog "github.com/ipfs/go-log/v2"
	"github.com/spf13/cobra"
)

var logger = golog.Logger("agentmesh-one")

func main() {
	var (
		bindAddress          string
		port                 int
		tlsCertPath          string
		tlsKeyPath           string
		externalURL          string
		p2pListen            []string
		dataDir              string
		dbDriver             string
		dbDSN                string
		dbDSNPath            string
		joinTokenPath        string
		noJoinToken          bool
		adminTokenPath       string
		policyFile           string
		issuerFlags          controlplane.IssuerFlags
		oidcClientID         string
		allowedAudiencesFlag string
		logLevel             string
		logFormat            string
		tunnelProvider       string
		tunnelTokenPath      string
		tunnelInstall        bool
		cloudflaredPath      string
		enrollQR             bool
		enrollQRMaxUsages    int
		cpTunables           standalone.ControlPlaneTunables
		routerTunables       standalone.RouterTunables
		routerAllowLoopback  bool
		fipsFlag             bool
	)

	rootCmd := &cobra.Command{
		Use:     "agentmesh-one",
		Short:   "Agent Mesh - all-in-one standalone server",
		Version: version.FullString(),
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			fipsRequired, err := fipsmode.ResolveFlag(fipsFlag)
			if err != nil {
				return err
			}
			return fipsmode.Validate(fipsRequired)
		},
		Run: func(cmd *cobra.Command, args []string) {
			logging.Setup(logging.Options{Level: logLevel, Format: logFormat})
			logger.Infof("Agent Mesh standalone starting (version=%s, fips: %s)", version.String(), fipsmode.Summary())

			// Secrets arrive through a file or the environment, never as a
			// flag value that would sit in `ps` and shell history. Env keeps
			// single-container platforms (Cloud Run) configurable.
			if resolvedDSN, err := secretFromPathOrEnv(dbDSNPath, "AGENTMESH_DB_DSN"); err != nil {
				logger.Fatalf("Invalid --db-dsn-path: %v", err)
			} else if resolvedDSN != "" {
				dbDSN = resolvedDSN
			}
			joinToken, err := secretFromPathOrEnv(joinTokenPath, "AGENTMESH_TOKEN")
			if err != nil {
				logger.Fatalf("Invalid --token-path: %v", err)
			}
			adminToken, err := secretFromPathOrEnv(adminTokenPath, "AGENTMESH_ADMIN_TOKEN")
			if err != nil {
				logger.Fatalf("Invalid --admin-token-path: %v", err)
			}
			tunnelToken, err := secretFromPathOrEnv(tunnelTokenPath, "AGENTMESH_TUNNEL_TOKEN")
			if err != nil {
				logger.Fatalf("Invalid --tunnel-token-path: %v", err)
			}
			if externalURL == "" {
				externalURL = os.Getenv("AGENTMESH_EXTERNAL_URL")
			}

			var auds []string
			for _, aud := range strings.Split(allowedAudiencesFlag, ",") {
				if aud = strings.TrimSpace(aud); aud != "" {
					auds = append(auds, aud)
				}
			}

			// The router advertises the external URL from its first lease, so
			// a tunnel must exist before it starts; that in turn needs the
			// port settled now rather than at bind time.
			var tun tunnel.Tunnel
			if tunnelProvider != "" {
				if tlsCertPath != "" || tlsKeyPath != "" {
					logger.Fatal("--tunnel cannot be combined with --tls-cert / --tls-key (tunnels terminate public TLS and dial the local listener over HTTP)")
				}
				if tunnelToken == "" && externalURL != "" {
					logger.Fatal("--tunnel and --external-url are mutually exclusive unless --tunnel-token-path / AGENTMESH_TUNNEL_TOKEN is set")
				}
				if tunnelToken != "" && externalURL == "" {
					logger.Fatal("--tunnel-token-path / AGENTMESH_TUNNEL_TOKEN requires --external-url (the public https:// hostname routed to the tunnel)")
				}
				if port == 0 {
					var err error
					if port, err = freePort(bindAddress); err != nil {
						logger.Fatalf("Failed to pick a port for the tunnel target: %v", err)
					}
				}
				var err error
				if tun, err = openTunnel(cmd.Context(), tunnelOptions{
					provider:        tunnelProvider,
					bindAddress:     bindAddress,
					port:            port,
					dataDir:         dataDir,
					cloudflaredPath: cloudflaredPath,
					install:         tunnelInstall,
					token:           tunnelToken,
					externalURL:     externalURL,
				}); err != nil {
					logger.Fatalf("Failed to open tunnel: %v", err)
				}
				defer func() { _ = tun.Close() }()
				externalURL = tun.URL()
			}

			routerTunables.DisallowLoopback = !routerAllowLoopback
			srv, err := standalone.New(standalone.Options{
				BindAddress:      net.JoinHostPort(bindAddress, strconv.Itoa(port)),
				TLSCertPath:      tlsCertPath,
				TLSKeyPath:       tlsKeyPath,
				ExternalURL:      externalURL,
				P2PListen:        p2pListen,
				DataDir:          dataDir,
				DBDriver:         dbDriver,
				DBDSN:            dbDSN,
				JoinToken:        joinToken,
				DisableJoinToken: noJoinToken,
				AdminToken:       adminToken,
				PolicyFile:       policyFile,
				OIDCIssuer:       issuerFlags.OIDCIssuer(),
				WorkloadIssuer:   issuerFlags.WorkloadIssuer(),
				OIDCClientID:     oidcClientID,
				AllowedAudiences: auds,
				ControlPlane:     cpTunables,
				Router:           routerTunables,
				FIPS:             fipsFlag || fipsmode.Active(),
			})
			if err != nil {
				if tun != nil {
					_ = tun.Close()
				}
				logger.Fatalf("Invalid configuration: %v", err)
			}
			if err := srv.Start(cmd.Context()); err != nil {
				if tun != nil {
					_ = tun.Close()
				}
				logger.Fatalf("Failed to start: %v", err)
			}
			defer func() {
				if err := srv.Close(); err != nil {
					logger.Errorw("Shutdown failed", "error", err)
				}
			}()

			printBanner(srv, tun, bannerSecrets{adminSupplied: adminToken != "", joinSupplied: joinToken != ""})
			if enrollQR {
				if err := printBootEnrollQR(cmd.Context(), srv, enrollQRMaxUsages); err != nil {
					logger.Errorw("Failed to print device enrollment QR", "error", err)
				}
			}
			if tun != nil {
				go func() {
					<-tun.Done()
					// The connector shares the terminal's process group, so the
					// signal that stops this process stops it too: an exit during
					// shutdown is expected, not a lost tunnel.
					if cmd.Context().Err() != nil {
						return
					}
					if err := tun.Err(); err != nil {
						logger.Errorw("Tunnel closed; remote devices can no longer reach the mesh", "provider", tunnelProvider, "url", tun.URL(), "error", err)
					}
				}()
			}
			<-cmd.Context().Done()
		},
	}

	rootCmd.Flags().StringVar(&bindAddress, "bind-address", "0.0.0.0", "Host/IP to bind the single HTTP/WebSocket listener")
	rootCmd.Flags().IntVar(&port, "port", 0, "TCP port of the single listener; 0 picks a free port, published in the startup banner")
	rootCmd.Flags().StringVar(&tlsCertPath, "tls-cert", "", "Path to PEM TLS certificate file (leaf + optional intermediates) to serve HTTPS and WSS on the single listener (reloaded every 30s)")
	rootCmd.Flags().StringVar(&tlsKeyPath, "tls-key", "", "Path to PEM TLS private key file matching --tls-cert")
	rootCmd.Flags().StringVar(&externalURL, "external-url", "", "Public URL reachable by nodes (or env AGENTMESH_EXTERNAL_URL)")
	rootCmd.Flags().StringSliceVar(&p2pListen, "p2p-listen", nil, "Optional extra native libp2p listen multiaddrs")
	rootCmd.Flags().StringVar(&dataDir, "data-dir", ".", "Directory for the database, router key and generated tokens")
	rootCmd.Flags().StringVar(&dbDriver, "db-driver", "sqlite", "Database driver (sqlite or postgres)")
	rootCmd.Flags().StringVar(&dbDSN, "db-dsn", "", "Database DSN (default <data-dir>/agentmesh.db for sqlite; avoid for postgres: embeds a password; prefer --db-dsn-path or AGENTMESH_DB_DSN)")
	rootCmd.Flags().StringVar(&dbDSNPath, "db-dsn-path", "", "Path to file containing the database DSN/Connection URL (overrides --db-dsn; or env AGENTMESH_DB_DSN)")
	rootCmd.Flags().StringVar(&joinTokenPath, "token-path", "", "File containing the cluster join token (or env AGENTMESH_TOKEN; auto-generated and persisted in --data-dir if neither is set)")
	rootCmd.Flags().BoolVar(&noJoinToken, "no-join-token", false, "Run without a standing join token; devices enroll only with minted bootstrap tokens (token create/qr) or OIDC")
	rootCmd.Flags().StringVar(&adminTokenPath, "admin-token-path", "", "File containing the admin API bearer token (or env AGENTMESH_ADMIN_TOKEN; auto-generated and persisted in --data-dir if neither is set)")
	rootCmd.Flags().StringVar(&policyFile, "policy-file", "", "Path to a protojson PolicyConfig seeding the mesh policy on first boot only")
	issuerFlags.Register(rootCmd.Flags(), "Optional ")
	rootCmd.Flags().StringVar(&oidcClientID, "oidc-client-id", "", "OAuth client id advertised via /info (defaults to the first allowed audience)")
	rootCmd.Flags().StringVar(&allowedAudiencesFlag, "allowed-audiences", api.DefaultAudience, "Comma-separated list of allowed OIDC audiences")
	rootCmd.Flags().StringSliceVar(&cpTunables.OAuthAllowedRedirectOrigins, "oauth-allowed-redirect-origins", nil, "Comma-separated list of allowed non-loopback https:// origins for OAuth 2.1 redirect_uri")
	rootCmd.Flags().StringVar(&logLevel, "log-level", "info", "Log level (debug, info, warn, error)")
	rootCmd.Flags().StringVar(&logFormat, "log-format", "text", "Log format (text, json)")
	rootCmd.Flags().StringVar(&tunnelProvider, "tunnel", "", "Publish the listener on a public URL through a tunnel provider ("+strings.Join(tunnel.Names(), ", ")+"); sets the external URL")
	rootCmd.Flags().StringVar(&tunnelTokenPath, "tunnel-token-path", "", "File containing the tunnel provider token (or env AGENTMESH_TUNNEL_TOKEN); use with --tunnel <provider> --external-url https://...")
	rootCmd.Flags().BoolVar(&tunnelInstall, "tunnel-install", false, "Download the pinned connector binary (cloudflared "+tunnel.CloudflaredVersion+", digest-verified) into <data-dir>/bin without asking; implies accepting its license")
	rootCmd.Flags().StringVar(&cloudflaredPath, "cloudflared-path", "", "Explicit cloudflared executable for --tunnel cloudflare (default: PATH, then <data-dir>/bin)")
	rootCmd.Flags().BoolVar(&enrollQR, "enroll-qr", stdoutIsTerminal(), "Print a device enrollment QR code at startup (default: when stdout is a terminal)")
	rootCmd.Flags().IntVar(&enrollQRMaxUsages, "enroll-qr-max-usages", 1, "How many devices the startup QR code admits (1 = single use; raise it to project one code to a room)")

	// Embedded control plane tunables.
	rootCmd.Flags().DurationVar(&cpTunables.LeaseDuration, "control-plane-lease-duration", 0, "Router lease validity (0 keeps the component default)")
	rootCmd.Flags().IntVar(&cpTunables.DHTReplication, "dht-replication", 0, "How many routers closest to the key get a copy of each record a member announces, besides the router that keeps it (0 keeps the component default of 3); published on /info for the whole mesh")
	rootCmd.Flags().DurationVar(&cpTunables.DHTReprovideInterval, "dht-reprovide-interval", 0, "How often a member re-announces each service it publishes (0 keeps the component default of 5m); a stopped provider stays listed for three intervals; published on /info for the whole mesh")
	rootCmd.Flags().DurationVar(&cpTunables.KeyRotationInterval, "control-plane-key-rotation-interval", 0, "Biscuit signing key rotation interval (0 keeps the component default)")
	rootCmd.Flags().DurationVar(&cpTunables.KeyGracePeriod, "control-plane-key-grace-period", 0, "How long rotated-out keys stay valid for verification (0 keeps the component default)")
	rootCmd.Flags().StringVar(&cpTunables.SigningKeyPath, "signing-key-path", "", "PEM file with the control plane's private signing keys (PKCS#8 or SEC 1): Ed25519 for Biscuits, P-256 for the ES256 JWTs; the first key of each kind signs, later ones only verify. Turns automatic key rotation off: rotate by publishing a new first key and keeping the previous one until every credential it signed has expired")
	rootCmd.Flags().DurationVar(&cpTunables.BiscuitTTL, "control-plane-biscuit-ttl", 0, "Lifespan minted into issued biscuits (0 keeps the component default)")
	rootCmd.Flags().DurationVar(&cpTunables.WorkloadSessionTTL, "control-plane-workload-session-ttl", 0, "How long a workload-issuer enrollment stays refreshable without presenting a fresh platform JWT on /refresh (0 keeps the component default)")
	rootCmd.Flags().DurationVar(&cpTunables.NodeRetention, "control-plane-node-retention", 0, "How long a node record is kept after its session expired, or after its last refresh for a bootstrap enrollment, before it is deleted (0 keeps the component default)")
	rootCmd.Flags().DurationVar(&cpTunables.EphemeralNodeRetention, "control-plane-ephemeral-node-retention", 0, "How long a node enrolled with an ephemeral bootstrap token is kept after its last refresh (0 keeps the component default)")
	rootCmd.Flags().BoolVar(&cpTunables.ManualEnrollment, "control-plane-manual-enrollment", false, "Queue bootstrap enrollments for admin approval instead of auto-approving")

	// Embedded router tunables.
	rootCmd.Flags().DurationVar(&routerTunables.ControlPlaneSyncInterval, "router-control-plane-sync-interval", 0, "How often the router renews its lease and pulls keys, routers, bans and policy from the control plane (0 keeps the component default)")
	rootCmd.Flags().IntVar(&routerTunables.LowWaterMark, "router-low-watermark", 0, "Connection manager low watermark (0 is 15% below the high watermark)")
	rootCmd.Flags().IntVar(&routerTunables.HighWaterMark, "router-high-watermark", 0, "Connection manager high watermark (0 keeps the component default)")
	rootCmd.Flags().IntVar(&routerTunables.ConnsPerSourceIP, "router-conns-per-source-ip", 0, "Per-source-IP connection budget (0 follows the high watermark; proxied peers share source IPs)")
	rootCmd.Flags().DurationVar(&routerTunables.RelayLimitDuration, "router-relay-limit-duration", 0, "Relayed connection lifetime (0 keeps the component default of 1h; use e.g. 24h for longer)")
	rootCmd.Flags().Var(&routerTunables.RelayLimitData, "router-relay-limit-data", "Bytes relayed per direction per connection, e.g. 512MiB (0 keeps the component default: no limit)")
	rootCmd.Flags().DurationVar(&routerTunables.ShutdownLeaseTTL, "router-shutdown-lease-ttl", router.DefaultShutdownLeaseTTL, "Sent in the embedded router's last lease when it stops: how long it expects to be away, which is how long the control plane keeps listing it (0 sends nothing)")
	rootCmd.Flags().DurationVar(&routerTunables.AuthDeadline, "router-auth-deadline", router.DefaultAuthDeadline, "The embedded router closes an inbound connection whose peer has not passed the mesh handshake within this time (0 keeps every connection)")
	rootCmd.Flags().BoolVar(&routerAllowLoopback, "router-allow-loopback", true, "Advertise loopback addresses (disable on public deployments)")
	rootCmd.PersistentFlags().BoolVar(&fipsFlag, "fips", fipsmode.BuildStrict(), "Require strict FIPS 140-3 runtime enforcement (or env AGENTMESH_FIPS=true); requires a validated Go cryptographic module (GOFIPS140=v1.26.0) and GODEBUG=fips140=only")

	rootCmd.AddCommand(newAdminSubcommands()...)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := rootCmd.ExecuteContext(ctx); err != nil {
		os.Exit(1)
	}
}

// bannerSecrets records which credentials the operator supplied (flag or
// env). Those are theirs already and stdout is often a log pipeline, so the
// banner names the source instead of echoing the value; tokens agentmesh-one
// generated itself are shown, since this is where the operator learns them.
type bannerSecrets struct {
	adminSupplied bool
	joinSupplied  bool
}

func printBanner(srv *standalone.Server, tun tunnel.Tunnel, secrets bannerSecrets) {
	base := srv.PublicURL()
	adminShown := srv.AdminToken()
	if secrets.adminSupplied {
		adminShown = "(supplied via --admin-token-path / AGENTMESH_ADMIN_TOKEN)"
	}
	fmt.Println("══════════════════════════════════════════════════════════════════")
	fmt.Println("Agent Mesh standalone mesh is ready!")
	fmt.Println()
	fmt.Printf("API URL:      %s\n", base)
	if tun != nil {
		fmt.Printf("Tunnel:       %s -> http://%s\n", tun.URL(), srv.Addr())
	}
	fmt.Printf("Web Console:  %s/console\n", base)
	fmt.Printf("Ingress URL:  %s\n", srv.IngressURL())
	fmt.Printf("Router Peer:  %s\n", srv.PeerID())
	fmt.Printf("Admin Token:  %s\n", adminShown)
	switch {
	case srv.JoinToken() == "":
		fmt.Println("Join Token:   disabled (--no-join-token); enroll devices with `agentmesh-one token qr` / `token create` or OIDC")
	case secrets.joinSupplied:
		fmt.Println("Join Token:   (supplied via --token-path / AGENTMESH_TOKEN)")
		fmt.Println()
		fmt.Println("To enroll a node:")
		fmt.Printf("  agentmesh-node join %s --bootstrap-token-path <file with the join token>\n", base)
	default:
		fmt.Printf("Join Token:   %s\n", srv.JoinToken())
		fmt.Println()
		fmt.Println("To enroll a node:")
		// The token is persisted next to the database; a file beats a value
		// in the shell history, like agentmesh-node's own help recommends.
		fmt.Printf("  agentmesh-node join %s --bootstrap-token-path %s\n", base, srv.JoinTokenPath())
	}
	fmt.Println("══════════════════════════════════════════════════════════════════")
}

// isExternallyReachableHTTPS reports whether rawURL is a non-loopback https://
// URL that a remote phone can actually dial and trust.
func isExternallyReachableHTTPS(rawURL string) bool {
	if err := api.ValidateControlPlaneTransport(rawURL, false); err != nil {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return false
	}
	return true
}

// printBootEnrollQR mints the per-boot device token and draws it under the
// banner; `agentmesh-one token qr` produces further ones on demand. Without a
// public https URL there is nothing a remote phone could dial and trust, so no
// token is spent and a hint is printed instead.
func printBootEnrollQR(ctx context.Context, srv *standalone.Server, maxUsages int) error {
	return printBootEnrollQRTo(ctx, os.Stdout, srv, maxUsages)
}

func printBootEnrollQRTo(ctx context.Context, w io.Writer, srv *standalone.Server, maxUsages int) error {
	if !isExternallyReachableHTTPS(srv.PublicURL()) {
		_, _ = fmt.Fprintf(w, "\nDevice enrollment QR skipped: devices only trust an externally reachable https control plane.\n"+
			"Run with --tunnel %s or --external-url https://... to enroll phones.\n", strings.Join(tunnel.Names(), "|"))
		return nil
	}
	tok, err := srv.MintDeviceEnrollmentToken(ctx, standalone.DeviceTokenTTL, maxUsages)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(w)
	return printEnrollQR(w, srv.PublicURL(), tok, standalone.DeviceTokenTTL, maxUsages)
}

// tunnelOptions collects what openTunnel needs from the flags.
type tunnelOptions struct {
	provider        string
	bindAddress     string
	port            int
	dataDir         string
	cloudflaredPath string
	install         bool
	token           string
	externalURL     string
}

// openTunnel publishes the listener that Start is about to bind. The
// connector dials the bind host, or loopback when binding all interfaces.
func openTunnel(ctx context.Context, o tunnelOptions) (tunnel.Tunnel, error) {
	p, err := tunnel.Lookup(o.provider)
	if err != nil {
		return nil, err
	}
	if cf, ok := p.(*tunnel.Cloudflare); ok {
		cf.Binary = o.cloudflaredPath
		cf.InstallDir = filepath.Join(o.dataDir, "bin")
		cf.Consent = installConsent(o.install)
		cf.Token = o.token
		cf.ExternalURL = o.externalURL
	}
	host := o.bindAddress
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	target := "http://" + net.JoinHostPort(host, strconv.Itoa(o.port))
	logger.Infow("Opening tunnel", "provider", p.Name(), "target", target)
	return p.Open(ctx, target)
}

// installConsent decides whether a missing connector may be downloaded:
// --tunnel-install says yes up front; otherwise an interactive terminal is
// asked, and a non-interactive run is refused (a container or service must
// opt in explicitly rather than fetch binaries on its own).
func installConsent(preApproved bool) func(version, url string) bool {
	return func(version, url string) bool {
		fmt.Printf("cloudflared is not installed. agentmesh-one can download release %s (SHA-256 verified) from\n  %s\ninto its data directory. Installing cloudflared means accepting Cloudflare's license:\n  %s\n",
			version, url, tunnel.CloudflaredLicenseURL)
		if preApproved {
			fmt.Println("Proceeding (--tunnel-install).")
			return true
		}
		if !stdinIsTerminal() {
			fmt.Println("Not a terminal: pass --tunnel-install to accept, or install cloudflared yourself.")
			return false
		}
		fmt.Print("Download and accept? [y/N] ")
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
			return true
		}
		if err != nil {
			// /dev/null is a char device too; EOF is the tell.
			fmt.Println("\nNo answer: pass --tunnel-install to accept, or install cloudflared yourself.")
		}
		return false
	}
}

// freePort asks the kernel for an unused port on host; the listener is
// released immediately, so the port is only reserved by convention.
func freePort(host string) (int, error) {
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return 0, err
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// secretFromPathOrEnv reads a credential from path when given, else from
// the named environment variable; "" means neither was set. A path that is
// set but unreadable or empty is an error, not a silent fallback.
func secretFromPathOrEnv(path, env string) (string, error) {
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		secret := strings.TrimSpace(string(data))
		if secret == "" {
			return "", fmt.Errorf("%s is empty", path)
		}
		return secret, nil
	}
	return strings.TrimSpace(os.Getenv(env)), nil
}
