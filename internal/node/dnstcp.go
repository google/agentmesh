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

package node

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	madns "github.com/multiformats/go-multiaddr-dns"
)

// fqdnName ensures name ends with a trailing dot so net.Resolver queries it as
// a rooted FQDN without expanding local resolv.conf search domains (e.g. ndots:5).
func fqdnName(name string) string {
	if strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

// tcpFallbackResolver wraps a madns.BasicResolver and retries LookupTXT with
// a direct DNS-over-TCP exchange whenever the wrapped (UDP-based) lookup
// comes back empty. Some networks silently drop or corrupt UDP DNS responses
// once they're large enough to need fragmentation, instead of returning the
// truncated reply a resolver would normally retry over TCP on its own - which
// breaks resolution of libp2p's dnsaddr TXT records (often several entries)
// even though the record itself is fine and a plain TCP query resolves it.
type tcpFallbackResolver struct {
	def madns.BasicResolver
	// servers overrides the nameservers used for the TCP retry; only set in
	// tests. Production leaves this nil and reads /etc/resolv.conf fresh on
	// every fallback instead, so nameserver changes take effect immediately.
	servers []string
}

var _ madns.BasicResolver = (*tcpFallbackResolver)(nil)

// newTCPFallbackResolver builds a tcpFallbackResolver backed by def. The
// system's configured nameservers are read from /etc/resolv.conf on demand
// for each TCP retry (see LookupTXT) rather than cached here, so the node
// keeps working across VPN connects, Wi-Fi switches, and DHCP renewals
// without needing a restart.
func newTCPFallbackResolver(def madns.BasicResolver) *tcpFallbackResolver {
	return &tcpFallbackResolver{def: def}
}

func (r *tcpFallbackResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return r.def.LookupIPAddr(ctx, host)
}

func (r *tcpFallbackResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	txt, err := r.def.LookupTXT(ctx, name)
	if err == nil && len(txt) > 0 {
		return txt, nil
	}
	// r.servers is a test-only override; production always re-reads
	// /etc/resolv.conf here so nameserver changes take effect immediately.
	servers := r.servers
	if len(servers) == 0 {
		var sysErr error
		servers, sysErr = systemNameservers()
		if sysErr != nil {
			logger.Debugw("dnstcp: no nameservers for TCP fallback", "error", sysErr)
		}
	}
	if len(servers) == 0 {
		return txt, err
	}
	tcpTXT, tcpErr := lookupTXTOverTCP(ctx, name, servers)
	if tcpErr != nil || len(tcpTXT) == 0 {
		logger.Debugw("dnstcp: TCP fallback for TXT also failed", "name", name, "error", tcpErr)
		return txt, err
	}
	logger.Debugw("dnstcp: recovered TXT records via TCP after an empty UDP result", "records", len(tcpTXT), "name", name)
	return tcpTXT, nil
}

// lookupTXTOverTCP resolves a TXT record over DNS-over-TCP (RFC 1035 §4.2.2)
// against servers in order using Go's pure-Go stdlib net.Resolver. Because
// *net.TCPConn does not implement net.PacketConn, net.Resolver automatically
// uses 2-byte big-endian length-prefixed TCP framing, validates TXID/RCode,
// concatenates multi-string TXT RDATA, and honors context cancellation.
func lookupTXTOverTCP(ctx context.Context, name string, servers []string) ([]string, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	fqdn := fqdnName(name)
	var lastErr error
	for _, server := range servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		srv := server
		var dialed atomic.Bool
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				// Bound net.Resolver's internal resolv.conf retry loop to a
				// single TCP attempt per server before failing over to the next.
				if !dialed.CompareAndSwap(false, true) {
					return nil, errors.New("dnstcp: server already attempted")
				}
				return d.DialContext(dialCtx, "tcp", srv)
			},
		}
		qCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		txt, err := r.LookupTXT(qCtx, fqdn)
		cancel()
		if err == nil {
			return txt, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// resolvConfPath is a package-level var (rather than a hardcoded literal)
// purely so tests can point it at a fixture without touching the real file.
var resolvConfPath = "/etc/resolv.conf"

// systemNameservers reads the "nameserver" entries from /etc/resolv.conf.
// It returns a nil slice, not an error, when the file doesn't exist (e.g. on
// Windows) so callers can silently skip the TCP fallback there.
func systemNameservers() ([]string, error) {
	data, err := os.ReadFile(resolvConfPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return parseNameservers(string(data)), nil
}

// parseNameservers extracts "host:port" nameserver entries (port 53) from
// the contents of a resolv.conf file.
func parseNameservers(resolvConf string) []string {
	var servers []string
	for _, line := range strings.Split(resolvConf, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		servers = append(servers, net.JoinHostPort(fields[1], "53"))
	}
	return servers
}

func init() {
	r, err := madns.NewResolver(madns.WithDefaultResolver(newTCPFallbackResolver(net.DefaultResolver)))
	if err != nil {
		logger.Warnw("dnstcp: failed to install TCP-fallback DNS resolver, dnsaddr resolution keeps its default UDP-only behavior", "error", err)
		return
	}
	madns.DefaultResolver = r
}
