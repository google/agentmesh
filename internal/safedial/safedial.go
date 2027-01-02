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

// Package safedial provides SSRF-hardened TCP dialing and IP classification
// backed by the IANA IPv4 and IPv6 Special-Purpose Address Registries.
package safedial

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// Policy selects which destination IP classes are permitted by IsForbidden and DialTCP.
type Policy int

const (
	// PolicyPublicOnly permits only public global unicast addresses. Loopback,
	// private (RFC 1918 / ULA), CGNAT (100.64.0.0/10), link-local (including
	// cloud IMDS 169.254.169.254), multicast, unspecified, and all IANA
	// special-purpose IPv4/IPv6 ranges are refused.
	PolicyPublicOnly Policy = iota

	// PolicyLoopbackOnly permits only loopback addresses (127.0.0.0/8, ::1).
	// Rejects private, CGNAT, link-local, and public IPs so DNS rebinding on a
	// local hostname cannot pivot off-host.
	PolicyLoopbackOnly

	// PolicyPrivateAndPublic permits public global unicast and private/CGNAT
	// ranges (RFC 1918, IPv6 ULA, 100.64.0.0/10) for internal collectors while
	// still blocking loopback, link-local (IMDS), multicast, unspecified, and
	// IANA special-purpose / tunneling ranges.
	PolicyPrivateAndPublic

	// PolicyAllowLocal permits loopback, private, and public addresses while
	// still blocking unspecified, multicast, and link-local (IMDS) addresses.
	PolicyAllowLocal
)

var (
	// ianaSpecialV4 covers IANA IPv4 Special-Purpose Address Registry ranges
	// that are never routable public destinations (excluding CGNAT 100.64.0.0/10
	// which is checked separately for PolicyPublicOnly).
	ianaSpecialV4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "This" network
		netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF Protocol Assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
		netip.MustParsePrefix("192.88.99.0/24"),  // RFC 3068 / 7526 6to4 Relay Anycast
		netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 Reserved / Class E + limited broadcast
	}

	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10") // RFC 6598 Shared Address Space
	globalUnicastV6 = netip.MustParsePrefix("2000::/3")      // RFC 4291 / IANA Global Unicast

	// ianaSpecialV6 covers IANA IPv6 Special-Purpose prefixes carved out of
	// 2000::/3 (non-2000::/3 space such as ::/96, ::ffff:0:0:0/96, 64:ff9b::/96,
	// 64:ff9b:1::/48, 100::/64, 5f00::/16, fec0::/10 is rejected by requiring
	// globalUnicastV6).
	ianaSpecialV6 = []netip.Prefix{
		netip.MustParsePrefix("2001::/23"),     // RFC 2928 IETF Protocol Assignments (incl. Teredo 2001::/32, BMWG)
		netip.MustParsePrefix("2001:db8::/32"), // RFC 3849 Documentation
		netip.MustParsePrefix("2002::/16"),     // RFC 3056 6to4
		netip.MustParsePrefix("3fff::/20"),     // RFC 9637 Documentation
	}

	// allowLocalBlockedV4 covers non-routable IPv4 ranges that remain blocked
	// even under PolicyAllowLocal.
	allowLocalBlockedV4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),   // RFC 1122 "This" network
		netip.MustParsePrefix("240.0.0.0/4"), // RFC 1112 Reserved / Class E + limited broadcast
	}

	// allowLocalBlockedV6 covers IPv4-encapsulating / translation IPv6 prefixes
	// that could tunnel to forbidden link-local/IMDS IPv4 targets even under
	// PolicyAllowLocal (note ::1 loopback is explicitly permitted before these
	// prefixes are checked).
	allowLocalBlockedV6 = []netip.Prefix{
		netip.MustParsePrefix("::/96"),           // RFC 4291 Deprecated IPv4-Compatible
		netip.MustParsePrefix("::ffff:0:0:0/96"), // RFC 2765 SIIT IPv4-Translated
		netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 Well-Known Prefix NAT64
		netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 Local-Use NAT64
		netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo
		netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4
	}
)

// IsForbidden reports whether addr is disallowed under policy.
// Any address carrying an IPv6 zone identifier is unconditionally forbidden
// (link-local destinations are disallowed under every policy, and netip.Prefix
// matching ignores zoned addresses). IPv4-mapped IPv6 addresses (::ffff:a.b.c.d)
// are unmapped before evaluation.
func IsForbidden(addr netip.Addr, policy Policy) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	ip := addr.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	switch policy {
	case PolicyLoopbackOnly:
		return !ip.IsLoopback()
	case PolicyAllowLocal:
		if ip.IsLoopback() {
			return false
		}
		if ip.Is4() {
			return matchesAnyPrefix(ip, allowLocalBlockedV4)
		}
		return matchesAnyPrefix(ip, allowLocalBlockedV6)
	case PolicyPrivateAndPublic:
		if ip.IsLoopback() {
			return true
		}
		if ip.Is4() {
			return !ip.IsGlobalUnicast() || isSpecialPrefixV4(ip, false)
		}
		if ip.IsPrivate() {
			return false
		}
		return !globalUnicastV6.Contains(ip) || matchesAnyPrefix(ip, ianaSpecialV6)
	case PolicyPublicOnly:
		if ip.IsLoopback() || ip.IsPrivate() {
			return true
		}
		if ip.Is4() {
			return !ip.IsGlobalUnicast() || isSpecialPrefixV4(ip, true)
		}
		return !globalUnicastV6.Contains(ip) || matchesAnyPrefix(ip, ianaSpecialV6)
	default:
		// Fail closed on unknown policy values.
		return true
	}
}

func matchesAnyPrefix(ip netip.Addr, prefixes []netip.Prefix) bool {
	for _, pfx := range prefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func isSpecialPrefixV4(ip netip.Addr, blockCGNAT bool) bool {
	if blockCGNAT && cgnatPrefix.Contains(ip) {
		return true
	}
	return matchesAnyPrefix(ip, ianaSpecialV4)
}

// DialTCP resolves addr and opens a TCP connection only to IP addresses
// permitted by policy. It validates resolved IPs before dialing and enforces
// the same policy again in net.Dialer.ControlContext right before connect(2).
func DialTCP(ctx context.Context, addr string, policy Policy, d net.Dialer) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	if parsed, pErr := netip.ParseAddr(host); pErr == nil {
		ips = []netip.Addr{parsed}
	} else {
		resolver := d.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		resolved, rErr := resolver.LookupNetIP(ctx, "ip", host)
		if rErr != nil {
			return nil, rErr
		}
		ips = resolved
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %s", host)
	}
	var allowed []netip.Addr
	for _, ip := range ips {
		if !IsForbidden(ip, policy) {
			allowed = append(allowed, ip)
		}
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("dial to %s refused: resolved IP is in a forbidden range", host)
	}

	origControlContext := d.ControlContext
	origControl := d.Control
	// Go ignores Dialer.Control whenever Dialer.ControlContext is non-nil;
	// install the connect-time check on ControlContext and clear Control so
	// caller-provided ControlContext hooks cannot bypass safedial.
	d.Control = nil
	d.ControlContext = func(cctx context.Context, network, address string, c syscall.RawConn) error {
		ctrlHost, _, splitErr := net.SplitHostPort(address)
		if splitErr != nil {
			return fmt.Errorf("safedial: invalid resolved address %q: %w", address, splitErr)
		}
		ctrlIP, parseErr := netip.ParseAddr(ctrlHost)
		if parseErr != nil || IsForbidden(ctrlIP, policy) {
			return fmt.Errorf("safedial: connection to %s refused by policy", ctrlHost)
		}
		if origControlContext != nil {
			return origControlContext(cctx, network, address, c)
		}
		if origControl != nil {
			return origControl(network, address, c)
		}
		return nil
	}

	var lastErr error
	for _, ip := range allowed {
		conn, dErr := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.WithZone("").Unmap().String(), port))
		if dErr == nil {
			return conn, nil
		}
		lastErr = dErr
	}
	return nil, lastErr
}
