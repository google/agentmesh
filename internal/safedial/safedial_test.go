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

package safedial

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestIsForbidden(t *testing.T) {
	cases := []struct {
		name          string
		ip            string
		policy        Policy
		wantForbidden bool
	}{
		// Public-only policy
		{"public v4 allowed", "8.8.8.8", PolicyPublicOnly, false},
		{"public v6 allowed", "2606:4700:4700::1111", PolicyPublicOnly, false},
		{"public v6 google dns allowed", "2001:4860:4860::8888", PolicyPublicOnly, false},
		{"v4-mapped public allowed", "::ffff:1.1.1.1", PolicyPublicOnly, false},
		{"zoned unspecified v6 blocked", "::%lo", PolicyPublicOnly, true},
		{"zoned NAT64 IMDS blocked", "64:ff9b::169.254.169.254%eth0", PolicyPublicOnly, true},
		{"zoned 6to4 loopback blocked", "2002:7f00:0001::1%eth0", PolicyPublicOnly, true},
		{"zoned v4-mapped loopback blocked", "::ffff:127.0.0.1%eth0", PolicyPublicOnly, true},
		{"zoned public v6 blocked", "2606:4700:4700::1111%eth0", PolicyPublicOnly, true},
		{"deprecated v4-compatible ::/96 IMDS blocked", "::169.254.169.254", PolicyPublicOnly, true},
		{"SIIT v4-translated ::ffff:0:0:0/96 IMDS blocked", "::ffff:0:169.254.169.254", PolicyPublicOnly, true},
		{"v6 RFC 9637 documentation 3fff::/20 blocked", "3fff::1", PolicyPublicOnly, true},
		{"v6 RFC 9602 SRv6 5f00::/16 blocked", "5f00::1", PolicyPublicOnly, true},
		{"unspecified v4 blocked", "0.0.0.0", PolicyPublicOnly, true},
		{"this network 0/8 blocked", "0.1.2.3", PolicyPublicOnly, true},
		{"loopback v4 blocked", "127.0.0.1", PolicyPublicOnly, true},
		{"v4-mapped loopback blocked", "::ffff:127.0.0.1", PolicyPublicOnly, true},
		{"loopback v6 blocked", "::1", PolicyPublicOnly, true},
		{"RFC1918 10/8 blocked", "10.0.0.1", PolicyPublicOnly, true},
		{"RFC1918 172.16/12 blocked", "172.16.0.1", PolicyPublicOnly, true},
		{"RFC1918 192.168/16 blocked", "192.168.1.1", PolicyPublicOnly, true},
		{"CGNAT 100.64/10 blocked", "100.64.0.1", PolicyPublicOnly, true},
		{"IMDS link-local blocked", "169.254.169.254", PolicyPublicOnly, true},
		{"IETF protocol 192.0.0/24 blocked", "192.0.0.1", PolicyPublicOnly, true},
		{"TEST-NET-1 blocked", "192.0.2.1", PolicyPublicOnly, true},
		{"6to4 relay anycast 192.88.99/24 blocked", "192.88.99.1", PolicyPublicOnly, true},
		{"benchmark 198.18/15 blocked", "198.18.0.1", PolicyPublicOnly, true},
		{"TEST-NET-2 blocked", "198.51.100.1", PolicyPublicOnly, true},
		{"TEST-NET-3 blocked", "203.0.113.1", PolicyPublicOnly, true},
		{"class E 240/4 blocked", "240.0.0.1", PolicyPublicOnly, true},
		{"multicast blocked", "224.0.0.1", PolicyPublicOnly, true},
		{"v6 link-local blocked", "fe80::1", PolicyPublicOnly, true},
		{"v6 ULA blocked", "fd12:3456::1", PolicyPublicOnly, true},
		{"v6 NAT64 well-known blocked", "64:ff9b::a9fe:a9fe", PolicyPublicOnly, true},
		{"v6 NAT64 local-use blocked", "64:ff9b:1::1", PolicyPublicOnly, true},
		{"v6 discard 100::/64 blocked", "100::1", PolicyPublicOnly, true},
		{"v6 Teredo 2001::/32 blocked", "2001::1", PolicyPublicOnly, true},
		{"v6 BMWG 2001:2::/48 blocked", "2001:2::1", PolicyPublicOnly, true},
		{"v6 documentation 2001:db8::/32 blocked", "2001:db8::1", PolicyPublicOnly, true},
		{"v6 6to4 2002::/16 blocked", "2002:7f00:0001::1", PolicyPublicOnly, true},
		{"v6 deprecated site-local fec0::/10 blocked", "fec0::1", PolicyPublicOnly, true},

		// Loopback-only policy
		{"loopback v4 allowed", "127.0.0.1", PolicyLoopbackOnly, false},
		{"loopback v6 allowed", "::1", PolicyLoopbackOnly, false},
		{"RFC1918 blocked in loopback-only", "10.0.0.1", PolicyLoopbackOnly, true},
		{"IMDS blocked in loopback-only", "169.254.169.254", PolicyLoopbackOnly, true},
		{"public blocked in loopback-only", "8.8.8.8", PolicyLoopbackOnly, true},

		// Private-and-public policy (corporate OTLP collectors)
		{"RFC1918 allowed in private+public", "10.20.30.40", PolicyPrivateAndPublic, false},
		{"CGNAT allowed in private+public", "100.64.10.2", PolicyPrivateAndPublic, false},
		{"ULA allowed in private+public", "fd12:3456::1", PolicyPrivateAndPublic, false},
		{"public allowed in private+public", "8.8.8.8", PolicyPrivateAndPublic, false},
		{"loopback blocked in private+public", "127.0.0.1", PolicyPrivateAndPublic, true},
		{"IMDS blocked in private+public", "169.254.169.254", PolicyPrivateAndPublic, true},
		{"6to4 relay blocked in private+public", "192.88.99.1", PolicyPrivateAndPublic, true},
		{"NAT64 blocked in private+public", "64:ff9b::169.254.169.254", PolicyPrivateAndPublic, true},

		// Allow-local policy (local egress targets)
		{"loopback allowed in allow-local", "127.0.0.1", PolicyAllowLocal, false},
		{"loopback v6 allowed in allow-local", "::1", PolicyAllowLocal, false},
		{"RFC1918 allowed in allow-local", "10.0.0.1", PolicyAllowLocal, false},
		{"public allowed in allow-local", "8.8.8.8", PolicyAllowLocal, false},
		{"IMDS still blocked in allow-local", "169.254.169.254", PolicyAllowLocal, true},
		{"0/8 still blocked in allow-local", "0.1.2.3", PolicyAllowLocal, true},
		{"limited broadcast still blocked in allow-local", "255.255.255.255", PolicyAllowLocal, true},
		{"NAT64 IMDS still blocked in allow-local", "64:ff9b::169.254.169.254", PolicyAllowLocal, true},
		{"NAT64 local-use IMDS still blocked in allow-local", "64:ff9b:1::a9fe:a9fe", PolicyAllowLocal, true},
		{"SIIT IMDS still blocked in allow-local", "::ffff:0:169.254.169.254", PolicyAllowLocal, true},
		{"deprecated v4-compat IMDS still blocked in allow-local", "::169.254.169.254", PolicyAllowLocal, true},
		{"6to4 IMDS still blocked in allow-local", "2002:a9fe:a9fe::1", PolicyAllowLocal, true},
		{"Teredo still blocked in allow-local", "2001::1", PolicyAllowLocal, true},
		{"zoned v6 still blocked in allow-local", "::%lo", PolicyAllowLocal, true},
		{"v6 link-local still blocked in allow-local", "fe80::1", PolicyAllowLocal, true},
		{"multicast still blocked in allow-local", "224.0.0.1", PolicyAllowLocal, true},

		// Unknown policy fails closed
		{"unknown policy fails closed", "8.8.8.8", Policy(99), true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip := netip.MustParseAddr(tc.ip)
			if got := IsForbidden(ip, tc.policy); got != tc.wantForbidden {
				t.Fatalf("IsForbidden(%s, %d) = %v, want %v", tc.ip, tc.policy, got, tc.wantForbidden)
			}
		})
	}

	t.Run("invalid addr fails closed", func(t *testing.T) {
		if !IsForbidden(netip.Addr{}, PolicyAllowLocal) {
			t.Fatal("expected invalid zero netip.Addr to be forbidden")
		}
	})
}

func TestDialTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	cases := []struct {
		name       string
		addr       string
		policy     Policy
		wantErrSub string
	}{
		{
			name:   "loopback allowed under PolicyLoopbackOnly",
			addr:   ln.Addr().String(),
			policy: PolicyLoopbackOnly,
		},
		{
			name:   "loopback allowed under PolicyAllowLocal",
			addr:   ln.Addr().String(),
			policy: PolicyAllowLocal,
		},
		{
			name:       "loopback refused under PolicyPublicOnly",
			addr:       ln.Addr().String(),
			policy:     PolicyPublicOnly,
			wantErrSub: "forbidden range",
		},
		{
			name:       "loopback refused under PolicyPrivateAndPublic",
			addr:       ln.Addr().String(),
			policy:     PolicyPrivateAndPublic,
			wantErrSub: "forbidden range",
		},
		{
			name:       "IMDS refused even under PolicyAllowLocal",
			addr:       "169.254.169.254:80",
			policy:     PolicyAllowLocal,
			wantErrSub: "forbidden range",
		},
		{
			name:       "malformed address rejected",
			addr:       "no-port-here",
			policy:     PolicyPublicOnly,
			wantErrSub: "missing port",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := DialTCP(ctx, tc.addr, tc.policy, net.Dialer{Timeout: 2 * time.Second})
			if tc.wantErrSub != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("DialTCP() err = %v, want substring %q", err, tc.wantErrSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("DialTCP() unexpected err = %v", err)
			}
			_ = conn.Close()
		})
	}

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	t.Run("chains caller ControlContext and Control hooks", func(t *testing.T) {
		var ctrlCtxCalled atomic.Bool
		conn, err := DialTCP(ctx, ln.Addr().String(), PolicyLoopbackOnly, net.Dialer{
			Timeout: 2 * time.Second,
			ControlContext: func(_ context.Context, _, _ string, _ syscall.RawConn) error {
				ctrlCtxCalled.Store(true)
				return nil
			},
		})
		if err != nil {
			t.Fatalf("DialTCP with ControlContext: %v", err)
		}
		_ = conn.Close()
		if !ctrlCtxCalled.Load() {
			t.Fatal("caller ControlContext was not invoked")
		}

		var ctrlCalled atomic.Bool
		conn, err = DialTCP(ctx, ln.Addr().String(), PolicyLoopbackOnly, net.Dialer{
			Timeout: 2 * time.Second,
			Control: func(_, _ string, _ syscall.RawConn) error {
				ctrlCalled.Store(true)
				return nil
			},
		})
		if err != nil {
			t.Fatalf("DialTCP with Control: %v", err)
		}
		_ = conn.Close()
		if !ctrlCalled.Load() {
			t.Fatal("caller Control was not invoked")
		}
	})

	t.Run("hostname resolution respects policy", func(t *testing.T) {
		localAddr := net.JoinHostPort("localhost", port)
		if _, err := DialTCP(ctx, localAddr, PolicyPublicOnly, net.Dialer{Timeout: 2 * time.Second}); err == nil || !strings.Contains(err.Error(), "forbidden range") {
			t.Fatalf("DialTCP(localhost, PolicyPublicOnly) err = %v, want forbidden range", err)
		}
		conn, err := DialTCP(ctx, localAddr, PolicyLoopbackOnly, net.Dialer{Timeout: 2 * time.Second})
		if err != nil {
			t.Fatalf("DialTCP(localhost, PolicyLoopbackOnly) err = %v", err)
		}
		_ = conn.Close()
	})
}
