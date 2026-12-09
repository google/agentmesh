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
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseForwardTarget(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "egress://pg.internal.example:5432", want: "pg.internal.example:5432"},
		{in: "pg.internal.example:5432", want: "pg.internal.example:5432"},
		{in: "egress://pg.internal.example", wantErr: true},
		{in: "egress://pg.internal.example:0", wantErr: true},
		{in: "egress://pg.internal.example:99999", wantErr: true},
		{in: "egress://pg.internal.example:5432/extra", wantErr: true},
		{in: "egress://:5432", wantErr: true},
	}
	for _, tc := range tests {
		got, err := parseForwardTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("parseForwardTarget(%q) succeeded with %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("parseForwardTarget(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("parseForwardTarget(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRunForwardListener(t *testing.T) {
	var seenHost, seenAuth string
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
			return
		}
		seenHost = r.Host
		seenAuth = r.Header.Get("Proxy-Authorization")
		rc := http.NewResponseController(w)
		conn, _, err := rc.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err == nil && line == "HELLO\n" {
			_, _ = io.WriteString(conn, "WORLD\n")
		}
	}))
	defer proxySrv.Close()
	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- runForwardListener(ctx, "pg.internal.example:5432", "127.0.0.1:0", func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", proxyAddr)
		}, "task-secret", readyCh)
	}()

	var listenAddr string
	select {
	case listenAddr = <-readyCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for forward listener")
	}

	conn, err := net.DialTimeout("tcp", listenAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("Dial forward listener: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := io.WriteString(conn, "HELLO\n"); err != nil {
		t.Fatalf("Write HELLO: %v", err)
	}
	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("Read WORLD: %v", err)
	}
	if reply != "WORLD\n" {
		t.Fatalf("got reply %q, want WORLD\\n", reply)
	}
	if seenHost != "pg.internal.example:5432" {
		t.Fatalf("seenHost = %q, want pg.internal.example:5432", seenHost)
	}
	if seenAuth != "Bearer task-secret" {
		t.Fatalf("seenAuth = %q, want Bearer task-secret", seenAuth)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("runForwardListener returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for runForwardListener shutdown")
	}
}

func TestBuildForwardDialerTLSAndPlaintextWarning(t *testing.T) {
	var seenAuth string
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
			return
		}
		seenAuth = r.Header.Get("Proxy-Authorization")
		rc := http.NewResponseController(w)
		conn, _, err := rc.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err == nil && line == "PING\n" {
			_, _ = io.WriteString(conn, "PONG\n")
		}
	}))
	defer tlsSrv.Close()

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	var warnBuf bytes.Buffer
	dialTLS, err := buildForwardDialer(tlsSrv.URL, caFile, &warnBuf)
	if err != nil {
		t.Fatalf("buildForwardDialer(https): %v", err)
	}
	if warnBuf.Len() != 0 {
		t.Fatalf("unexpected warning for https: %q", warnBuf.String())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- runForwardListener(ctx, "db.internal.example:5432", "127.0.0.1:0", dialTLS, "tls-secret-tok", readyCh)
	}()

	listenAddr := <-readyCh
	c, err := net.DialTimeout("tcp", listenAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial forward: %v", err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "PING\n"); err != nil {
		t.Fatalf("write PING: %v", err)
	}
	reply, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || reply != "PONG\n" {
		t.Fatalf("reply = %q, err = %v, want PONG\\n", reply, err)
	}
	if seenAuth != "Bearer tls-secret-tok" {
		t.Fatalf("seenAuth = %q, want Bearer tls-secret-tok", seenAuth)
	}
	cancel()
	<-errCh

	// Non-loopback http:// must emit a plaintext warning.
	warnBuf.Reset()
	if _, err := buildForwardDialer("http://10.0.0.5:8080", "", &warnBuf); err != nil {
		t.Fatalf("buildForwardDialer(non-loopback http): %v", err)
	}
	if !strings.Contains(warnBuf.String(), "plaintext TCP") {
		t.Fatalf("expected plaintext warning for non-loopback http://, got %q", warnBuf.String())
	}

	// https:// without --ca-cert must not panic (Defect #17).
	if dialer, err := buildForwardDialer("https://127.0.0.1:8443", "", &warnBuf); err != nil || dialer == nil {
		t.Fatalf("buildForwardDialer(https without ca-cert): dialerNil=%v err=%v", dialer == nil, err)
	}

	// http:// with --ca-cert must be rejected.
	if _, err := buildForwardDialer("http://127.0.0.1:8080", "/tmp/ca.pem", &warnBuf); err == nil {
		t.Fatal("buildForwardDialer(http with ca-cert) = nil, want error")
	}
}
