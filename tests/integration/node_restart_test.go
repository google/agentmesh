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

package integration_test

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/internal/node"
	"github.com/google/agentmesh/internal/standalone"
)

// TestNodeRestartsWithSpentBootstrapToken pins the restart of a node whose
// command line never changes, as under systemd or a container spec: the
// single-use bootstrap token it enrolled with stays on the command line after
// it is spent. The restart starts from the stored identity instead of
// spending the token again, also when --control-plane names the same mesh
// differently, and a --control-plane for another mesh fails closed instead of
// enrolling there over the stored identity, with or without --join.
func TestNodeRestartsWithSpentBootstrapToken(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	srv := startRestartMesh(t, ctx)
	controlPlane := "http://" + srv.Addr()
	token, err := srv.MintDeviceEnrollmentToken(ctx, time.Hour, 1)
	if err != nil {
		t.Fatalf("mint single-use bootstrap token: %v", err)
	}
	tokenFile := tokenPath(t, token)

	nodeBin := buildBinary(t, "./cmd/agentmesh-node")
	dataDir := t.TempDir()
	runArgs := func(controlPlane, tokenFile string, extra ...string) []string {
		return append([]string{"run",
			"--control-plane", controlPlane,
			"--data-dir", dataDir,
			"--bootstrap-token-path", tokenFile,
			"--api-token-path", tokenPath(t, "test-token"),
			"--allow-loopback",
		}, extra...)
	}
	logDir := t.TempDir()

	first := launchNode(t, nodeBin, os.Environ(), filepath.Join(logDir, "first"), runArgs(controlPlane, tokenFile)...)
	first.waitForAPI(t)
	first.kill()

	// The token is spent: a node with an empty store cannot enroll with it.
	stranger := launchNode(t, nodeBin, os.Environ(), filepath.Join(logDir, "stranger"),
		"run", "--control-plane", controlPlane, "--data-dir", t.TempDir(),
		"--bootstrap-token-path", tokenFile, "--allow-loopback")
	if err := stranger.exitsWithin(t, 20*time.Second); err == nil {
		t.Fatalf("a fresh node enrolled with the spent token.\n--- node.log ---\n%s", stranger.log())
	}

	t.Run("same command line restarts from the stored identity", func(t *testing.T) {
		// The node serves its API only once it has started and authenticated
		// to the router, which with the token spent it can do only from the
		// identity, and so the peer ID, the first run stored.
		restarted := launchNode(t, nodeBin, os.Environ(), filepath.Join(logDir, "restarted"), runArgs(controlPlane, tokenFile)...)
		restarted.waitForAPI(t)
		port := restartMeshPort(t, srv)
		if fetchAdminStatus(t, port, srv.AdminToken()).enrolledNode(first.peerID.String()) == nil {
			t.Fatalf("control plane does not list the restarted peer %s as enrolled", first.peerID)
		}
		restarted.kill()
	})

	t.Run("same mesh written differently restarts with --join", func(t *testing.T) {
		// --join is a no-op on a restart, and the same control plane with
		// its scheme in capitals and a trailing slash is still the same
		// mesh, so the spent token is not tried again.
		sameMesh := "HTTP://" + srv.Addr() + "/"
		restarted := launchNode(t, nodeBin, os.Environ(), filepath.Join(logDir, "restarted-join"), runArgs(sameMesh, tokenFile, "--join")...)
		restarted.waitForAPI(t)
		restarted.kill()
	})

	t.Run("control plane of another mesh fails closed", func(t *testing.T) {
		other := startRestartMesh(t, ctx)
		otherToken, err := other.MintDeviceEnrollmentToken(ctx, time.Hour, 1)
		if err != nil {
			t.Fatalf("mint bootstrap token on the other mesh: %v", err)
		}
		identityBefore, urlBefore := storedIdentity(t, dataDir)

		switched := launchNode(t, nodeBin, os.Environ(), filepath.Join(logDir, "switched"),
			runArgs("http://"+other.Addr(), tokenPath(t, otherToken))...)
		if err := switched.exitsWithin(t, 20*time.Second); err == nil {
			t.Fatalf("node exited cleanly, want a failure for a --control-plane that does not match the stored mesh.\n--- node.log ---\n%s", switched.log())
		}

		identityAfter, urlAfter := storedIdentity(t, dataDir)
		if urlAfter != urlBefore {
			t.Errorf("stored control plane = %q after the refused start, want %q", urlAfter, urlBefore)
		}
		if !bytes.Equal(identityAfter, identityBefore) {
			t.Errorf("stored identity changed after the refused start")
		}
		port := restartMeshPort(t, other)
		if fetchAdminStatus(t, port, other.AdminToken()).enrolledNode(first.peerID.String()) != nil {
			t.Errorf("the other mesh enrolled peer %s", first.peerID)
		}
	})

	t.Run("--join to another mesh without a terminal fails closed", func(t *testing.T) {
		// Switching meshes with --join is confirmed on a terminal, as an
		// interactive --join is; without one (stdin is not a terminal
		// here) it fails closed instead of switching unattended.
		other := startRestartMesh(t, ctx)
		otherToken, err := other.MintDeviceEnrollmentToken(ctx, time.Hour, 1)
		if err != nil {
			t.Fatalf("mint bootstrap token on the other mesh: %v", err)
		}
		identityBefore, urlBefore := storedIdentity(t, dataDir)

		switched := launchNode(t, nodeBin, os.Environ(), filepath.Join(logDir, "switched-join"),
			runArgs("http://"+other.Addr(), tokenPath(t, otherToken), "--join")...)
		if err := switched.exitsWithin(t, 20*time.Second); err == nil {
			t.Fatalf("node exited cleanly, want a failure for --join to another mesh without a terminal.\n--- node.log ---\n%s", switched.log())
		}
		if !strings.Contains(switched.log(), "agentmesh-node reset") {
			t.Errorf("failure does not tell the operator to reset first.\n--- node.log ---\n%s", switched.log())
		}

		identityAfter, urlAfter := storedIdentity(t, dataDir)
		if urlAfter != urlBefore {
			t.Errorf("stored control plane = %q after the refused switch, want %q", urlAfter, urlBefore)
		}
		if !bytes.Equal(identityAfter, identityBefore) {
			t.Errorf("stored identity changed after the refused switch")
		}
		port := restartMeshPort(t, other)
		if fetchAdminStatus(t, port, other.AdminToken()).enrolledNode(first.peerID.String()) != nil {
			t.Errorf("the other mesh enrolled peer %s", first.peerID)
		}
	})
}

// startRestartMesh starts an in-process control plane and router and waits
// until the router is active, so nodes can enroll and attach to it.
func startRestartMesh(t *testing.T, ctx context.Context) *standalone.Server {
	t.Helper()
	srv := startStandalone(t, ctx, standalone.Options{BindAddress: "127.0.0.1:0", DataDir: t.TempDir()})
	waitForActiveRouters(t, restartMeshPort(t, srv), 1, 10*time.Second)
	return srv
}

// restartMeshPort is the port srv serves its HTTP API on.
func restartMeshPort(t *testing.T, srv *standalone.Server) int {
	t.Helper()
	_, portStr, err := net.SplitHostPort(srv.Addr())
	if err != nil {
		t.Fatalf("split %q: %v", srv.Addr(), err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port %q: %v", portStr, err)
	}
	return port
}

// storedIdentity reads the credential and control plane URL a stopped node
// left in dataDir.
func storedIdentity(t *testing.T, dataDir string) ([]byte, string) {
	t.Helper()
	store, err := node.NewStore(dataDir)
	if err != nil {
		t.Fatalf("open node store %s: %v", dataDir, err)
	}
	defer func() { _ = store.Close() }()
	identity, err := store.LoadIdentity()
	if err != nil {
		t.Fatalf("load stored identity: %v", err)
	}
	url, err := store.LoadControlPlaneURL()
	if err != nil {
		t.Fatalf("load stored control plane URL: %v", err)
	}
	return identity, url
}
