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
	"crypto/rand"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p/core/crypto"
	"google.golang.org/protobuf/proto"
)

func writeServerCertPEM(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	return path
}

func TestNodeCACertScopedAndIsolatedFromOIDC(t *testing.T) {
	t.Cleanup(func() { _ = SetCACertPath("") })

	cpSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/info" {
			http.NotFound(w, r)
			return
		}
		body, _ := proto.Marshal(&api.ControlPlaneInfoResponse{OidcIssuer: "https://public.idp.example"})
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(body)
	}))
	defer cpSrv.Close()

	caPath := writeServerCertPEM(t, cpSrv)

	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	// Invalid CA path fails fast in NewAgentMeshNode and SetCACertPath.
	if _, err := NewAgentMeshNode(Options{PrivKey: priv, Store: store, CACertPath: filepath.Join(t.TempDir(), "missing.pem")}); err == nil {
		t.Fatal("NewAgentMeshNode with missing CACertPath: got nil, want error")
	}
	if err := SetCACertPath(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Fatal("SetCACertPath with missing path: got nil, want error")
	}

	// Node with per-instance CACertPath trusts cpSrv without AllowInsecureControlPlane.
	nodeWithCA, err := NewAgentMeshNode(Options{
		PrivKey:    priv,
		Store:      store,
		CACertPath: caPath,
	})
	if err != nil {
		t.Fatalf("NewAgentMeshNode(CACertPath): %v", err)
	}
	t.Cleanup(func() { _ = nodeWithCA.Teardown() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	info, err := nodeWithCA.fetchControlPlaneInfo(ctx, cpSrv.URL)
	if err != nil {
		t.Fatalf("fetchControlPlaneInfo with CACertPath: %v", err)
	}
	if info.GetOidcIssuer() != "https://public.idp.example" {
		t.Fatalf("OidcIssuer = %q, want https://public.idp.example", info.GetOidcIssuer())
	}

	// A separate node without CACertPath must NOT inherit nodeWithCA's private CA.
	nodeNoCA, err := NewAgentMeshNode(Options{PrivKey: priv, Store: store})
	if err != nil {
		t.Fatalf("NewAgentMeshNode(no CA): %v", err)
	}
	t.Cleanup(func() { _ = nodeNoCA.Teardown() })
	if _, err := nodeNoCA.fetchControlPlaneInfo(ctx, cpSrv.URL); err == nil {
		t.Fatal("node without CACertPath trusted private CA server, want TLS error")
	}

	// OIDC client must stay decoupled from CACertPath: calling oidcHTTPClient
	// against cpSrv (whose private CA is NOT in system roots) must fail TLS
	// verification, proving --ca-cert does not replace system roots for OIDC.
	if _, err := nodeWithCA.oidcHTTPClient(2 * time.Second).Get(cpSrv.URL + "/info"); err == nil {
		t.Fatal("oidcHTTPClient trusted private control-plane CA, want system-roots-only verification")
	}

	// Process-wide SetCACertPath enables package-level FetchControlPlaneInfo.
	if err := SetCACertPath(caPath); err != nil {
		t.Fatalf("SetCACertPath: %v", err)
	}
	if info, err := FetchControlPlaneInfo(ctx, cpSrv.URL); err != nil {
		t.Fatalf("FetchControlPlaneInfo after SetCACertPath: %v", err)
	} else if info.GetOidcIssuer() != "https://public.idp.example" {
		t.Fatalf("OidcIssuer = %q, want https://public.idp.example", info.GetOidcIssuer())
	}
}
