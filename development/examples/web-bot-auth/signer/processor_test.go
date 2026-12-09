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
	"crypto/ed25519"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/envoy"
)

// startProcessor serves the signer over gRPC and returns the node's own
// ext_proc client for it, so the tests drive the processor the way an
// egress node does.
func startProcessor(t *testing.T, s *signer) (*envoy.CalloutClient, *api.ExtProc) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(srv, &processor{signer: s, log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)

	cfg := &api.ExtProc{Target: ln.Addr().String()}
	client, err := envoy.NewCalloutClient(cfg, "")
	if err != nil {
		t.Fatalf("NewCalloutClient: %v", err)
	}
	client.SetAllowSignatureHeaders(true)
	t.Cleanup(func() { _ = client.Close() })
	return client, cfg
}

func TestProcessorSignsEgressRequest(t *testing.T) {
	key := testKey(t)
	s, err := newSigner(key, testAgent, "sig1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	client, cfg := startProcessor(t, s)

	r := httptest.NewRequest(http.MethodGet, "/products/42", nil)
	r.Header.Set("Authorization", "Bearer federated-token")
	// A caller cannot choose the signature the site sees.
	r.Header.Set("Signature-Agent", `sig1="https://attacker.example/dir"`)
	r.Header.Set("Signature", "sig1=:AAAA:")

	session, imm, _, err := client.RunRequestPhase(r, cfg, "shop.example", nil, nil)
	if err != nil {
		t.Fatalf("RunRequestPhase: %v", err)
	}
	if imm != nil {
		t.Fatalf("processor refused the request: %v", imm.GetDetails())
	}
	if _, _, err := session.RunResponsePhase(http.StatusOK, http.Header{}, nil); err != nil {
		t.Fatalf("RunResponsePhase: %v", err)
	}
	session.Close()

	got := signedHeaders{
		SignatureAgent: r.Header.Get("Signature-Agent"),
		SignatureInput: r.Header.Get("Signature-Input"),
		Signature:      r.Header.Get("Signature"),
	}
	if want := `sig1="` + testAgent + `"`; got.SignatureAgent != want {
		t.Errorf("Signature-Agent = %s, want %s", got.SignatureAgent, want)
	}
	verify(t, key.Public().(ed25519.PublicKey), "shop.example", got)
	if auth := r.Header.Get("Authorization"); auth != "Bearer federated-token" {
		t.Errorf("Authorization = %q, want it untouched", auth)
	}
}

func TestProcessorFailsClosed(t *testing.T) {
	s, err := newSigner(testKey(t), testAgent, "sig1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	client, cfg := startProcessor(t, s)

	r := httptest.NewRequest(http.MethodGet, "/", nil)
	session, imm, _, err := client.RunRequestPhase(r, cfg, "", nil, nil)
	if err != nil {
		t.Fatalf("RunRequestPhase: %v", err)
	}
	defer session.Close()
	if imm == nil {
		t.Fatal("request without :authority was not refused")
	}
	if code := imm.GetStatus().GetCode(); int(code) != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", code, http.StatusBadGateway)
	}
	if got := r.Header.Get("Signature"); got != "" {
		t.Errorf("refused request carries Signature %q", got)
	}
}
