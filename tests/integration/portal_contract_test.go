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
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/controlplane"
	"github.com/google/agentmesh/internal/standalone"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

func runPortalNode(t *testing.T, script string, stdin []byte) []byte {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not installed; skipping portal JS contract test")
	}
	root := repoRoot(t)
	corePath := filepath.Join(root, "site", "static", "js", "portal-core.js")
	cmd := exec.Command("node", "-e", script, corePath)
	cmd.Stdin = bytes.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node contract helper failed: %v\noutput:\n%s", err, out)
	}
	return out
}

// TestPortalPolicyPresetsMatchControlPlaneContract verifies every PolicyConfig
// JSON preset exported by site/static/js/portal-core.js unmarshals strictly
// (DiscardUnknown: false), passes controlplane.ValidatePolicyConfig, and boots
// a real standalone server.
func TestPortalPolicyPresetsMatchControlPlaneContract(t *testing.T) {
	raw := runPortalNode(t, `
const core = require(process.argv[1]);
const out = {};
for (const [k, v] of Object.entries(core.POLICY_PRESETS)) {
  if (v.policy) out[k] = v.policy;
}
process.stdout.write(JSON.stringify(out));
`, nil)

	var presets map[string]json.RawMessage
	if err := json.Unmarshal(raw, &presets); err != nil {
		t.Fatalf("unmarshal presets map: %v", err)
	}
	if len(presets) == 0 {
		t.Fatal("expected at least one non-empty policy preset in portal-core.js")
	}

	unmarshal := protojson.UnmarshalOptions{DiscardUnknown: false}
	for name, payload := range presets {
		t.Run(name, func(t *testing.T) {
			var cfg api.PolicyConfig
			if err := unmarshal.Unmarshal(payload, &cfg); err != nil {
				t.Fatalf("preset %q failed strict protojson unmarshal: %v\npayload:\n%s", name, err, payload)
			}
			if err := controlplane.ValidatePolicyConfig(&cfg); err != nil {
				t.Fatalf("preset %q failed controlplane.ValidatePolicyConfig: %v", name, err)
			}

			// Also prove agentmesh-one boots cleanly with --policy-file set to this preset.
			dir := t.TempDir()
			policyPath := filepath.Join(dir, "policy.json")
			if err := os.WriteFile(policyPath, payload, 0o600); err != nil {
				t.Fatalf("write policy.json: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()

			srv, err := standalone.New(standalone.Options{
				BindAddress: "127.0.0.1:0",
				DataDir:     dir,
				PolicyFile:  policyPath,
			})
			if err != nil {
				t.Fatalf("standalone.New with preset %q: %v", name, err)
			}
			if err := srv.Start(ctx); err != nil {
				t.Fatalf("standalone.Start with preset %q: %v", name, err)
			}
			// Close before canceling ctx so embedded router shuts down cleanly.
			if err := srv.Close(); err != nil {
				t.Fatalf("standalone.Close with preset %q: %v", name, err)
			}
		})
	}
}

// TestPortalProtobufInfoDecoderMatchesGoWireFormat verifies that the zero-dep
// protobuf decoder in site/static/js/portal-core.js decodes both a synthetic
// full ControlPlaneInfoResponse and a live GET /info response from agentmesh-one.
func TestPortalProtobufInfoDecoderMatchesGoWireFormat(t *testing.T) {
	type decodedRouter struct {
		PeerID          string            `json:"peerId"`
		Addresses       []string          `json:"addresses"`
		Labels          map[string]string `json:"labels"`
		Connections     int32             `json:"connections"`
		ConnectionLimit int32             `json:"connectionLimit"`
		IngressURL      string            `json:"ingressUrl"`
	}
	type decodedDirectory struct {
		Replication              int32 `json:"replication"`
		ReprovideIntervalSeconds int64 `json:"reprovideIntervalSeconds"`
		RecordTTLSeconds         int64 `json:"recordTtlSeconds"`
	}
	type decodedInfo struct {
		OIDCIssuer      string            `json:"oidcIssuer"`
		ClientID        string            `json:"clientId"`
		Audience        string            `json:"audience"`
		RouterAddresses []string          `json:"routerAddresses"`
		BannedPeerIDs   []string          `json:"bannedPeerIds"`
		Routers         []decodedRouter   `json:"routers"`
		Directory       *decodedDirectory `json:"directory"`
	}

	decodeViaJS := func(t *testing.T, wire []byte) decodedInfo {
		t.Helper()
		b64 := base64.StdEncoding.EncodeToString(wire)
		out := runPortalNode(t, `
const fs = require('fs');
const core = require(process.argv[1]);
const b64 = fs.readFileSync(0, 'utf8').trim();
const buf = Buffer.from(b64, 'base64');
process.stdout.write(JSON.stringify(core.decodeControlPlaneInfo(buf)));
`, []byte(b64))
		var got decodedInfo
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("unmarshal JS decodeControlPlaneInfo output: %v\nraw: %s", err, out)
		}
		return got
	}

	t.Run("synthetic full ControlPlaneInfoResponse", func(t *testing.T) {
		want := &api.ControlPlaneInfoResponse{
			OidcIssuer:      "https://accounts.google.com",
			ClientId:        "client-123",
			Audience:        "agentmesh-audience",
			RouterAddresses: []string{"/dns4/hub.example.com/tcp/443/wss/p2p/12D3KooWRouterA"},
			BannedPeerIds:   []string{"12D3KooWBanned1", "12D3KooWBanned2"},
			Routers: []*api.RouterInfo{
				{
					PeerId:          "12D3KooWRouterA",
					Addresses:       []string{"/dns4/hub.example.com/tcp/443/wss/p2p/12D3KooWRouterA"},
					Labels:          map[string]string{"region": "us-west1", "tier": "edge"},
					Connections:     42,
					ConnectionLimit: 500,
					IngressUrl:      "https://hub.example.com/ingress",
				},
			},
			Directory: &api.DirectoryParameters{
				Replication:       5,
				ReprovideInterval: durationpb.New(300 * time.Second),
				RecordTtl:         durationpb.New(900 * time.Second),
			},
		}
		wire, err := proto.Marshal(want)
		if err != nil {
			t.Fatalf("proto.Marshal: %v", err)
		}

		got := decodeViaJS(t, wire)
		if got.OIDCIssuer != want.OidcIssuer {
			t.Errorf("oidcIssuer = %q, want %q", got.OIDCIssuer, want.OidcIssuer)
		}
		if got.ClientID != want.ClientId {
			t.Errorf("clientId = %q, want %q", got.ClientID, want.ClientId)
		}
		if got.Audience != want.Audience {
			t.Errorf("audience = %q, want %q", got.Audience, want.Audience)
		}
		if len(got.BannedPeerIDs) != 2 || got.BannedPeerIDs[1] != "12D3KooWBanned2" {
			t.Errorf("bannedPeerIds = %v, want %v", got.BannedPeerIDs, want.BannedPeerIds)
		}
		if len(got.Routers) != 1 {
			t.Fatalf("routers len = %d, want 1", len(got.Routers))
		}
		r := got.Routers[0]
		if r.PeerID != "12D3KooWRouterA" || r.Connections != 42 || r.ConnectionLimit != 500 || r.IngressURL != "https://hub.example.com/ingress" {
			t.Errorf("router = %+v, want PeerID=12D3KooWRouterA Connections=42 Limit=500 IngressURL=https://hub.example.com/ingress", r)
		}
		if r.Labels["region"] != "us-west1" || r.Labels["tier"] != "edge" {
			t.Errorf("router labels = %v, want region=us-west1 tier=edge", r.Labels)
		}
		if got.Directory == nil || got.Directory.Replication != 5 || got.Directory.ReprovideIntervalSeconds != 300 || got.Directory.RecordTTLSeconds != 900 {
			t.Errorf("directory = %+v, want replication=5 reprovide=300 ttl=900", got.Directory)
		}
	})

	t.Run("live standalone GET /info CORS and wire decode", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()

		srv, err := standalone.New(standalone.Options{
			BindAddress: "127.0.0.1:0",
			DataDir:     t.TempDir(),
		})
		if err != nil {
			t.Fatalf("standalone.New: %v", err)
		}
		if err := srv.Start(ctx); err != nil {
			t.Fatalf("standalone.Start: %v", err)
		}
		defer func() { _ = srv.Close() }()

		_, portStr, err := net.SplitHostPort(srv.Addr())
		if err != nil {
			t.Fatalf("SplitHostPort(%q): %v", srv.Addr(), err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatalf("Atoi(%q): %v", portStr, err)
		}
		waitForActiveRouters(t, port, 1, 8*time.Second)

		resp, err := http.Get(srv.PublicURL() + "/info")
		if err != nil {
			t.Fatalf("GET /info: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /info status = %d, want 200", resp.StatusCode)
		}
		if gotOrigin := resp.Header.Get("Access-Control-Allow-Origin"); gotOrigin != "*" {
			t.Errorf("GET /info Access-Control-Allow-Origin = %q, want *", gotOrigin)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read /info body: %v", err)
		}

		got := decodeViaJS(t, body)
		if len(got.Routers) == 0 {
			t.Fatalf("expected at least one active router in decoded /info, got %+v", got)
		}
		if got.Routers[0].PeerID != srv.PeerID() {
			t.Errorf("decoded router peerId = %q, want %q", got.Routers[0].PeerID, srv.PeerID())
		}
	})
}

// TestPortalGeneratedFlagsExistInAgentMeshOne exercises every option in
// portal-core.js that produces agentmesh-one flags and verifies every emitted
// flag name exists in `agentmesh-one --help`.
func TestPortalGeneratedFlagsExistInAgentMeshOne(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "agentmesh-one")
	build := exec.Command("go", "build", "-o", bin, "./cmd/agentmesh-one")
	build.Dir = repoRoot(t)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build agentmesh-one: %v\n%s", err, out)
	}
	helpOut, err := exec.Command(bin, "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("agentmesh-one --help: %v\n%s", err, helpOut)
	}
	helpText := string(helpOut)

	jsOut := runPortalNode(t, `
const core = require(process.argv[1]);
const configs = [
  {
    platform: 'local',
    exposure: 'cloudflare-named',
    externalUrl: 'https://mesh.example.com',
    port: '8080',
    dataDir: '/tmp/mesh',
    enrollmentMode: 'minted-only',
    oidcProvider: 'google',
    oidcIssuer: 'https://accounts.google.com',
    workloadIssuer: 'https://token.actions.githubusercontent.com',
    allowedAudiences: 'aud1,aud2',
    oidcClientId: 'my-client',
    policyPreset: 'multi-agent',
    enrollQr: 'room',
    dbDriver: 'postgres',
    biscuitTtl: '30m',
    keyRotation: '12h',
    workloadSessionTtl: '48h',
    nodeRetention: '24h',
    relayDuration: '6h',
    relayData: '512MiB',
    routerHighWatermark: '250',
    routerAuthDeadline: '30s',
    routerAllowLoopback: 'false',
    dhtReplication: '5',
    logLevel: 'debug',
    logFormat: 'json'
  },
  {
    platform: 'local',
    exposure: 'loopback',
    enrollmentMode: 'manual-approval',
    enrollQr: 'off'
  },
  {
    platform: 'local',
    exposure: 'native-tls',
    externalUrl: 'https://mesh.example.com'
  }
];
const flags = new Set();
const re = /--([a-z0-9][a-z0-9-]*)/g;
for (const cfg of configs) {
  const rendered = core.generateAll(cfg).deploy.content;
  const startIdx = rendered.indexOf('agentmesh-one');
  const cmdPart = startIdx >= 0 ? rendered.slice(startIdx) : rendered;
  let m;
  while ((m = re.exec(cmdPart)) !== null) {
    flags.add('--' + m[1]);
  }
}
process.stdout.write(JSON.stringify(Array.from(flags).sort()));
`, nil)

	var generatedFlags []string
	if err := json.Unmarshal(jsOut, &generatedFlags); err != nil {
		t.Fatalf("unmarshal generated flags: %v\nraw: %s", err, jsOut)
	}
	if len(generatedFlags) < 15 {
		t.Fatalf("expected at least 15 generated agentmesh-one flags, got %d: %v", len(generatedFlags), generatedFlags)
	}

	for _, flag := range generatedFlags {
		pat := regexp.MustCompile(`(?m)\s` + regexp.QuoteMeta(flag) + `(\s|\[|$)`)
		if !pat.MatchString(helpText) {
			t.Errorf("portal-core.js emitted unknown agentmesh-one flag %q (not found in `agentmesh-one --help`)", flag)
		}
	}
	if !strings.Contains(helpText, "--signing-key-path") {
		t.Error("expected --signing-key-path in agentmesh-one --help")
	}
}
