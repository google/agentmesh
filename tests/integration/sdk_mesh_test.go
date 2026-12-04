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
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/controlplane"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/storage"
	"github.com/libp2p/go-libp2p"
	libp2phttp "github.com/libp2p/go-libp2p-http"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	circuitpb "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/pb"
	circuitproto "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/proto"
	circuitutil "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/util"
	"github.com/libp2p/go-libp2p/p2p/protocol/identify"
	"github.com/libp2p/go-libp2p/p2p/protocol/ping"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// sdkMesh is the real mesh the SDK tests run against: a control plane
// publishing gossip events, two agentmesh-routers, and a agentmesh-node serving the
// MCP service "calc" and the A2A agent sdkMeshAgentName from backends the test
// runs.
type sdkMesh struct {
	root       string
	store      *storage.SQLStore
	publisher  *controlplane.P2PMeshAdapter
	baseURL    string
	adminToken string
	cpPort     int
	cpPriv     ed25519.PrivateKey
	cpPub      ed25519.PublicKey
	routerAddr string
	routerPeer string
	// routerAddrs lists every router; routerAddr is one of them, for tests
	// that need a router. The control plane hands them out in a random order
	// per response, so members spread across them.
	routerAddrs []string
	samNode     *backgroundNode
	nodeAPI     string
	// egressSeen records what sdkMeshEgressHost received: the node presents
	// sdkMeshEgressCredential to it and nothing of the caller.
	egressSeen func() []*http.Request
	// mintToken mints an OIDC token the control plane accepts, as a platform's
	// workload identity token would be.
	mintToken func(map[string]interface{}) string
}

// sdkMeshLabels is what the node and every SDK member attest: the inputs of
// the "one pair of two wrong fails" case of
// internal/node/labels_gate_test.go, so each SDK's caller-side check runs
// against a real credential.
var sdkMeshLabels = map[string]string{"region": "na-us", "team": "platform"}

// The egress destination the agentmesh-node serves, assigned to it by label, and
// the credential the platform delivered to the node's host for it.
const (
	sdkMeshEgressHost       = "api.example.test"
	sdkMeshEgressCredential = "ghp_node_secret"
)

// sdkMeshLabelRequirements are the caller requirements the matrix runs against
// sdkMeshLabels: both pairs attested, so a requirement of several pairs is
// met; one pair of two wrong, so it is refused (api.LabelCheck joins them with
// `,`); one pair that matches; the coarser value of a finer claim, so there is
// no hierarchy.
var sdkMeshLabelRequirements = []struct {
	name     string
	required map[string]string
	allowed  bool
}{
	{"every pair attested", map[string]string{"region": "na-us", "team": "platform"}, true},
	{"one pair of two wrong fails", map[string]string{"region": "eu", "team": "platform"}, false},
	{"exact match", map[string]string{"team": "platform"}, true},
	{"no built-in hierarchy", map[string]string{"region": "na"}, false},
}

const sdkMeshAdminToken = "test-admin-token"

// startSDKMesh starts the mesh; services are served by the agentmesh-node next
// to the ones every test gets.
func startSDKMesh(t *testing.T, services ...svcDecl) *sdkMesh {
	t.Helper()
	root := repoRoot(t)
	oidcURL, mintToken := startCustomMockOIDC(t)
	var egressMu sync.Mutex
	var egressSeen []*http.Request

	store, err := storage.NewSQLStore("sqlite", filepath.Join(t.TempDir(), "cp.db"))
	if err != nil {
		t.Fatalf("failed to create store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	srv, err := controlplane.NewServer(controlplane.Options{
		ListenAddr:            "127.0.0.1:0",
		AdminToken:            sdkMeshAdminToken,
		OIDCIssuer:            oidcURL,
		AllowedAudiences:      []string{"agentmesh-audience"},
		AutoApproveEnrollment: true,
	}, store)
	if err != nil {
		t.Fatalf("failed to create control plane: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("failed to start control plane: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	baseURL := "http://" + srv.Addr()
	_, portStr, _ := net.SplitHostPort(srv.Addr())
	cpPort, _ := strconv.Atoi(portStr)

	// Bans and rotations reach the mesh as gossip events through the routers,
	// as the agentmesh-control-plane binary publishes them.
	publisher, err := controlplane.NewMeshPublisher(context.Background(), store, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("failed to start mesh event publisher: %v", err)
	}
	t.Cleanup(func() { _ = publisher.Close() })
	srv.SetMeshAdapter(publisher)

	// The router enrolls through OIDC with group "routers" and the node with
	// user mock-user. Every member holds the node role, which may reach any
	// service on any target and declare the two labels the matrix uses; the
	// SDK members get it from their bootstrap token and the node from its
	// binding. The node alone carries team=platform, which is what selects it
	// to serve the egress destination.
	egress := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		egressMu.Lock()
		egressSeen = append(egressSeen, r.Clone(context.Background()))
		egressMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(egress.Close)
	policyFile := filepath.Join(t.TempDir(), "policy.yaml")
	policy := fmt.Sprintf(`roles:
  - name: %s
    allowed_services: []
    allowed_targets: ["*"]
    allowed_labels: ["zone=*"]
  - name: %s
    allowed_services: ["*"]
    allowed_publish: ["*"]
    allowed_targets: ["*"]
    allowed_labels: ["region=*", "team=*"]
bindings:
  - role: %s
    members: ["group:routers"]
  - role: %s
    members: ["user:mock-user"]
egress:
  - name: %s
    target_url: %q
    credential: github
    served_by: ["team=platform"]
`, api.RoleRouter, api.RoleNode, api.RoleRouter, api.RoleNode, sdkMeshEgressHost, egress.URL)
	if err := os.WriteFile(policyFile, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	injectPolicyYAML(t, cpPort, sdkMeshAdminToken, policyFile)

	// Two routers, as the testnets run several: a member authenticates with
	// every one the control plane lists for it.
	dirA, dirB := t.TempDir(), t.TempDir()
	var routerA, routerB, nodeBin string
	var rwg sync.WaitGroup
	rwg.Add(3)
	go func() {
		defer rwg.Done()
		routerA, _ = startRouter(t, dirA, cpPort, mintToken, "router-a")
	}()
	go func() {
		defer rwg.Done()
		routerB, _ = startRouter(t, dirB, cpPort, mintToken, "router-b")
	}()
	go func() {
		defer rwg.Done()
		nodeBin = buildBinary(t, "./cmd/agentmesh-node")
	}()
	rwg.Wait()
	routerAddrs := []string{routerA, routerB}
	routerAddr := routerA

	cpPriv, cpPub, err := store.GetCurrentKey(context.Background())
	if err != nil {
		t.Fatalf("failed to load control plane signing key: %v", err)
	}

	// The Go node: a agentmesh-node enrolled through OIDC, listening on loopback,
	// serving the MCP service "calc" from a backend this test runs.
	backend := httptest.NewServer(newBoundaryMCPHandler(t))
	t.Cleanup(backend.Close)
	// A stock A2A agent behind the node; its card names its own address.
	agentCard := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/agent-card.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, sdkMeshStockAgentCard)
	}))
	t.Cleanup(agentCard.Close)
	nodeHome := filepath.Join(t.TempDir(), "node")
	if err := os.MkdirAll(nodeHome, 0o755); err != nil {
		t.Fatal(err)
	}
	secrets := filepath.Join(nodeHome, "secrets")
	if err := os.MkdirAll(secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secrets, "github"), []byte(sdkMeshEgressCredential+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	samNode := launchNode(t, nodeBin,
		append(os.Environ(), "HOME="+nodeHome, "XDG_CONFIG_HOME="+filepath.Join(nodeHome, ".config")),
		nodeHome, "run",
		"--control-plane", baseURL,
		"--jwt", mintToken(map[string]interface{}{"sub": "mock-user", "roles": []string{api.RoleNode}}),
		"--allow-loopback",
		"--api-token-path", tokenPath(t, "node-token"),
		"--discovery-interval", "100ms",
		"--config", writeNodeConfig(t, nodeHome, sdkMeshLabels, append([]svcDecl{
			{Type: "mcp", Name: "calc", TargetURL: backend.URL},
			{Type: "a2a", Name: sdkMeshAgentName, TargetURL: agentCard.URL},
		}, services...)...),
		"--secrets-dir", secrets,
		"--log-level", "debug",
	)
	return &sdkMesh{
		root:        root,
		store:       store,
		publisher:   publisher,
		baseURL:     baseURL,
		adminToken:  sdkMeshAdminToken,
		cpPort:      cpPort,
		cpPriv:      cpPriv,
		cpPub:       cpPub,
		routerAddr:  routerAddr,
		routerPeer:  extractPeerID(routerAddr),
		routerAddrs: routerAddrs,
		samNode:     samNode,
		nodeAPI:     samNode.waitForAPI(t),
		egressSeen: func() []*http.Request {
			egressMu.Lock()
			defer egressMu.Unlock()
			return append([]*http.Request(nil), egressSeen...)
		},
		mintToken: mintToken,
	}
}

const sdkMeshAgentName = "echo-agent"

const sdkMeshStockAgentCard = `{"name":"echo-agent","description":"stock agent behind a agentmesh-node","version":"1.0.0",` +
	`"capabilities":{"streaming":true},` +
	`"supportedInterfaces":[{"url":"http://127.0.0.1:7777/","protocolBinding":"JSONRPC","protocolVersion":"1.0"},` +
	`{"url":"127.0.0.1:50051","protocolBinding":"GRPC","protocolVersion":"1.0"}],` +
	`"signatures":[{"protected":"eyJhbGciOiJFUzI1NiJ9","signature":"c3RhbGU"}],` +
	`"skills":[],"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"]}`

// sdkMember is a running SDK conformance-join runner: a mesh member written
// in another language that the test drives over stdin/stdout. Both runners
// (sdk/js/src/conformance-join.ts, sdk/python/src/agent_mesh/conformance_join.py)
// speak the same line protocol.
type sdkMember struct {
	name   string
	report sdkJoinReport
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	lines  *bufio.Scanner
	stderr *bytes.Buffer
}

// sdkJoinReport is the first line a runner prints once on the mesh.
type sdkJoinReport struct {
	SDK     string `json:"sdk"`
	PeerID  string `json:"peer_id"`
	Routers []struct {
		PeerID string   `json:"peer_id"`
		Addr   string   `json:"addr"`
		Roles  []string `json:"roles"`
	} `json:"routers"`
	Biscuit string `json:"biscuit"`
}

// sdkAuthResult answers an {"cmd":"auth"} command.
type sdkAuthResult struct {
	OK         bool              `json:"ok"`
	Error      string            `json:"error"`
	PeerID     string            `json:"peer_id"`
	Roles      []string          `json:"roles"`
	Labels     map[string]string `json:"labels"`
	Expiration int64             `json:"expiration"`
}

var sdkMemberLaunchers = []sdkRunner{
	{
		name: "js",
		cmd: func(root string) (*exec.Cmd, string) {
			entry := filepath.Join(root, "sdk", "js", "dist", "conformance-join.js")
			if _, err := exec.LookPath("node"); err != nil {
				return nil, "node is not installed"
			}
			if _, err := os.Stat(entry); err != nil {
				return nil, "sdk/js is not built (cd sdk/js && npm ci && npm run build)"
			}
			return exec.Command("node", entry), ""
		},
	},
	{
		name: "python",
		cmd: func(root string) (*exec.Cmd, string) {
			python := filepath.Join(root, "sdk", "python", ".venv", "bin", "python")
			if _, err := os.Stat(python); err != nil {
				var lookErr error
				if python, lookErr = exec.LookPath("python3"); lookErr != nil {
					return nil, "python3 is not installed"
				}
			}
			if err := exec.Command(python, "-c", "import agent_mesh.session").Run(); err != nil {
				return nil, "agent_mesh is not importable with libp2p (pip install -e sdk/python)"
			}
			return exec.Command(python, "-m", "agent_mesh.conformance_join"), ""
		},
	},
}

// TestNativeSDKsMesh runs one mesh: a control plane, two agentmesh-routers, a
// agentmesh-node serving an MCP service and an A2A agent, and one member per
// SDK, all real. It then walks what a member does as a client. Every member
// authenticates with every router. Each SDK member reaches the agentmesh-node
// directly, and both ends verify each other's credential with the
// /mesh/auth/1.0.0 handshake. A member listens nowhere, so it dials a Go
// peer that is itself admitted, and on that connection the member refuses
// /mesh/auth/1.0.0, every service protocol, a relay STOP, ping and identify
// push, while the connection stays up for identify. Then each SDK member
// discovers the agentmesh-node's service in the DHT, lists and calls its tools
// over /mesh/mcp/1.0.0 through the router, reads the node's own catalog, is
// refused a service the node does not have, and fetches the node's agent card
// over /libp2p-http. Every member and the agentmesh-node attest the same
// labels, and the caller-side label requirement is run as one matrix from
// each SDK against the node, so the SDKs agree on what a requirement of
// several pairs means. A member that narrows its credential with task rules
// is refused by the node outside them. A member whose egress floor nobody
// attests sends nothing, a dial through a relay that delivers nothing ends at the dial
// timeout, a ban reaches every member as a gossip event, and a key rotation
// reaches it with its next pull. Any SDK whose toolchain is missing is
// skipped, and the matrix shrinks to the members present.
func TestNativeSDKsMesh(t *testing.T) {
	mesh := startSDKMesh(t)
	root, baseURL, adminToken, cpPort := mesh.root, mesh.baseURL, mesh.adminToken, mesh.cpPort
	routerAddr, cpPriv, cpPub := mesh.routerAddr, mesh.cpPriv, mesh.cpPub
	store, publisher, samNode := mesh.store, mesh.publisher, mesh.samNode
	const serviceName = "calc"
	ctx := context.Background()

	// One member per SDK.
	type memberSlot struct {
		launcher sdkRunner
		cmd      *exec.Cmd
	}
	var slots []memberSlot
	for _, launcher := range sdkMemberLaunchers {
		cmd, skip := launcher.cmd(root)
		if skip != "" {
			t.Logf("%s SDK skipped: %s", launcher.name, skip)
			continue
		}
		slots = append(slots, memberSlot{launcher: launcher, cmd: cmd})
	}
	if len(slots) == 0 {
		t.Skip("no SDK toolchain available; see sdk/README.md")
	}
	members := make([]*sdkMember, len(slots))
	var mwg sync.WaitGroup
	for i := range slots {
		i := i
		mwg.Add(1)
		go func() {
			defer mwg.Done()
			members[i] = startSDKMember(t, slots[i].launcher.name, slots[i].cmd, root, baseURL, adminToken, mesh.routerAddrs)
		}()
	}
	mwg.Wait()

	// The router reports every member connected to the control plane.
	waitForPeerOnRouter(t, cpPort, adminToken, samNode.peerID.String(), 5*time.Second)
	for _, m := range members {
		waitForPeerOnRouter(t, cpPort, adminToken, m.report.PeerID, 5*time.Second)
	}

	goPeer := newAdmittedGoPeer(t, ctx, cpPriv, mesh.routerAddrs)
	goPeerAddr := goPeer.Addrs()[0].String() + "/p2p/" + goPeer.ID().String()

	for _, m := range members {
		m := m
		t.Run(m.name, func(t *testing.T) {
			// SDK -> agentmesh-node, directly: the node's HandleAuthHandshake
			// verifies the member's biscuit and answers with its own.
			nodeCred := m.auth(t, samNode.p2pAddr)
			if nodeCred.PeerID != samNode.peerID.String() || !contains(nodeCred.Roles, api.RoleNode) {
				t.Fatalf("%s verified the node as %+v", m.name, nodeCred)
			}
			if !strings.Contains(samNode.log(), "Successfully authenticated peer "+m.report.PeerID) {
				t.Errorf("agentmesh-node log does not record admitting %s", m.report.PeerID)
			}

			// SDK -> Go peer, directly: the Go peer verifies the member's
			// biscuit and answers with its own.
			if cred := m.auth(t, goPeerAddr); cred.PeerID != goPeer.ID().String() || !contains(cred.Roles, api.RoleNode) {
				t.Fatalf("%s verified the Go peer at %s as %+v", m.name, goPeerAddr, cred)
			}
			sdkPeer, err := peer.Decode(m.report.PeerID)
			if err != nil {
				t.Fatal(err)
			}
			dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()

			// An SDK member serves nothing: the auth handshake, a service
			// protocol, a relay STOP, ping or identify push is refused at the
			// protocol negotiation, on a connection that stays up and still carries identify.
			for _, protocolID := range []protocol.ID{api.AuthProtocolID, api.MCPProtocolID, api.ACPProtocolID, libp2phttp.DefaultP2PProtocol, circuitproto.ProtoIDv2Stop, ping.ID, identify.IDPush} {
				s, err := goPeer.NewStream(dialCtx, sdkPeer, protocolID)
				if err == nil {
					_ = s.Close()
					t.Fatalf("%s accepted a %s stream; an SDK member serves nothing", m.name, protocolID)
				}
			}
			s, err := goPeer.NewStream(dialCtx, sdkPeer, identify.ID)
			if err != nil {
				t.Fatalf("%s dropped the connection instead of refusing the streams: %v", m.name, err)
			}
			_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := s.Read(make([]byte, 1)); err != nil {
				t.Fatalf("%s answered no identify after refusing the streams: %v", m.name, err)
			}
			_ = s.Close()

			// A peer that is not on the mesh cannot be reached: the address
			// names an unknown peer behind the router.
			stranger, _ := peer.Decode("12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB")
			if res := m.authRaw(t, routerAddr+"/p2p-circuit/p2p/"+stranger.String()); res.OK {
				t.Fatalf("%s reached a peer that is not on the mesh", m.name)
			}

			// Services. The node advertises calc in the DHT once its backend
			// answered a probe; the member finds it there and calls it through
			// the router, the way agentmesh-node's call_remote_tool would.
			providers := m.discoverUntil(t, "mcp", serviceName, samNode.peerID.String(), 20*time.Second)
			if len(providers) != 1 {
				t.Fatalf("%s discovered %+v for %s, want only the node", m.name, providers, serviceName)
			}
			// By peer ID: the node reserved on a router of its choosing, and
			// the member finds the relayed path through whichever of the
			// routers it joined through relays for the node.
			nodeRelayAddr := samNode.peerID.String()
			if tools := m.tools(t, nodeRelayAddr, "mcp://"+serviceName); !contains(tools, "add") {
				t.Fatalf("%s listed %v on mcp://%s, want add", m.name, tools, serviceName)
			}
			if res := m.call(t, nodeRelayAddr, "mcp://"+serviceName, "add", map[string]any{"a": 1, "b": 2}); res.IsError || !contains(res.Text, "fake-result:add") {
				t.Fatalf("%s calling add: %+v", m.name, res)
			}
			// The node's own catalog is the empty target.
			if tools := m.tools(t, samNode.p2pAddr, ""); !contains(tools, "list_local_services") {
				t.Fatalf("%s listed %v on the node's catalog", m.name, tools)
			}
			if res := m.call(t, samNode.p2pAddr, "", "list_local_services", nil); res.IsError || !strings.Contains(strings.Join(res.Text, "\n"), serviceName) {
				t.Fatalf("%s list_local_services: %+v", m.name, res)
			}
			// A service the node does not have gets the stream closed on it.
			if res := m.callRaw(t, nodeRelayAddr, "mcp://no-such-service", "add", nil); res.OK {
				t.Fatalf("%s called a service the node does not serve: %+v", m.name, res)
			}

			// A stock client bootstraps from the node's agent card, so the SDK
			// serves it rewritten for the mesh, as the node's egress proxy does.
			res := m.http(t, nodeRelayAddr, "a2a://"+sdkMeshAgentName, "/.well-known/agent-card.json")
			var card struct {
				SupportedInterfaces []struct {
					URL             string `json:"url"`
					ProtocolBinding string `json:"protocolBinding"`
				} `json:"supportedInterfaces"`
				Capabilities struct {
					Streaming bool `json:"streaming"`
				} `json:"capabilities"`
				Signatures []json.RawMessage `json:"signatures"`
			}
			if res.Status != 200 || json.Unmarshal([]byte(res.Body), &card) != nil {
				t.Fatalf("%s fetching the node's agent card: %+v", m.name, res)
			}
			meshBase := "http://mesh/mesh/" + samNode.peerID.String() + "/a2a/" + sdkMeshAgentName
			if len(card.SupportedInterfaces) != 1 || card.SupportedInterfaces[0].URL != meshBase || card.SupportedInterfaces[0].ProtocolBinding != "JSONRPC" {
				t.Errorf("%s got interfaces %+v, want one JSONRPC interface at %s", m.name, card.SupportedInterfaces, meshBase)
			}
			// Streaming stays as the agent declares it: the SDK's transport streams.
			if !card.Capabilities.Streaming || len(card.Signatures) != 0 {
				t.Errorf("%s got a card with streaming=%v (want true) and %d signatures (want none)", m.name, card.Capabilities.Streaming, len(card.Signatures))
			}
			// The bare service root serves the same card, as the node does for a2a-go.
			if root := m.http(t, nodeRelayAddr, "a2a://"+sdkMeshAgentName, "/"); root.Body != res.Body {
				t.Errorf("%s got a different card at the service root: %s", m.name, root.Body)
			}
		})
	}

	// The caller-side label requirement means the same thing in every
	// implementation: a requirement of several pairs is met only when every
	// one of them is attested, and a value is matched whole. The matrix below
	// runs each
	// requirement from each SDK against the node's credential, over
	// /mesh/mcp/1.0.0.
	t.Run("required-labels", func(t *testing.T) {
		for _, m := range members {
			if got := m.auth(t, samNode.p2pAddr).Labels; got["region"] != sdkMeshLabels["region"] || got["team"] != sdkMeshLabels["team"] {
				t.Fatalf("%s sees the node's labels as %v, want %v", m.name, got, sdkMeshLabels)
			}
		}
		for _, tc := range sdkMeshLabelRequirements {
			t.Run(tc.name, func(t *testing.T) {
				nodeRelayAddr := samNode.peerID.String()
				for _, m := range members {
					res := m.toolsRequiring(t, nodeRelayAddr, "mcp://"+serviceName, tc.required)
					if res.OK != tc.allowed {
						t.Errorf("%s requiring %v of the node: ok=%v (%s), want %v", m.name, tc.required, res.OK, res.Error, tc.allowed)
					}
					if !tc.allowed && res.OK == false && !strings.Contains(res.Error, "LabelsNotSatisfied") {
						t.Errorf("%s requiring %v of the node was refused for another reason: %s", m.name, tc.required, res.Error)
					}
				}
			})
		}
	})

	// A member narrows its own credential before a call, and the node
	// enforces what the member appended: a request outside any appended rule
	// is refused with 403, sealed or not, and stacked rules allow only what
	// every one of them allows. The same requests without a rule are served,
	// so each refusal comes from the rule. Each SDK sends them from a member
	// of its own: the node resets the streams of a peer past its rate limit,
	// and the members above have spent part of theirs.
	t.Run("task-rules", func(t *testing.T) {
		service := "egress://" + sdkMeshEgressHost
		repos := &api.TaskAuthorizationRule{Name: "repos", Rules: []*api.TaskRule{{
			AllowedServices: []string{service},
			Operation:       &api.TaskOperation{AllowedMethods: []string{http.MethodGet}, AllowedPaths: []string{"/repos/acme/*"}},
		}}}
		reposReadWrite := &api.TaskAuthorizationRule{Name: "repos-read-write", Rules: []*api.TaskRule{{
			AllowedServices: []string{service},
			Operation:       &api.TaskOperation{AllowedMethods: []string{http.MethodGet, http.MethodPost}, AllowedPaths: []string{"/repos/acme/*"}},
		}}}
		public := &api.TaskAuthorizationRule{Name: "public", Rules: []*api.TaskRule{{
			AllowedServices: []string{service},
			Operation:       &api.TaskOperation{AllowedMethods: []string{http.MethodGet}, AllowedPaths: []string{"/repos/acme/public/*"}},
		}}}
		type request struct {
			method, path string
			want         int
		}
		cases := []struct {
			name     string
			rules    []*api.TaskAuthorizationRule
			seal     bool
			requests []request
		}{
			{"no rule", nil, false, []request{
				{http.MethodGet, "/repos/acme/a", http.StatusNoContent},
				{http.MethodGet, "/orgs/acme", http.StatusNoContent},
				{http.MethodPost, "/repos/acme/a", http.StatusNoContent},
				{http.MethodGet, "/repos/acme/private", http.StatusNoContent},
				{http.MethodPost, "/repos/acme/public/a", http.StatusNoContent},
			}},
			{"one rule", []*api.TaskAuthorizationRule{repos}, false, []request{
				{http.MethodGet, "/repos/acme/a", http.StatusNoContent},
				{http.MethodGet, "/orgs/acme", http.StatusForbidden},
				{http.MethodPost, "/repos/acme/a", http.StatusForbidden},
			}},
			{"one rule, sealed", []*api.TaskAuthorizationRule{repos}, true, []request{
				{http.MethodGet, "/repos/acme/a", http.StatusNoContent},
				{http.MethodGet, "/orgs/acme", http.StatusForbidden},
				{http.MethodPost, "/repos/acme/a", http.StatusForbidden},
			}},
			// The second and third requests are allowed by the first rule alone.
			{"two rules", []*api.TaskAuthorizationRule{reposReadWrite, public}, false, []request{
				{http.MethodGet, "/repos/acme/public/a", http.StatusNoContent},
				{http.MethodGet, "/repos/acme/private", http.StatusForbidden},
				{http.MethodPost, "/repos/acme/public/a", http.StatusForbidden},
			}},
		}
		for _, m := range members {
			m := m
			t.Run(m.name, func(t *testing.T) {
				t.Parallel()
				cmd := exec.Command(m.cmd.Path, m.cmd.Args[1:]...)
				caller := launchSDKMember(t, m.name+"-task-rules", cmd, root, baseURL, adminToken)
				for _, tc := range cases {
					for _, r := range tc.requests {
						res := caller.httpAttenuated(t, samNode.peerID.String(), service, r.method, r.path, tc.rules, tc.seal)
						if !res.OK || res.Status != r.want {
							t.Errorf("%s, %s %s%s: got %+v, want status %d", tc.name, r.method, service, r.path, res, r.want)
						}
					}
				}
				caller.quit(t)
			})
		}
	})

	// A member whose egress floor nobody attests is refused before anything is
	// sent, MCP and HTTP alike; the members above carry a floor the mesh does
	// satisfy (launchSDKMember).
	t.Run("egress-floor", func(t *testing.T) {
		for _, m := range members {
			m := m
			t.Run(m.name, func(t *testing.T) {
				t.Parallel()
				cmd := exec.Command(m.cmd.Path, m.cmd.Args[1:]...)
				floored := launchSDKMember(t, m.name+"-floored", cmd, root, baseURL, adminToken, "AGENTMESH_SDK_EGRESS_REQUIRE_LABELS=team=nobody")
				byFloor := func(what, target, err string) {
					if !strings.Contains(err, "LabelsNotSatisfied") {
						t.Errorf("%s %s to %s was not refused by the floor: %q", floored.name, what, target, err)
					}
				}
				nodeRelayAddr := samNode.peerID.String()
				byFloor("tools", "the node", floored.toolsRequiring(t, nodeRelayAddr, "mcp://"+serviceName, nil).Error)
				byFloor("call", "the node", floored.callRaw(t, nodeRelayAddr, "mcp://"+serviceName, "add", nil).Error)
				byFloor("http", "the node", floored.httpRaw(t, nodeRelayAddr, "egress://"+sdkMeshEgressHost, "/").Error)
				floored.quit(t)
			})
		}
	})

	// A relay that accepted the circuit while nobody speaks on the far end,
	// as a caller sees one whose destination never completes its handshake.
	// The dial ends at the SDK's dial timeout with an error and the circuit
	// is let go, in every SDK. Every member dials at once, so this costs the
	// test one timeout, not one per SDK.
	t.Run("stalled-relay", func(t *testing.T) {
		relayAddr, released := startStalledRelay(t)
		stranger := "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB"
		for _, m := range members {
			m.write(t, map[string]string{"cmd": "auth", "addr": relayAddr + "/p2p-circuit/p2p/" + stranger, "timeout_ms": "400"})
		}
		for _, m := range members {
			var res sdkAuthResult
			if line := m.readLine(t, 20*time.Second); json.Unmarshal(line, &res) != nil {
				t.Fatalf("%s member: auth answered %q", m.name, line)
			}
			if res.OK {
				t.Fatalf("%s reached a peer through a relay that delivered nothing", m.name)
			}
			t.Logf("%s gave up on the stalled circuit: %s", m.name, res.Error)
		}
		deadline := time.Now().Add(5 * time.Second)
		for released.Load() < int32(len(members)) && time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
		}
		if got := released.Load(); got != int32(len(members)) {
			t.Fatalf("%d of %d stalled circuits were let go; the rest are leaked on the relay", got, len(members))
		}
	})

	// Control plane state reaches the members while they run. A ban travels
	// as a gossip event through the router and is enforced without a pull;
	// a key rotation lands with the next pull, and a credential that
	// predates it is refreshed under the new key.
	t.Run("ban-and-rotation", func(t *testing.T) {
		// An enrolled peer the control plane can ban: a node record, which
		// every member dials and authenticates before the ban.
		outcast := newAdmittedGoPeer(t, ctx, cpPriv, mesh.routerAddrs)
		outcastAddr := outcast.Addrs()[0].String() + "/p2p/" + outcast.ID().String()
		outcastBiscuit := goHostBiscuit(t, cpPriv, outcast.ID())
		outcastPub, err := crypto.MarshalPublicKey(outcast.Peerstore().PubKey(outcast.ID()))
		if err != nil {
			t.Fatal(err)
		}
		if err := store.EnrollNode(ctx, &storage.EnrolledNode{
			PeerID:         outcast.ID().String(),
			PublicKey:      outcastPub,
			Biscuit:        outcastBiscuit,
			Role:           api.RoleNode,
			EnrollmentType: "BOOTSTRAP",
			EnrolledAt:     time.Now(),
			ExpiresAt:      time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatalf("failed to enroll the outcast: %v", err)
		}
		for _, m := range members {
			sdkPeer, err := peer.Decode(m.report.PeerID)
			if err != nil {
				t.Fatal(err)
			}
			if cred := m.auth(t, outcastAddr); cred.PeerID != outcast.ID().String() {
				t.Fatalf("%s verified the outcast as %+v before the ban", m.name, cred)
			}
			if got := outcast.Network().Connectedness(sdkPeer); got != network.Connected {
				t.Fatalf("%s connection to the outcast before the ban: got %v, want %v", m.name, got, network.Connected)
			}
		}

		// The operator bans it. The event goes control plane -> router -> members.
		revokeBody, _ := proto.Marshal(&api.TokenRevokeRequest{PeerId: outcast.ID().String()})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/admin/revoke", bytes.NewReader(revokeBody))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		req.Header.Set("Content-Type", "application/x-protobuf")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /admin/revoke: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /admin/revoke: %s", resp.Status)
		}
		for _, m := range members {
			m.bannedUntil(t, outcast.ID().String(), 10*time.Second)
			// The member hangs up on it, and its credential, which still
			// verifies, does not get it dialed again.
			sdkPeer, err := peer.Decode(m.report.PeerID)
			if err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for outcast.Network().Connectedness(sdkPeer) == network.Connected && time.Now().Before(deadline) {
				time.Sleep(50 * time.Millisecond)
			}
			if got := outcast.Network().Connectedness(sdkPeer); got == network.Connected {
				t.Errorf("%s connection to the banned outcast: got %v, want closed", m.name, got)
			}
			if res := m.authRaw(t, outcastAddr); res.OK || !strings.Contains(res.Error, "banned") {
				t.Errorf("%s dialing the banned outcast: got %+v, want a refusal that names the ban", m.name, res)
			}
			// A pull agrees with the event and does not lift the ban.
			if res := m.sync(t); !contains(res.Banned, outcast.ID().String()) {
				t.Errorf("%s: /info does not list the outcast as banned after the pull: %+v", m.name, res)
			}
		}

		// The control plane rotates its signing key; the retiring key stays
		// valid for its grace period, and the rotation is announced as the
		// agentmesh-control-plane binary announces it. A member learns the new key
		// from the event or from its next pull, and since its credential
		// predates the rotation, refreshes it under the new key.
		newPub, newPriv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.RotateKeys(ctx, newPriv, newPub, time.Hour); err != nil {
			t.Fatalf("RotateKeys: %v", err)
		}
		if err := publisher.PublishEvent(ctx, api.MeshEvent_KEY_ROTATION, "", newPub); err != nil {
			t.Fatalf("publish KEY_ROTATION: %v", err)
		}
		for _, m := range members {
			// Idempotent: the event may already have brought a pull forward.
			res := m.sync(t)
			if !contains(res.TrustedKeys, hex.EncodeToString(newPub)) || !contains(res.TrustedKeys, hex.EncodeToString(cpPub)) {
				t.Fatalf("%s trusts %v after the rotation, want both keys", m.name, res.TrustedKeys)
			}
			if res.Biscuit == m.report.Biscuit {
				t.Fatalf("%s still holds the credential minted before the rotation", m.name)
			}
			fresh, err := base64.StdEncoding.DecodeString(res.Biscuit)
			if err != nil {
				t.Fatal(err)
			}
			sdkPeer, _ := peer.Decode(m.report.PeerID)
			if _, err := identity.VerifyBiscuitAndGetExpiry(fresh, sdkPeer, []ed25519.PublicKey{newPub}, 5*time.Second); err != nil {
				t.Fatalf("%s refreshed credential does not verify under the new key: %v", m.name, err)
			}
			if _, err := identity.VerifyBiscuitAndGetExpiry(fresh, sdkPeer, []ed25519.PublicKey{cpPub}, 5*time.Second); err == nil {
				t.Fatalf("%s refreshed credential still verifies under the retiring key", m.name)
			}
			// The mesh keeps working under the new credential: the agentmesh-node
			// learned the key from the same event.
			deadline := time.Now().Add(10 * time.Second)
			for {
				cred := m.authRaw(t, samNode.p2pAddr)
				if cred.OK && cred.PeerID == samNode.peerID.String() {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("%s could not authenticate with the node under its refreshed credential: %+v", m.name, cred)
				}
				time.Sleep(200 * time.Millisecond)
			}
		}
	})

	for _, m := range members {
		m.quit(t)
	}
}

// TestNativeSDKsAcrossRouters is the datapath between a member and a provider
// that hold different routers: one member per SDK joins through one router
// of the fixture only, and an agentmesh-node serving an MCP service attaches to
// a third router only. Each member finds the service by name, lists and
// calls its tools by the node's peer ID, and authenticates with the node.
// Which router a provider attached to must not decide whether it can be
// reached; the node has no address the SDKs can dial, so every call crosses
// a router.
func TestNativeSDKsAcrossRouters(t *testing.T) {
	const serviceName = "far-calc"
	mesh := startSDKMesh(t)
	routerJWT := mesh.mintToken(map[string]interface{}{
		"sub":    "router-far",
		"groups": []string{"routers"},
		"roles":  []string{api.RoleRouter},
	})
	farRouter := startLabelledRouter(t, buildBinary(t, "./cmd/agentmesh-router"), t.TempDir(), "router-far", mesh.cpPort, routerJWT, "zone=far")
	waitForActiveRouters(t, mesh.cpPort, 3, 10*time.Second)

	// The provider attaches to the far router alone. It attests the label of
	// the members' egress floor (launchSDKMember).
	backend := httptest.NewServer(newBoundaryMCPHandler(t))
	t.Cleanup(backend.Close)
	nodeHome := t.TempDir()
	farNode := launchNode(t, buildBinary(t, "./cmd/agentmesh-node"),
		append(os.Environ(), "HOME="+nodeHome, "XDG_CONFIG_HOME="+filepath.Join(nodeHome, ".config")),
		nodeHome, "run",
		"--control-plane", mesh.baseURL,
		"--jwt", mesh.mintToken(map[string]interface{}{"sub": "mock-user", "roles": []string{api.RoleNode}}),
		"--allow-loopback",
		// Neither SDK dials QUIC, so the members reach the provider only through its router.
		"--listen", "/ip4/127.0.0.1/udp/0/quic-v1",
		"--api-token-path", tokenPath(t, "far-node-token"),
		"--discovery-interval", "100ms",
		"--router-selector", "zone=far",
		"--config", writeNodeConfig(t, nodeHome, map[string]string{"region": sdkMeshLabels["region"]},
			svcDecl{Type: "mcp", Name: serviceName, TargetURL: backend.URL}),
		"--log-level", "debug",
	)
	farNode.waitForAPI(t)
	if got := waitForPeerOnRouter(t, mesh.cpPort, mesh.adminToken, farNode.peerID.String(), 5*time.Second).GetPeerId(); got != farRouter.peerID.String() {
		t.Fatalf("the provider attached to router %s, want the far router %s only", got, farRouter.peerID)
	}

	nearRouter := extractPeerID(mesh.routerAddr)
	var members []*sdkMember
	for _, launcher := range sdkMemberLaunchers {
		cmd, skip := launcher.cmd(mesh.root)
		if skip != "" {
			t.Logf("%s SDK skipped: %s", launcher.name, skip)
			continue
		}
		m := launchSDKMember(t, launcher.name, cmd, mesh.root, mesh.baseURL, mesh.adminToken, "AGENTMESH_SDK_ROUTERS="+nearRouter)
		if got := routerIDs(m.report); !reflect.DeepEqual(got, []string{nearRouter}) {
			t.Fatalf("%s joined through %v, want %s only", m.name, got, nearRouter)
		}
		members = append(members, m)
	}
	if len(members) == 0 {
		t.Skip("no SDK toolchain available; see sdk/README.md")
	}

	for _, m := range members {
		t.Run(m.name+"-reaches-the-provider", func(t *testing.T) {
			provider := farNode.peerID.String()
			if providers := m.discoverUntil(t, "mcp", serviceName, provider, 20*time.Second); len(providers) != 1 {
				t.Fatalf("%s discovered %+v for %s, want only the provider %s", m.name, providers, serviceName, provider)
			}
			if tools := m.tools(t, provider, "mcp://"+serviceName); !contains(tools, "add") {
				t.Fatalf("%s listed %v on mcp://%s, want add", m.name, tools, serviceName)
			}
			if res := m.call(t, provider, "mcp://"+serviceName, "add", map[string]any{"a": 1, "b": 2}); res.IsError || !contains(res.Text, "fake-result:add") {
				t.Fatalf("%s calling add on the provider: got %+v, want fake-result:add", m.name, res)
			}
			if verified := m.auth(t, provider); verified.PeerID != provider {
				t.Fatalf("%s authenticated %s, want %s", m.name, verified.PeerID, provider)
			}
		})
	}
	for _, m := range members {
		m.quit(t)
	}
}

// A router rescheduled keeps its key and comes back on another address. A
// member that holds it is cut off from the mesh until it attaches again, and
// it must do so at the router's new address: here a literal one, as
// agentmesh-one hands out, so there is no name to re-resolve and only the
// control plane's list, which the member pulls, names it. The router at its
// new address reports the member connected.
func TestNativeSDKsFollowAMovedRouter(t *testing.T) {
	mesh := startSDKMesh(t)
	keys := t.TempDir()
	routerAddr, stop := startRouter(t, keys, mesh.cpPort, mesh.mintToken, "router-c")
	router := extractPeerID(routerAddr)

	var members []*sdkMember
	for _, launcher := range sdkMemberLaunchers {
		cmd, skip := launcher.cmd(mesh.root)
		if skip != "" {
			t.Logf("%s SDK skipped: %s", launcher.name, skip)
			continue
		}
		m := launchSDKMember(t, launcher.name, cmd, mesh.root, mesh.baseURL, mesh.adminToken, "AGENTMESH_SDK_ROUTERS="+router, "AGENTMESH_SDK_ROUTER_CHECK_SECONDS=0.5")
		if got := routerIDs(m.report); !reflect.DeepEqual(got, []string{router}) {
			t.Fatalf("%s joined through %v, want %s only", m.name, got, router)
		}
		if got := m.report.Routers[0].Addr; got != routerAddr {
			t.Fatalf("%s joined through the router at %s, want %s", m.name, got, routerAddr)
		}
		members = append(members, m)
	}
	if len(members) == 0 {
		t.Skip("no SDK toolchain available; see sdk/README.md")
	}

	// The same key on another port; the router's lease replaces its address.
	stop()
	movedAddr, _ := startRouter(t, keys, mesh.cpPort, mesh.mintToken, "router-c")
	if extractPeerID(movedAddr) != router || movedAddr == routerAddr {
		t.Fatalf("router came back as %s, want %s on another port", movedAddr, routerAddr)
	}

	for _, m := range members {
		if got := m.sync(t).RouterAddresses; !contains(got, movedAddr) || contains(got, routerAddr) {
			t.Fatalf("%s pulled routers %v, want %s and not %s", m.name, got, movedAddr, routerAddr)
		}
		deadline := time.Now().Add(15 * time.Second)
		for {
			held := m.routers(t)
			var attached []string
			for _, lease := range fetchAdminStatus(t, mesh.cpPort, mesh.adminToken).GetActiveRouters() {
				if slices.Contains(lease.GetAddresses(), movedAddr) {
					attached = lease.GetConnectedPeers()
				}
			}
			if contains(held, router) && contains(attached, m.report.PeerID) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s holds routers %v and the router at %s reports %v connected, want the member attached there", m.name, held, movedAddr, attached)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	for _, m := range members {
		m.quit(t)
	}
}

// TestNativeSDKsHoldTwoRoutersAndHandleGoAway verifies that when the control
// plane lists three routers in /info, each SDK member picks two by preference
// and load and authenticates with those two only, and
// when one held router stops and sends a /mesh/goaway/1.0.0 DRAINING frame,
// the member records the go-away reason, drops the draining router, and
// attaches to the remaining router from the catalog.
func TestNativeSDKsHoldTwoRoutersAndHandleGoAway(t *testing.T) {
	mesh := startSDKMesh(t)
	routerJWT := mesh.mintToken(map[string]interface{}{
		"sub":    "router-c",
		"groups": []string{"routers"},
		"roles":  []string{api.RoleRouter},
	})
	routerC := startLabelledRouter(t, buildBinary(t, "./cmd/agentmesh-router"), t.TempDir(), "router-c", mesh.cpPort, routerJWT, "zone=preferred")
	waitForActiveRouters(t, mesh.cpPort, 3, 10*time.Second)

	var members []*sdkMember
	for _, launcher := range sdkMemberLaunchers {
		cmd, skip := launcher.cmd(mesh.root)
		if skip != "" {
			t.Logf("%s SDK skipped: %s", launcher.name, skip)
			continue
		}
		m := launchSDKMember(t, launcher.name, cmd, mesh.root, mesh.baseURL, mesh.adminToken,
			"AGENTMESH_SDK_ROUTER_PREFER=zone=preferred",
		)
		if len(m.report.Routers) != 2 {
			t.Fatalf("%s joined through %d routers (%v), want 2 of the 3 routers", m.name, len(m.report.Routers), routerIDs(m.report))
		}
		if m.report.Routers[0].PeerID != routerC.peerID.String() {
			t.Fatalf("%s picked %v, want preferred router %s first", m.name, routerIDs(m.report), routerC.peerID)
		}
		members = append(members, m)
	}
	if len(members) == 0 {
		t.Skip("no SDK toolchain available; see sdk/README.md")
	}

	// Send SIGTERM to router-c: it drains its members over /mesh/goaway/1.0.0
	// with RouterGoAway_DRAINING before closing.
	if err := routerC.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}

	wantRemaining := []string{extractPeerID(mesh.routerAddrs[0]), extractPeerID(mesh.routerAddrs[1])}
	slices.Sort(wantRemaining)

	for _, m := range members {
		deadline := time.Now().Add(15 * time.Second)
		for {
			ans := m.routersAnswer(t)
			got := slices.Clone(ans.Routers)
			slices.Sort(got)
			if ans.GoAwayReceived["DRAINING"] == 1 && slices.Equal(got, wantRemaining) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s after router-c drained: routers=%v go_away_received=%v, want routers=%v and DRAINING=1",
					m.name, ans.Routers, ans.GoAwayReceived, wantRemaining)
			}
			time.Sleep(150 * time.Millisecond)
		}
	}

	for _, m := range members {
		m.quit(t)
	}
}

// routerIDs lists the routers a join report says admitted the member.
func routerIDs(report sdkJoinReport) []string {
	var ids []string
	for _, r := range report.Routers {
		ids = append(ids, r.PeerID)
	}
	return ids
}

func startSDKMember(t *testing.T, name string, cmd *exec.Cmd, root, baseURL, adminToken string, routerAddrs []string) *sdkMember {
	t.Helper()
	m := launchSDKMember(t, name, cmd, root, baseURL, adminToken)
	// Both routers in the fixture admit the member.
	var admitted []string
	for _, r := range m.report.Routers {
		admitted = append(admitted, r.PeerID)
		if !contains(r.Roles, api.RoleRouter) {
			t.Fatalf("%s: router %s credential roles %v lack %s", name, r.PeerID, r.Roles, api.RoleRouter)
		}
	}
	var want []string
	for _, a := range routerAddrs {
		want = append(want, extractPeerID(a))
	}
	sort.Strings(admitted)
	sort.Strings(want)
	if !reflect.DeepEqual(admitted, want) {
		t.Fatalf("%s report routers %v, want every router the control plane listed %v", name, admitted, want)
	}
	return m
}

// launchSDKMember starts a conformance-join runner with a fresh bootstrap
// token, the labels the matrix uses and an egress floor every provider in the
// mesh satisfies, plus env (a later entry wins), and reads its join report.
func launchSDKMember(t *testing.T, name string, cmd *exec.Cmd, root, baseURL, adminToken string, env ...string) *sdkMember {
	t.Helper()
	tokenPath := filepath.Join(t.TempDir(), "bootstrap.token")
	if err := os.WriteFile(tokenPath, []byte(mintBootstrapToken(t, baseURL, adminToken)+"\n"), 0o600); err != nil {
		t.Fatalf("failed to write bootstrap token: %v", err)
	}
	return launchSDKRunner(t, name, cmd, root, baseURL, append([]string{
		"AGENTMESH_BOOTSTRAP_TOKEN_PATH=" + tokenPath,
		"AGENTMESH_SDK_LABELS=" + labelsEnv(sdkMeshLabels),
		"AGENTMESH_SDK_EGRESS_REQUIRE_LABELS=region=" + sdkMeshLabels["region"],
	}, env...)...)
}

// launchSDKRunner starts a conformance-join runner against baseURL with env
// naming how it enrolls (a later entry wins), and reads its join report.
func launchSDKRunner(t *testing.T, name string, cmd *exec.Cmd, root, baseURL string, env ...string) *sdkMember {
	t.Helper()
	cmd.Env = append(append(os.Environ(),
		"PYTHONPATH="+filepath.Join(root, "sdk", "python", "src"),
		"AGENTMESH_CONTROL_PLANE_URL="+baseURL,
		"AGENTMESH_SDK_STATE_DIR="+filepath.Join(t.TempDir(), "state"),
	), env...)
	cmd.Dir = root
	m := &sdkMember{name: name, cmd: cmd, stderr: &bytes.Buffer{}}
	cmd.Stderr = m.stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	m.stdin = stdin
	m.lines = bufio.NewScanner(stdout)
	m.lines.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start %s member: %v", name, err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
		if t.Failed() {
			t.Logf("%s member stderr:\n%s", name, m.stderr.String())
		}
	})

	if line := m.readLine(t, 20*time.Second); json.Unmarshal(line, &m.report) != nil {
		t.Fatalf("%s member printed no join report, got: %q", name, line)
	}
	if _, err := peer.Decode(m.report.PeerID); err != nil {
		t.Fatalf("%s report peer_id %q: %v", name, m.report.PeerID, err)
	}
	return m
}

func (m *sdkMember) send(t *testing.T, command map[string]string) []byte {
	t.Helper()
	m.write(t, command)
	return m.readLine(t, 20*time.Second)
}

// write sends a command without waiting for its answer; readLine collects it.
func (m *sdkMember) write(t *testing.T, command map[string]string) {
	t.Helper()
	line, _ := json.Marshal(command)
	if _, err := m.stdin.Write(append(line, '\n')); err != nil {
		t.Fatalf("%s member: write command: %v", m.name, err)
	}
}

// authRaw asks the member to connect to addr and run the auth handshake.
func (m *sdkMember) authRaw(t *testing.T, addr string) sdkAuthResult {
	t.Helper()
	var res sdkAuthResult
	if line := m.send(t, map[string]string{"cmd": "auth", "addr": addr}); json.Unmarshal(line, &res) != nil {
		t.Fatalf("%s member: auth answered %q", m.name, line)
	}
	return res
}

// auth is authRaw that must succeed.
func (m *sdkMember) auth(t *testing.T, addr string) sdkAuthResult {
	t.Helper()
	res := m.authRaw(t, addr)
	if !res.OK {
		t.Fatalf("%s member could not authenticate with %s: %s", m.name, addr, res.Error)
	}
	if res.Expiration <= time.Now().Unix() {
		t.Fatalf("%s member accepted a credential from %s that is already expired", m.name, addr)
	}
	return res
}

// sdkBanned answers a {"cmd":"banned"} command.
type sdkBanned struct {
	Banned []string `json:"banned"`
}

// bannedUntil polls the member's ban set, without asking it to pull, until
// wantPeer is in it: this is how long a gossip event takes to land.
func (m *sdkMember) bannedUntil(t *testing.T, wantPeer string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		var res sdkBanned
		if line := m.send(t, map[string]string{"cmd": "banned"}); json.Unmarshal(line, &res) != nil {
			t.Fatalf("%s member: banned answered %q", m.name, line)
		}
		if contains(res.Banned, wantPeer) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s member never learned the ban of %s from the gossip event; banned=%v\nstderr:\n%s", m.name, wantPeer, res.Banned, m.stderr.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// sdkSyncResult answers a {"cmd":"sync"} command.
type sdkSyncResult struct {
	OK              bool     `json:"ok"`
	Error           string   `json:"error"`
	KeysChanged     bool     `json:"keys_changed"`
	Refreshed       bool     `json:"refreshed"`
	TrustedKeys     []string `json:"trusted_keys"`
	Biscuit         string   `json:"biscuit"`
	Banned          []string `json:"banned"`
	RouterAddresses []string `json:"router_addresses"`
}

// sync asks the member to pull from the control plane now; every part must land.
func (m *sdkMember) sync(t *testing.T) sdkSyncResult {
	t.Helper()
	var res sdkSyncResult
	if line := m.send(t, map[string]string{"cmd": "sync"}); json.Unmarshal(line, &res) != nil {
		t.Fatalf("%s member: sync answered %q", m.name, line)
	}
	if !res.OK {
		t.Fatalf("%s member: sync failed: %s", m.name, res.Error)
	}
	return res
}

// waitForNodeServices waits until the directory answers for each service of
// the fixture's agentmesh-node, asked by an SDK member the way the example
// programs ask.
func waitForNodeServices(t *testing.T, mesh *sdkMesh, services ...svcDecl) {
	t.Helper()
	for _, launcher := range sdkMemberLaunchers {
		cmd, skip := launcher.cmd(mesh.root)
		if skip != "" {
			t.Logf("%s SDK skipped: %s", launcher.name, skip)
			continue
		}
		m := launchSDKMember(t, launcher.name+"-probe", cmd, mesh.root, mesh.baseURL, mesh.adminToken)
		for _, service := range services {
			m.discoverUntil(t, service.Type, service.Name, mesh.samNode.peerID.String(), 20*time.Second)
		}
		m.quit(t)
		return
	}
	t.Skip("no SDK toolchain available; see sdk/README.md")
}

// sdkProvider is one entry of a {"cmd":"discover"} answer.
type sdkProvider struct {
	PeerID string   `json:"peer_id"`
	Addrs  []string `json:"addrs"`
}

// discoverUntil repeats the DHT lookup until wantPeer is among the providers
// or the deadline passes; a node advertises a service only after probing
// its backend, on its own schedule.
func (m *sdkMember) discoverUntil(t *testing.T, serviceType, name, wantPeer string, timeout time.Duration) []sdkProvider {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last []sdkProvider
	for {
		var res struct {
			OK        bool          `json:"ok"`
			Error     string        `json:"error"`
			Providers []sdkProvider `json:"providers"`
		}
		if line := m.send(t, map[string]string{"cmd": "discover", "type": serviceType, "name": name}); json.Unmarshal(line, &res) != nil {
			t.Fatalf("%s member: discover answered %q", m.name, line)
		}
		if !res.OK {
			t.Fatalf("%s member: discover failed: %s", m.name, res.Error)
		}
		last = res.Providers
		for _, p := range res.Providers {
			if p.PeerID == wantPeer {
				return res.Providers
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s member never discovered %s as a provider of %s://%s; last answer %+v", m.name, wantPeer, serviceType, name, last)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (m *sdkMember) tools(t *testing.T, addr, service string) []string {
	t.Helper()
	res := m.toolsRequiring(t, addr, service, nil)
	if !res.OK {
		t.Fatalf("%s member could not list tools of %q at %s: %s", m.name, service, addr, res.Error)
	}
	return res.Tools
}

// sdkToolsResult answers a {"cmd":"tools"} command.
type sdkToolsResult struct {
	OK    bool     `json:"ok"`
	Error string   `json:"error"`
	Tools []string `json:"tools"`
}

// toolsRequiring lists a provider's tools with a caller-side label requirement
// on the provider's credential, and reports a refusal instead of failing.
func (m *sdkMember) toolsRequiring(t *testing.T, addr, service string, required map[string]string) sdkToolsResult {
	t.Helper()
	command := map[string]any{"cmd": "tools", "addr": addr, "service": service}
	if required != nil {
		command["required_labels"] = required
	}
	line, _ := json.Marshal(command)
	if _, err := m.stdin.Write(append(line, '\n')); err != nil {
		t.Fatalf("%s member: write command: %v", m.name, err)
	}
	var res sdkToolsResult
	if answer := m.readLine(t, 20*time.Second); json.Unmarshal(answer, &res) != nil {
		t.Fatalf("%s member: tools answered %q", m.name, answer)
	}
	return res
}

// sdkCallResult answers a {"cmd":"call"} command.
type sdkCallResult struct {
	OK      bool     `json:"ok"`
	Error   string   `json:"error"`
	IsError bool     `json:"is_error"`
	Text    []string `json:"text"`
}

func (m *sdkMember) callRaw(t *testing.T, addr, service, tool string, args map[string]any) sdkCallResult {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	line, _ := json.Marshal(map[string]any{"cmd": "call", "addr": addr, "service": service, "tool": tool, "args": args})
	if _, err := m.stdin.Write(append(line, '\n')); err != nil {
		t.Fatalf("%s member: write command: %v", m.name, err)
	}
	var res sdkCallResult
	if answer := m.readLine(t, 20*time.Second); json.Unmarshal(answer, &res) != nil {
		t.Fatalf("%s member: call answered %q", m.name, answer)
	}
	return res
}

// call is callRaw that must reach the tool.
func (m *sdkMember) call(t *testing.T, addr, service, tool string, args map[string]any) sdkCallResult {
	t.Helper()
	res := m.callRaw(t, addr, service, tool, args)
	if !res.OK {
		t.Fatalf("%s member could not call %s on %q at %s: %s", m.name, tool, service, addr, res.Error)
	}
	return res
}

// sdkHTTPResult answers an {"cmd":"http"} command.
type sdkHTTPResult struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error"`
	Status int    `json:"status"`
	Body   string `json:"body"`
}

// httpRaw asks the member to call an inference or A2A service over
// /libp2p-http, and reports a refusal instead of failing.
func (m *sdkMember) httpRaw(t *testing.T, addr, service, path string) sdkHTTPResult {
	t.Helper()
	var res sdkHTTPResult
	if line := m.send(t, map[string]string{"cmd": "http", "addr": addr, "service": service, "path": path}); json.Unmarshal(line, &res) != nil {
		t.Fatalf("%s member: http answered %q", m.name, line)
	}
	return res
}

// httpAttenuated asks the member to append rules to its credential in
// order, seal it if asked, and call an HTTP service with the result.
func (m *sdkMember) httpAttenuated(t *testing.T, addr, service, method, path string, rules []*api.TaskAuthorizationRule, seal bool) sdkHTTPResult {
	t.Helper()
	command := map[string]any{"cmd": "http", "addr": addr, "service": service, "method": method, "path": path}
	if rules != nil {
		taskRules := make([]json.RawMessage, len(rules))
		for i, rule := range rules {
			raw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(rule)
			if err != nil {
				t.Fatal(err)
			}
			taskRules[i] = raw
		}
		command["task_rules"] = taskRules
		command["seal"] = seal
	}
	line, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.stdin.Write(append(line, '\n')); err != nil {
		t.Fatalf("%s member: write command: %v", m.name, err)
	}
	var res sdkHTTPResult
	if answer := m.readLine(t, 20*time.Second); json.Unmarshal(answer, &res) != nil {
		t.Fatalf("%s member: http answered %q", m.name, answer)
	}
	return res
}

// http is httpRaw that must be answered.
func (m *sdkMember) http(t *testing.T, addr, service, path string) sdkHTTPResult {
	t.Helper()
	res := m.httpRaw(t, addr, service, path)
	if !res.OK {
		t.Fatalf("%s member could not call %s%s at %s: %s", m.name, service, path, addr, res.Error)
	}
	return res
}

// routers asks the member which routers it holds.
func (m *sdkMember) routers(t *testing.T) []string {
	t.Helper()
	return m.routersAnswer(t).Routers
}

func (m *sdkMember) routersAnswer(t *testing.T) (res struct {
	OK             bool           `json:"ok"`
	Error          string         `json:"error"`
	Routers        []string       `json:"routers"`
	GoAwayReceived map[string]int `json:"go_away_received"`
}) {
	t.Helper()
	if line := m.send(t, map[string]string{"cmd": "routers"}); json.Unmarshal(line, &res) != nil {
		t.Fatalf("%s member: routers answered %q", m.name, line)
	}
	if !res.OK {
		t.Fatalf("%s member: routers: %s", m.name, res.Error)
	}
	return res
}

func (m *sdkMember) quit(t *testing.T) {
	t.Helper()
	m.send(t, map[string]string{"cmd": "quit"})
	_ = m.stdin.Close()
	exited := make(chan error, 1)
	go func() { exited <- m.cmd.Wait() }()
	select {
	case err := <-exited:
		if err != nil {
			t.Errorf("%s member exited with %v\nstderr:\n%s", m.name, err, m.stderr.String())
		}
	case <-time.After(15 * time.Second):
		_ = m.cmd.Process.Kill()
		<-exited
		t.Errorf("%s member did not exit after quit\nstderr:\n%s", m.name, m.stderr.String())
	}
}

// readLine returns the member's next stdout line or fails after timeout; a
// runner that hangs must not hang the test.
func (m *sdkMember) readLine(t *testing.T, timeout time.Duration) []byte {
	t.Helper()
	type result struct {
		line []byte
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		if m.lines.Scan() {
			ch <- result{line: append([]byte(nil), m.lines.Bytes()...)}
			return
		}
		err := m.lines.Err()
		if err == nil {
			err = io.EOF
		}
		ch <- result{err: err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("%s member stdout ended: %v\nstderr:\n%s", m.name, r.err, m.stderr.String())
		}
		return r.line
	case <-time.After(timeout):
		t.Fatalf("%s member printed nothing within %v\nstderr:\n%s", m.name, timeout, m.stderr.String())
		return nil
	}
}

// newAdmittedGoPeer is a libp2p host configured like agentmesh-node's, connected
// to every router and past their auth handshakes. It listens on loopback and
// answers /mesh/auth/1.0.0 as a node does: a caller whose credential
// verifies gets the host's own, any other a refusal that says why.
func newAdmittedGoPeer(t *testing.T, ctx context.Context, cpPriv ed25519.PrivateKey, routerAddrs []string) host.Host {
	t.Helper()
	h, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
		libp2p.Security(libp2ptls.ID, libp2ptls.New),
		libp2p.EnableRelay(),
	)
	if err != nil {
		t.Fatalf("failed to create go peer: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	ownBiscuit := goHostBiscuit(t, cpPriv, h.ID())
	h.SetStreamHandler(api.AuthProtocolID, func(s network.Stream) {
		defer func() { _ = s.Close() }()
		msg, err := msgio.NewVarintReaderSize(s, 64*1024).ReadMsg()
		if err != nil {
			return
		}
		resp := &api.AuthResponse{Success: true, Biscuit: ownBiscuit}
		var frame api.AuthFrame
		if err := proto.Unmarshal(msg, &frame); err != nil {
			resp = &api.AuthResponse{Error: err.Error()}
		} else if _, err := identity.VerifyBiscuitAndGetExpiry(frame.Biscuit, s.Conn().RemotePeer(), []ed25519.PublicKey{cpPriv.Public().(ed25519.PublicKey)}, 5*time.Second); err != nil {
			resp = &api.AuthResponse{Error: err.Error()}
		}
		out, _ := proto.Marshal(resp)
		_ = msgio.NewVarintWriter(s).WriteMsg(out)
	})
	for _, routerAddr := range routerAddrs {
		info, err := peer.AddrInfoFromString(routerAddr)
		if err != nil {
			t.Fatalf("router address %s: %v", routerAddr, err)
		}
		connectCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = h.Connect(connectCtx, *info)
		cancel()
		if err != nil {
			t.Fatalf("go peer could not connect to router %s: %v", routerAddr, err)
		}
		routerBiscuit := authHandshake(t, ctx, h, info.ID, goHostBiscuit(t, cpPriv, h.ID()))
		if err := identity.VerifyBiscuitRole(routerBiscuit, cpPriv.Public().(ed25519.PublicKey), api.RoleRouter, 5*time.Second); err != nil {
			t.Fatalf("router credential lacks the router role: %v", err)
		}
	}
	return h
}

func goHostBiscuit(t *testing.T, cpPriv ed25519.PrivateKey, id peer.ID) []byte {
	t.Helper()
	b, err := identity.MintBootstrapBiscuitToken(cpPriv, id, api.RoleNode, time.Now().Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatalf("failed to mint biscuit for %s: %v", id, err)
	}
	return b
}

// libp2pHTTPGet is one GET over /libp2p-http with the biscuit in
// X-Mesh-Biscuit, the way agentmesh-node's egress proxy sends it.
func libp2pHTTPGet(t *testing.T, ctx context.Context, h host.Host, target peer.ID, biscuit []byte, path string) (int, string) {
	t.Helper()
	client := &http.Client{Transport: libp2phttp.NewTransport(h), Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(network.WithAllowLimitedConn(ctx, "http"), http.MethodGet, "libp2p://"+target.String()+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(api.HeaderMeshBiscuit, base64.StdEncoding.EncodeToString(biscuit))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s on %s: %v", path, target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// egressGet is a GET through agentmesh-node's egress proxy with the node API token.
func egressGet(t *testing.T, apiAddr, token, path string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+apiAddr+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+token)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("GET %s through the sidecar: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("GET %s through the sidecar: reading the body: %v", path, err)
	}
	return resp.StatusCode, string(body)
}

// labelsEnv renders labels as "k=v,k2=v2", the form the runners'
// AGENTMESH_SDK_LABELS takes, keys sorted.
func labelsEnv(labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, k+"="+labels[k])
	}
	return strings.Join(pairs, ",")
}

// authHandshake runs the client side of /mesh/auth/1.0.0 against target and
// returns the credential target answers with.
func authHandshake(t *testing.T, ctx context.Context, h host.Host, target peer.ID, biscuit []byte) []byte {
	t.Helper()
	streamCtx, cancel := context.WithTimeout(network.WithAllowLimitedConn(ctx, "auth"), 10*time.Second)
	defer cancel()
	s, err := h.NewStream(streamCtx, target, api.AuthProtocolID)
	if err != nil {
		t.Fatalf("open auth stream to %s: %v", target, err)
	}
	defer func() { _ = s.Close() }()
	_ = s.SetDeadline(time.Now().Add(10 * time.Second))
	frame, _ := proto.Marshal(&api.AuthFrame{Biscuit: biscuit})
	if err := msgio.NewVarintWriter(s).WriteMsg(frame); err != nil {
		t.Fatalf("write auth frame to %s: %v", target, err)
	}
	msg, err := msgio.NewVarintReaderSize(s, 64*1024).ReadMsg()
	if err != nil {
		t.Fatalf("read auth response from %s: %v", target, err)
	}
	var resp api.AuthResponse
	if err := proto.Unmarshal(msg, &resp); err != nil {
		t.Fatalf("auth response from %s: %v", target, err)
	}
	if !resp.Success {
		t.Fatalf("%s refused the handshake: %s", target, resp.Error)
	}
	return resp.Biscuit
}

// startStalledRelay is a circuit relay that answers every CONNECT with OK and
// forwards nothing: what a caller sees when the relay's destination accepted
// the circuit but never completes its side of the handshake. It speaks no
// other protocol, so no member admits it as a router; a caller reaches it
// only by an explicit /p2p-circuit address. Returns its address and the
// count of circuits the callers let go of, by resetting or closing them.
func startStalledRelay(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatalf("failed to create the stalled relay: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	released := new(atomic.Int32)
	h.SetStreamHandler(circuitproto.ProtoIDv2Hop, func(s network.Stream) {
		defer func() { _ = s.Close() }()
		var msg circuitpb.HopMessage
		if err := circuitutil.NewDelimitedReader(s, 4096).ReadMsg(&msg); err != nil || msg.GetType() != circuitpb.HopMessage_CONNECT {
			return
		}
		ok := circuitpb.HopMessage{Type: circuitpb.HopMessage_STATUS.Enum(), Status: circuitpb.Status_OK.Enum()}
		if err := circuitutil.NewDelimitedWriter(s).WriteMsg(&ok); err != nil {
			return
		}
		// The caller's handshake bytes arrive and nothing answers them; the
		// read ends when the caller resets or closes the circuit.
		_, _ = io.Copy(io.Discard, s)
		released.Add(1)
	})
	return h.Addrs()[0].String() + "/p2p/" + h.ID().String(), released
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
