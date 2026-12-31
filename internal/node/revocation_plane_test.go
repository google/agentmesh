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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/credprovider"
	"github.com/google/agentmesh/internal/identity"
	"github.com/google/agentmesh/internal/ratelimit"
	"github.com/libp2p/go-libp2p"
	gostream "github.com/libp2p/go-libp2p-gostream"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func makeCompactTestJWT(t *testing.T, issuer, subject string) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"JWT"}`))
	payloadJSON, err := json.Marshal(map[string]any{"iss": issuer, "sub": subject})
	if err != nil {
		t.Fatal(err)
	}
	pay := base64.RawURLEncoding.EncodeToString(payloadJSON)
	sig := base64.RawURLEncoding.EncodeToString([]byte("test-sig-" + subject))
	return hdr + "." + pay + "." + sig
}

func openAuthenticatedMCPClient(t *testing.T, ctx context.Context, clientHost host.Host, serverPeer peer.ID, biscuitBytes []byte) (*mcp.ClientSession, network.Stream) {
	t.Helper()
	s, err := clientHost.NewStream(ctx, serverPeer, api.MCPProtocolID)
	if err != nil {
		t.Fatalf("open MCP stream: %v", err)
	}
	frame, err := proto.Marshal(&api.AuthFrame{
		Biscuit:       biscuitBytes,
		TargetService: "system://" + api.CatalogTarget,
	})
	if err != nil {
		_ = s.Reset()
		t.Fatal(err)
	}
	if err := msgio.NewVarintWriter(s).WriteMsg(frame); err != nil {
		_ = s.Reset()
		t.Fatalf("write AuthFrame: %v", err)
	}
	reader := msgio.NewVarintReaderSize(s, 64*1024)
	respBytes, err := reader.ReadMsg()
	if err != nil {
		_ = s.Reset()
		t.Fatalf("read AuthResponse: %v", err)
	}
	var authResp api.AuthResponse
	if err := proto.Unmarshal(respBytes, &authResp); err != nil {
		reader.ReleaseMsg(respBytes)
		_ = s.Reset()
		t.Fatalf("unmarshal AuthResponse: %v", err)
	}
	reader.ReleaseMsg(respBytes)
	if !authResp.GetSuccess() {
		_ = s.Reset()
		t.Fatalf("MCP auth handshake refused: %s", authResp.GetError())
	}

	client := mcp.NewClient(&mcp.Implementation{Name: "revocation-test-client", Version: "0.1.0"}, nil)
	session, err := client.Connect(ctx, NewStreamTransport(s), nil)
	if err != nil {
		_ = s.Reset()
		t.Fatalf("MCP client connect: %v", err)
	}
	return session, s
}

// TestRevocationPlaneFloodExemptAndSTSCachePurge empirically proves
// Revocation plane end-to-end verification:
//   - 20,000 live entries in the non-evictable revocation store suffer 0 evictions.
//   - Under sustained rate-limiter saturation (with concurrent live libp2p PubSub
//     junk traffic + completely exhausted shared rate limiter over >= 60ms), a
//     signed SUBJECT_REVOKED event for Alice arrives via the flood-exempt
//     routerHost push path and synchronously tears down Alice's live MCP stream
//     while physically purging ONLY Alice from delegatedBiscuitCache,
//     stsTokenCache, OIDCFederationExchanger, and AWSAssumeRoleExchanger.
//   - Co-located Bob on the exact same node and peer suffers ZERO stream drops
//     and ZERO cache evictions.
func TestRevocationPlaneFloodExemptAndSTSCachePurge(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const issuer = "https://idp.example"
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	nodePriv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	victimHost, err := libp2p.New(
		libp2p.Identity(nodePriv),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = victimHost.Close() })

	// Co-located tenant host running BOTH Alice and Bob, plus router pusher & PubSub flooder.
	tenantHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tenantHost.Close() })

	pusherHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pusherHost.Close() })

	flooderHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = flooderHost.Close() })

	policyRoles := []*api.PolicyRole{
		{
			Name:            "developer",
			AllowedServices: []string{"system://" + api.CatalogTarget, "egress://cloud.example", "egress://aws.example"},
			AllowedTargets:  []string{"*"},
		},
	}

	nodeBiscuit, err := identity.MintBootstrapBiscuitToken(cpPriv, victimHost.ID(), api.RoleNode, time.Now().Add(time.Hour), policyRoles, nil)
	if err != nil {
		t.Fatal(err)
	}
	aliceBiscuit, err := identity.MintDelegatedBiscuitToken(
		cpPriv,
		jwt.MapClaims{"iss": issuer, "sub": "alice", "email": "alice@example.com"},
		tenantHost.ID(),
		time.Now().Add(10*time.Minute),
		[]string{"developer"},
		policyRoles,
		nil,
		false,
	)
	if err != nil {
		t.Fatal(err)
	}
	bobBiscuit, err := identity.MintDelegatedBiscuitToken(
		cpPriv,
		jwt.MapClaims{"iss": issuer, "sub": "bob", "email": "bob@example.com"},
		tenantHost.ID(),
		time.Now().Add(10*time.Minute),
		[]string{"developer"},
		policyRoles,
		nil,
		false,
	)
	if err != nil {
		t.Fatal(err)
	}

	aliceJWT := makeCompactTestJWT(t, issuer, "alice")
	bobJWT := makeCompactTestJWT(t, issuer, "bob")

	var exchangeCalls, stsCalls, cloudSTSCalls, awsSTSCalls atomic.Int32
	cpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token/exchange":
			exchangeCalls.Add(1)
			body, _ := io.ReadAll(r.Body)
			var req api.TokenExchangeRequest
			if err := proto.Unmarshal(body, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var out []byte
			var sub string
			if req.GetSubjectToken() == aliceJWT {
				out = aliceBiscuit
				sub = "alice"
			} else {
				out = bobBiscuit
				sub = "bob"
			}
			payload, _ := proto.Marshal(&api.TokenExchangeResponse{
				BiscuitToken: out,
				ExpireTime:   timestamppb.New(time.Now().Add(5 * time.Minute)),
				Roles:        []string{"developer"},
				Subject:      sub,
			})
			w.Header().Set("Content-Type", "application/x-protobuf")
			_, _ = w.Write(payload)
		case "/sts/token":
			stsCalls.Add(1)
			payload, _ := proto.Marshal(&api.STSTokenResponse{
				Jwt:        fmt.Sprintf("border-jwt-%d", stsCalls.Load()),
				ExpireTime: timestamppb.New(time.Now().Add(5 * time.Minute)),
			})
			w.Header().Set("Content-Type", "application/x-protobuf")
			_, _ = w.Write(payload)
		case "/cloud-sts":
			cloudSTSCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":"cloud-tok-%d","expires_in":300}`, cloudSTSCalls.Load())
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(cpServer.Close)

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.SaveControlPlaneURL(cpServer.URL); err != nil {
		t.Fatal(err)
	}

	rl, err := ratelimit.NewPeerRateLimiterWithRate(1024, 20, 30)
	if err != nil {
		t.Fatal(err)
	}
	victim := &AgentMeshNode{
		config: Options{
			PrivKey: nodePriv,
		},
		Host:           victimHost,
		Store:          store,
		trustedKeys:    []TrustedKey{{Key: cpPub, ReceivedAt: time.Now()}},
		rateLimiter:    rl,
		BiscuitTimeout: 2 * time.Second,
	}
	victim.SetIdentityCache(nodeBiscuit)
	victim.services = NewServiceRegistry(nil, time.Second)

	const egressAudience = "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/cp"
	egressSvc, err := newEgressServiceForNode(victim, &api.EgressDestination{
		Name:      "cloud.example",
		TargetUrl: cpServer.URL,
		Broker: &api.CredentialBroker{
			Kind: &api.CredentialBroker_OidcFederation{
				OidcFederation: &api.OIDCFederation{
					TokenEndpoint: cpServer.URL + "/cloud-sts",
					Audience:      egressAudience,
				},
			},
		},
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	oidcEx := egressSvc.exchanger.(*credprovider.OIDCFederationExchanger)
	victim.services.insertService(egressSvc)

	awsSvc, err := newEgressServiceForNode(victim, &api.EgressDestination{
		Name:      "aws.example",
		TargetUrl: cpServer.URL,
		Broker: &api.CredentialBroker{
			Kind: &api.CredentialBroker_AwsAssumeRole{
				AwsAssumeRole: &api.AWSAssumeRole{
					RoleArn: "arn:aws:iam::123456789012:role/agentmesh-test",
				},
			},
		},
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	awsSTSServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := awsSTSCalls.Add(1)
		w.Header().Set("Content-Type", "text/xml")
		exp := time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339)
		_, _ = fmt.Fprintf(w, `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIA%d</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>aws-tok-%d</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`, n, n, exp)
	}))
	t.Cleanup(awsSTSServer.Close)
	awsTransport := awsSTSServer.Client().Transport.(*http.Transport).Clone()
	awsTransport.TLSClientConfig = awsTransport.TLSClientConfig.Clone()
	awsTransport.TLSClientConfig.ServerName = "example.com"
	awsDialer := &net.Dialer{Timeout: 5 * time.Second}
	awsTransport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return awsDialer.DialContext(ctx, network, awsSTSServer.Listener.Addr().String())
	}
	awsHTTPClient := &http.Client{Transport: awsTransport}
	awsEx := credprovider.NewAWSAssumeRoleExchanger("aws.example", &api.AWSAssumeRole{
		RoleArn: "arn:aws:iam::123456789012:role/agentmesh-test",
	}, awsSvc.mintBorderJWT, awsHTTPClient)
	awsEx.SetRevocationCheck(victim.isBrokerTagsRevoked)
	awsSvc.SetExchanger(awsEx)
	victim.services.insertService(awsSvc)

	// Wire production-matching routerHost for RevocationPush + FloodSub for live PubSub flood.
	gated := &meshHost{Host: victimHost, n: victim}
	routerGated := &routerHost{meshHost{Host: victimHost, n: victim}}
	victimHost.SetStreamHandler(api.MCPProtocolID, victim.WithBiscuitAuth(victim.HandleMCPStream))
	routerGated.SetStreamHandler(api.RevocationPushProtocolID, victim.HandleRevocationPush)

	psVictim, err := pubsub.NewFloodSub(ctx, gated,
		pubsub.WithMessageSignaturePolicy(pubsub.StrictSign),
		pubsub.WithValidateQueueSize(1024),
	)
	if err != nil {
		t.Fatal(err)
	}
	victim.PubSub = psVictim
	if err := psVictim.RegisterTopicValidator(api.GossipEvents, victim.validateMeshEvent); err != nil {
		t.Fatal(err)
	}
	go victim.listenForControlPlaneEvents(ctx)

	psFlooder, err := pubsub.NewFloodSub(ctx, flooderHost, pubsub.WithMessageSignaturePolicy(pubsub.StrictSign))
	if err != nil {
		t.Fatal(err)
	}
	floodTopic, err := psFlooder.Join(api.GossipEvents)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = floodTopic.Close() }()

	// Admit tenantHost, flooderHost (members), and pusherHost (router).
	victim.admitPeer(tenantHost.ID(), time.Now().Add(time.Hour), false)
	victim.admitPeer(flooderHost.ID(), time.Now().Add(time.Hour), false)
	victim.admitPeer(pusherHost.ID(), time.Now().Add(time.Hour), true)

	for _, h := range []host.Host{tenantHost, pusherHost, flooderHost} {
		if err := h.Connect(ctx, peer.AddrInfo{ID: victimHost.ID(), Addrs: victimHost.Addrs()}); err != nil {
			t.Fatal(err)
		}
	}
	waitUntil(t, 5*time.Second, "victim subscribed to /mesh/events/v1", func() bool {
		return len(psFlooder.ListPeers(api.GossipEvents)) > 0
	})

	// 1. Pre-populate 20,000 live revocation entries (2x old LRU limit) and verify 0 evictions.
	sentinelDigest, err := api.SubjectRevocationDigest(issuer, "sentinel-user")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	victim.revocations.RevokeSubjectDigest(sentinelDigest, now.Add(time.Hour), now)
	for i := 0; i < 20000; i++ {
		d := sha256.Sum256([]byte(fmt.Sprintf("prepop-%d", i)))
		switch i % 3 {
		case 0:
			victim.revocations.RevokeBiscuitDigest(d[:], now.Add(time.Hour), now)
		case 1:
			victim.revocations.RevokeSubjectDigest(d, now.Add(time.Hour), now)
		case 2:
			victim.revocations.RevokeHWKeyHash(d, now.Add(time.Hour), now)
		}
	}
	if !victim.revocations.IsSubjectDigestRevoked(sentinelDigest, now) {
		t.Fatal("sentinel revocation was evicted under 20,000 live entries")
	}

	// 2. Warm ALL 4 caches for BOTH Alice and Bob.
	for i := 0; i < 2; i++ {
		if _, err := victim.ExchangeSubjectJWT(ctx, aliceJWT, api.TokenTypeJWT, nil, false); err != nil {
			t.Fatalf("ExchangeSubjectJWT(alice, iter=%d): %v", i, err)
		}
		if _, err := victim.ExchangeSubjectJWT(ctx, bobJWT, api.TokenTypeJWT, nil, false); err != nil {
			t.Fatalf("ExchangeSubjectJWT(bob, iter=%d): %v", i, err)
		}
		if _, err := victim.MintBorderJWT(ctx, aliceBiscuit, "cloud.example", egressAudience); err != nil {
			t.Fatalf("MintBorderJWT(alice, iter=%d): %v", i, err)
		}
		if _, err := victim.MintBorderJWT(ctx, bobBiscuit, "cloud.example", egressAudience); err != nil {
			t.Fatalf("MintBorderJWT(bob, iter=%d): %v", i, err)
		}
		if _, _, err := egressSvc.resolveAuthorization(WithCallerBiscuit(ctx, aliceBiscuit)); err != nil {
			t.Fatalf("OIDC resolveAuthorization(alice, iter=%d): %v", i, err)
		}
		if _, _, err := egressSvc.resolveAuthorization(WithCallerBiscuit(ctx, bobBiscuit)); err != nil {
			t.Fatalf("OIDC resolveAuthorization(bob, iter=%d): %v", i, err)
		}
		if _, _, err := awsSvc.resolveAuthorization(WithCallerBiscuit(ctx, aliceBiscuit)); err != nil {
			t.Fatalf("AWS resolveAuthorization(alice, iter=%d): %v", i, err)
		}
		if _, _, err := awsSvc.resolveAuthorization(WithCallerBiscuit(ctx, bobBiscuit)); err != nil {
			t.Fatalf("AWS resolveAuthorization(bob, iter=%d): %v", i, err)
		}
	}
	if exchangeCalls.Load() != 2 || stsCalls.Load() != 4 || cloudSTSCalls.Load() != 2 || awsSTSCalls.Load() != 2 {
		t.Fatalf("expected warm caches (2/4/2/2 calls), got exchange=%d sts=%d cloud=%d aws=%d",
			exchangeCalls.Load(), stsCalls.Load(), cloudSTSCalls.Load(), awsSTSCalls.Load())
	}
	if victim.delegatedBiscuitCache.Len() != 2 || victim.stsTokenCache.Len() != 4 || oidcEx.CacheLen() != 2 || awsEx.CacheLen() != 2 {
		t.Fatalf("expected warm cache counts (2/4/2/2), got del=%d sts=%d oidc=%d aws=%d",
			victim.delegatedBiscuitCache.Len(), victim.stsTokenCache.Len(), oidcEx.CacheLen(), awsEx.CacheLen())
	}

	// 3. Open live MCP streams for BOTH Alice and Bob from the same co-located tenantHost.
	aliceSession, aliceStream := openAuthenticatedMCPClient(t, ctx, tenantHost, victimHost.ID(), aliceBiscuit)
	defer func() { _ = aliceStream.Reset() }()
	bobSession, bobStream := openAuthenticatedMCPClient(t, ctx, tenantHost, victimHost.ID(), bobBiscuit)
	defer func() { _ = bobStream.Reset() }()

	if _, err := aliceSession.ListTools(ctx, nil); err != nil {
		t.Fatalf("pre-revocation alice ListTools: %v", err)
	}
	if _, err := bobSession.ListTools(ctx, nil); err != nil {
		t.Fatalf("pre-revocation bob ListTools: %v", err)
	}

	// 4. Drive live PubSub junk traffic AND saturate victim.rateLimiter for pusherHost.
	floodStop := make(chan struct{})
	var floodCount atomic.Int64
	var deniedCount atomic.Int64
	var pubsubFloodMsgs atomic.Int64
	go func() {
		for i := 0; ; i++ {
			select {
			case <-floodStop:
				return
			default:
				if err := floodTopic.Publish(ctx, []byte(fmt.Sprintf("junk-flood-%d", i))); err == nil {
					pubsubFloodMsgs.Add(1)
				}
			}
		}
	}()
	go func() {
		for {
			select {
			case <-floodStop:
				return
			default:
				if !victim.rateLimiter.Allow(pusherHost.ID().String()) {
					deniedCount.Add(1)
				}
				floodCount.Add(1)
			}
		}
	}()
	floodStart := time.Now()
	floodReadyDeadline := floodStart.Add(5 * time.Second)
	for time.Since(floodStart) < 60*time.Millisecond || deniedCount.Load() < 1000 || pubsubFloodMsgs.Load() < 50 {
		if time.Now().After(floodReadyDeadline) {
			close(floodStop)
			t.Fatalf("flood setup timed out (floodOps=%d, denied=%d, pubsub=%d)", floodCount.Load(), deniedCount.Load(), pubsubFloodMsgs.Load())
		}
		time.Sleep(time.Millisecond)
	}
	if victim.rateLimiter.Allow(pusherHost.ID().String()) {
		close(floodStop)
		t.Fatal("expected victim.rateLimiter to actively deny pusherHost under saturation")
	}
	floodWindow := time.Since(floodStart)
	floodRate := float64(floodCount.Load()) / floodWindow.Seconds()
	defer close(floodStop)

	// 5. Deliver signed SUBJECT_REVOKED for Alice over flood-exempt routerHost /mesh/revocation-push/1.0.0.
	aliceDigest, err := api.SubjectRevocationDigest(issuer, "alice")
	if err != nil {
		t.Fatal(err)
	}
	revEvent := &api.MeshEvent{
		Type:                 api.MeshEvent_SUBJECT_REVOKED,
		QuorumEpoch:          1,
		SeqNo:                1,
		RevocationDigest:     aliceDigest[:],
		RevocationExpireTime: timestamppb.New(time.Now().Add(time.Hour)),
	}
	if err := api.SignMeshEvent(revEvent, 0, cpPriv, time.Now()); err != nil {
		t.Fatal(err)
	}
	revBytes, err := proto.Marshal(revEvent)
	if err != nil {
		t.Fatal(err)
	}

	aliceDone := make(chan error, 1)
	go func() {
		aliceDone <- aliceSession.Wait()
	}()

	start := time.Now()
	pushStream, err := pusherHost.NewStream(ctx, victimHost.ID(), api.RevocationPushProtocolID)
	if err != nil {
		t.Fatalf("open revocation push stream: %v", err)
	}
	if err := msgio.NewVarintWriter(pushStream).WriteMsg(revBytes); err != nil {
		t.Fatalf("write revocation push: %v", err)
	}
	_ = pushStream.Close()

	select {
	case <-aliceDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("Alice's live MCP stream was NOT terminated within 2s under flood (floodOps=%d, denied=%d, pubsubFlood=%d)", floodCount.Load(), deniedCount.Load(), pubsubFloodMsgs.Load())
	}
	elapsed := time.Since(start)
	t.Logf("Targeted revocation teardown elapsed=%v (flood_rate=%.0f/s, denied=%d, pubsub_msgs=%d, store_entries=%d)",
		elapsed, floodRate, deniedCount.Load(), pubsubFloodMsgs.Load(), victim.revocations.ActiveEntryCount(time.Now()))

	// 6. IMMEDIATELY assert synchronous physical cache eviction BEFORE any re-query!
	if got := victim.delegatedBiscuitCache.Len(); got != 1 {
		t.Fatalf("delegatedBiscuitCache.Len() = %d after Alice SUBJECT_REVOKED, want 1 (Alice purged, Bob retained)", got)
	}
	if got := victim.stsTokenCache.Len(); got != 2 {
		t.Fatalf("stsTokenCache.Len() = %d after Alice SUBJECT_REVOKED, want 2 (Alice's 2 purged, Bob's 2 retained)", got)
	}
	if got := oidcEx.CacheLen(); got != 1 {
		t.Fatalf("OIDCFederationExchanger.CacheLen() = %d after Alice SUBJECT_REVOKED, want 1", got)
	}
	if got := awsEx.CacheLen(); got != 1 {
		t.Fatalf("AWSAssumeRoleExchanger.CacheLen() = %d after Alice SUBJECT_REVOKED, want 1", got)
	}

	// 7. Assert Alice is IMMEDIATELY rejected across all 4 layers.
	if _, err := victim.ExchangeSubjectJWT(ctx, aliceJWT, api.TokenTypeJWT, nil, false); err == nil {
		t.Fatal("Alice's /token/exchange succeeded after SUBJECT_REVOKED")
	}
	if _, err := victim.MintBorderJWT(ctx, aliceBiscuit, "cloud.example", egressAudience); err == nil {
		t.Fatal("Alice's /sts/token succeeded after SUBJECT_REVOKED")
	}
	if _, _, err := egressSvc.resolveAuthorization(WithCallerBiscuit(ctx, aliceBiscuit)); err == nil {
		t.Fatal("Alice's OIDC cloud broker succeeded after SUBJECT_REVOKED")
	}
	if _, _, err := awsSvc.resolveAuthorization(WithCallerBiscuit(ctx, aliceBiscuit)); err == nil {
		t.Fatal("Alice's AWS cloud broker succeeded after SUBJECT_REVOKED")
	}

	// 8. Assert co-located Bob has ZERO drops on live MCP stream AND ZERO cache evictions!
	if _, err := bobSession.ListTools(ctx, nil); err != nil {
		t.Fatalf("co-located Bob's live MCP stream suffered unintended drop: %v", err)
	}
	if _, err := victim.ExchangeSubjectJWT(ctx, bobJWT, api.TokenTypeJWT, nil, false); err != nil {
		t.Fatalf("co-located Bob /token/exchange failed: %v", err)
	}
	if _, err := victim.MintBorderJWT(ctx, bobBiscuit, "cloud.example", egressAudience); err != nil {
		t.Fatalf("co-located Bob /sts/token failed: %v", err)
	}
	if _, _, err := egressSvc.resolveAuthorization(WithCallerBiscuit(ctx, bobBiscuit)); err != nil {
		t.Fatalf("co-located Bob OIDC broker failed: %v", err)
	}
	if _, _, err := awsSvc.resolveAuthorization(WithCallerBiscuit(ctx, bobBiscuit)); err != nil {
		t.Fatalf("co-located Bob AWS broker failed: %v", err)
	}
	if exchangeCalls.Load() != 2 || stsCalls.Load() != 4 || cloudSTSCalls.Load() != 2 || awsSTSCalls.Load() != 2 {
		t.Fatalf("co-located Bob suffered unintended cache eviction: exchange=%d sts=%d cloud=%d aws=%d (want 2/4/2/2)",
			exchangeCalls.Load(), stsCalls.Load(), cloudSTSCalls.Load(), awsSTSCalls.Load())
	}
}

func TestRevocationPushTwoStrikeDisconnectAndRotationSafety(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cpPub1, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, cpPriv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	victimHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = victimHost.Close() })
	evilRouter, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = evilRouter.Close() })
	honestRouter, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = honestRouter.Close() })

	victim := &AgentMeshNode{
		Host:                    victimHost,
		trustedKeys:             []TrustedKey{{Key: cpPub1, ReceivedAt: time.Now()}},
		authenticatedRouters:    map[peer.ID]bool{honestRouter.ID(): true},
		controlPlaneSyncTrigger: make(chan struct{}, 1),
	}
	routerGated := &routerHost{meshHost{Host: victimHost, n: victim}}
	routerGated.SetStreamHandler(api.RevocationPushProtocolID, victim.HandleRevocationPush)
	victim.admitPeer(evilRouter.ID(), time.Now().Add(time.Hour), true)
	// honestRouter is ONLY in authenticatedRouters (outbound-attached member path,
	// NOT in authRouters) to verify outbound-router key-rotation safety!
	routerHW := sha256.Sum256([]byte("honest-router-tpm"))
	victim.authPeerTags.Store(honestRouter.ID(), tokenCacheTags{
		PeerIDs:     []string{honestRouter.ID().String()},
		HWKeyHashes: [][sha256.Size]byte{routerHW},
	})

	for _, h := range []host.Host{evilRouter, honestRouter} {
		if err := h.Connect(ctx, peer.AddrInfo{ID: victimHost.ID(), Addrs: victimHost.Addrs()}); err != nil {
			t.Fatal(err)
		}
	}

	// Subtest 1: Outbound-attached router (authenticatedRouters) relaying events
	// signed by newly rotated unknown key K2 is NOT disconnected/blocked, and triggers async /keys sync.
	for i := 1; i <= 3; i++ {
		d, _ := api.SubjectRevocationDigest("https://idp.example", fmt.Sprintf("rot-user-%d", i))
		ev := &api.MeshEvent{
			Type:             api.MeshEvent_SUBJECT_REVOKED,
			QuorumEpoch:      1,
			SeqNo:            uint64(i),
			RevocationDigest: d[:],
		}
		if err := api.SignMeshEvent(ev, 0, cpPriv2, time.Now()); err != nil {
			t.Fatal(err)
		}
		raw, _ := proto.Marshal(ev)
		s, err := honestRouter.NewStream(ctx, victimHost.ID(), api.RevocationPushProtocolID)
		if err != nil {
			t.Fatalf("honest attached router disconnected during K2 rotation (iter %d): %v", i, err)
		}
		_ = msgio.NewVarintWriter(s).WriteMsg(raw)
		_ = s.Close()
		time.Sleep(25 * time.Millisecond)
	}
	if victim.revocationStrikes.StrikeCount(honestRouter.ID().String(), time.Now()) != 0 {
		t.Fatalf("honest attached router received strikes during unknown-key rotation: %d", victim.revocationStrikes.StrikeCount(honestRouter.ID().String(), time.Now()))
	}
	if len(victimHost.Network().ConnsToPeer(honestRouter.ID())) == 0 {
		t.Fatal("honest attached router must remain connected during key rotation")
	}
	select {
	case <-victim.controlPlaneSyncTrigger:
	default:
		t.Fatal("expected unknown signing key from honest attached router to trigger async /keys sync")
	}

	// Subtest 1b: Revoking the attached router's HW key evicts it from authenticatedRouters and closes connection!
	victim.RevokeHWKeyHash(routerHW, time.Now().Add(time.Hour))
	if victim.isAuthenticatedRouter(honestRouter.ID()) {
		t.Fatal("attached router remained authenticated after HW_KEY_REVOKED")
	}
	if len(victimHost.Network().ConnsToPeer(honestRouter.ID())) != 0 {
		t.Fatal("attached router connection was not closed on HW_KEY_REVOKED")
	}

	// Subtest 2: Compromised router sending unsigned legacy MeshEvent MUST strike (not get rotation grace) and disconnect on 2nd strike.
	sendUnsigned := func() {
		s, err := evilRouter.NewStream(ctx, victimHost.ID(), api.RevocationPushProtocolID)
		if err != nil {
			return
		}
		d, _ := api.SubjectRevocationDigest("https://idp.example", "spoofed")
		raw, _ := proto.Marshal(&api.MeshEvent{
			Type:             api.MeshEvent_SUBJECT_REVOKED,
			RevocationDigest: d[:],
			EventTime:        timestamppb.Now(),
		})
		_ = msgio.NewVarintWriter(s).WriteMsg(raw)
		_ = s.Close()
	}

	sendUnsigned()
	waitUntil(t, 2*time.Second, "strike 1 recorded deterministically", func() bool {
		return victim.revocationStrikes.StrikeCount(evilRouter.ID().String(), time.Now()) == 1
	})
	if victim.revocationStrikes.IsBlocked(evilRouter.ID().String(), time.Now()) || len(victimHost.Network().ConnsToPeer(evilRouter.ID())) == 0 {
		t.Fatal("peer should still be connected after 1st strike")
	}
	sendUnsigned()
	waitUntil(t, 3*time.Second, "evil router disconnected on 2nd unsigned revocation strike", func() bool {
		return victim.revocationStrikes.IsBlocked(evilRouter.ID().String(), time.Now()) &&
			len(victimHost.Network().ConnsToPeer(evilRouter.ID())) == 0
	})
}

func TestGossipRevocationBypassesExhaustedRateLimiter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	victimHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = victimHost.Close() })
	pubHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pubHost.Close() })

	rl, err := ratelimit.NewPeerRateLimiterWithRate(64, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	victim := &AgentMeshNode{
		Host:        victimHost,
		trustedKeys: []TrustedKey{{Key: cpPub, ReceivedAt: time.Now()}},
		rateLimiter: rl,
	}
	victim.admitPeer(pubHost.ID(), time.Now().Add(time.Hour), true)

	gated := &meshHost{Host: victimHost, n: victim}
	psVictim, err := pubsub.NewFloodSub(ctx, gated,
		pubsub.WithMessageSignaturePolicy(pubsub.StrictSign),
		pubsub.WithValidateQueueSize(1024),
	)
	if err != nil {
		t.Fatal(err)
	}
	victim.PubSub = psVictim
	if err := psVictim.RegisterTopicValidator(api.GossipEvents, victim.validateMeshEvent); err != nil {
		t.Fatal(err)
	}
	if err := psVictim.RegisterTopicValidator(api.GossipRevocations, victim.validateRevocationEvent); err != nil {
		t.Fatal(err)
	}
	go victim.listenForControlPlaneEvents(ctx)
	go victim.listenForRevocationEvents(ctx)

	psPub, err := pubsub.NewFloodSub(ctx, pubHost, pubsub.WithMessageSignaturePolicy(pubsub.StrictSign))
	if err != nil {
		t.Fatal(err)
	}
	revTopic, err := psPub.Join(api.GossipRevocations)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = revTopic.Close() }()
	if err := pubHost.Connect(ctx, peer.AddrInfo{ID: victimHost.ID(), Addrs: victimHost.Addrs()}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "victim subscribed to /mesh/revocations/v1", func() bool {
		return len(psPub.ListPeers(api.GossipRevocations)) > 0
	})

	for victim.rateLimiter.Allow(pubHost.ID().String()) {
	}

	targetPeer := randomPeerID(t)
	ev := &api.MeshEvent{
		Type:             api.MeshEvent_HW_TIER_DOWNGRADED,
		PeerId:           targetPeer.String(),
		QuorumEpoch:      1,
		SeqNo:            1,
		DowngradedHwTier: api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY,
	}
	if err := api.SignMeshEvent(ev, 0, cpPriv, time.Now()); err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if err := revTopic.Publish(ctx, raw); err != nil {
		t.Fatal(err)
	}

	waitUntil(t, 5*time.Second, "HW_TIER_DOWNGRADED applied despite exhausted rateLimiter", func() bool {
		floor, ok := victim.revocations.PeerTierFloor(targetPeer.String(), time.Now())
		return ok && floor.Rank == 40
	})
}

func TestHWTierDowngradePurgesCachedSTSAndResetsStreams(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	h := newSTSNodeHarness(t)
	var stsCalls atomic.Int32
	cpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sts/token" {
			http.NotFound(w, r)
			return
		}
		stsCalls.Add(1)
		payload, _ := proto.Marshal(&api.STSTokenResponse{
			Jwt:        fmt.Sprintf("sts-jwt-%d", stsCalls.Load()),
			ExpireTime: timestamppb.New(time.Now().Add(5 * time.Minute)),
		})
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(payload)
	}))
	defer cpServer.Close()
	if err := h.node.Store.SaveControlPlaneURL(cpServer.URL); err != nil {
		t.Fatal(err)
	}

	r1, err := h.node.MintBorderJWT(ctx, h.nodeBiscuit, "api.cloud.example", "aud-1")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := h.node.MintBorderJWT(ctx, h.nodeBiscuit, "api.cloud.example", "aud-1")
	if err != nil {
		t.Fatal(err)
	}
	if r1.GetJwt() != r2.GetJwt() || stsCalls.Load() != 1 {
		t.Fatalf("expected warm STS cache hit, got calls=%d", stsCalls.Load())
	}

	var closed atomic.Bool
	unreg := h.node.activeStreams.Register(tokenCacheTags{PeerIDs: []string{h.peerID.String()}}, func() {
		closed.Store(true)
	})
	defer unreg()

	h.node.DowngradePeerTier(h.peerID.String(), api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, time.Now().Add(time.Hour))
	if !closed.Load() {
		t.Fatal("active stream was not terminated synchronously on HW_TIER_DOWNGRADED")
	}

	// Extending the SAME downgrade rank (periodic /revocations sync) must NOT terminate post-downgrade streams!
	var postDowngradeClosed atomic.Bool
	unregPost := h.node.activeStreams.Register(tokenCacheTags{PeerIDs: []string{h.peerID.String()}}, func() {
		postDowngradeClosed.Store(true)
	})
	defer unregPost()
	h.node.DowngradePeerTier(h.peerID.String(), api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, time.Now().Add(24*time.Hour))
	if postDowngradeClosed.Load() {
		t.Fatal("periodic same-rank downgrade expiry refresh must NOT terminate post-downgrade streams")
	}

	r3, err := h.node.MintBorderJWT(ctx, h.nodeBiscuit, "api.cloud.example", "aud-1")
	if err != nil {
		t.Fatal(err)
	}
	if stsCalls.Load() != 2 || strings.EqualFold(r3.GetJwt(), r1.GetJwt()) {
		t.Fatalf("expected post-downgrade cache miss (calls=2, fresh JWT), got calls=%d jwt=%q", stsCalls.Load(), r3.GetJwt())
	}
}

func TestExchangeSubjectJWTAndMintBorderJWTFailClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	h := newSTSNodeHarness(t)
	_, roguePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Mint a Biscuit carrying a revoked hw_key_hash under the node's trusted CP key.
	revokedHW := sha256.Sum256([]byte("compromised-tpm-ek"))
	builder := biscuit.NewBuilder(h.cpPriv)
	if err := builder.AddAuthorityFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactExpiration, IDs: []biscuit.Term{biscuit.Date(time.Now().Add(time.Hour))}}}); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddAuthorityFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactClientPeerID, IDs: []biscuit.Term{biscuit.String(h.peerID.String())}}}); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddAuthorityFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactUser, IDs: []biscuit.Term{biscuit.String("alice")}}}); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddAuthorityFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: api.FactClaim, IDs: []biscuit.Term{biscuit.String("iss"), biscuit.String("https://idp.example")}}}); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddAuthorityFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: "hw_key_hash", IDs: []biscuit.Term{biscuit.Bytes(revokedHW[:])}}}); err != nil {
		t.Fatal(err)
	}
	revokedHWBiscuit, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}
	revokedHWRaw, err := revokedHWBiscuit.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	untrustedBiscuit, err := identity.MintBootstrapBiscuitToken(roguePriv, h.peerID, api.RoleNode, time.Now().Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	var mode atomic.Int32
	cpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var tok []byte
		if mode.Load() == 0 {
			tok = revokedHWRaw
		} else {
			tok = untrustedBiscuit
		}
		payload, _ := proto.Marshal(&api.TokenExchangeResponse{
			BiscuitToken: tok,
			ExpireTime:   timestamppb.New(time.Now().Add(5 * time.Minute)),
		})
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(payload)
	}))
	defer cpServer.Close()
	if err := h.node.Store.SaveControlPlaneURL(cpServer.URL); err != nil {
		t.Fatal(err)
	}

	// Revoke hw_key_hash locally (not derivable from raw JWT!).
	h.node.RevokeHWKeyHash(revokedHW, time.Now().Add(time.Hour))

	// ExchangeSubjectJWT MUST fail closed when returned Biscuit has revoked hw_key_hash (0 cached entries!).
	jwtTok := makeCompactTestJWT(t, "https://idp.example", "alice")
	if _, err := h.node.ExchangeSubjectJWT(ctx, jwtTok, api.TokenTypeJWT, nil, false); err == nil {
		t.Fatal("ExchangeSubjectJWT failed open on revoked hw_key_hash Biscuit")
	}
	if h.node.delegatedBiscuitCache != nil && h.node.delegatedBiscuitCache.Len() != 0 {
		t.Fatalf("delegatedBiscuitCache cached a revoked Biscuit: len=%d", h.node.delegatedBiscuitCache.Len())
	}

	// ExchangeSubjectJWT MUST fail closed on untrusted-key Biscuit!
	mode.Store(1)
	if _, err := h.node.ExchangeSubjectJWT(ctx, makeCompactTestJWT(t, "https://idp.example", "carol"), api.TokenTypeJWT, nil, false); err == nil {
		t.Fatal("ExchangeSubjectJWT failed open on untrusted-signature Biscuit")
	}

	// extractJWTSubjectDigest trims whitespace and accepts padded base64url.
	hdr := base64.URLEncoding.EncodeToString([]byte(`{"alg":"ES256"}`))
	pay := base64.URLEncoding.EncodeToString([]byte(`{"iss":"https://idp.example","sub":"padded-alice"}`))
	d, ok := extractJWTSubjectDigest("  " + hdr + "." + pay + ".sig  ")
	wantD, _ := api.SubjectRevocationDigest("https://idp.example", "padded-alice")
	if !ok || d != wantD {
		t.Fatalf("extractJWTSubjectDigest padded/whitespace = (%x, %v), want (%x, true)", d, ok, wantD)
	}

	// MintBorderJWT and EgressService.resolveAuthorization MUST fail closed when trustedKeys is empty.
	bareStore, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bareStore.Close() })
	if err := bareStore.SaveControlPlaneURL(cpServer.URL); err != nil {
		t.Fatal(err)
	}
	bareNode := &AgentMeshNode{
		config:         h.node.config,
		Store:          bareStore,
		BiscuitTimeout: time.Second,
	}
	bareNode.SetIdentityCache(h.nodeBiscuit)
	if len(bareNode.trustedPublicKeys()) != 0 {
		t.Fatalf("bareNode unexpectedly had %d trusted keys", len(bareNode.trustedPublicKeys()))
	}
	if _, err := bareNode.MintBorderJWT(ctx, h.nodeBiscuit, "cloud.example", "aud-1"); err == nil {
		t.Fatal("MintBorderJWT failed open when trustedPublicKeys is empty")
	}
	egressSvc, err := newEgressServiceForNode(bareNode, &api.EgressDestination{
		Name:      "cloud.example",
		TargetUrl: cpServer.URL,
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := egressSvc.resolveAuthorization(WithCallerBiscuit(ctx, h.nodeBiscuit)); err == nil {
		t.Fatal("EgressService.resolveAuthorization failed open when trustedPublicKeys is empty")
	}
}

func TestInFlightSTSRPCTOCTOUDowngradeRefusesCaching(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	h := newSTSNodeHarness(t)
	inFlight := make(chan struct{})
	release := make(chan struct{})
	cpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sts/token":
			close(inFlight)
			<-release
			payload, _ := proto.Marshal(&api.STSTokenResponse{
				Jwt:        "stale-pre-downgrade-jwt",
				ExpireTime: timestamppb.New(time.Now().Add(5 * time.Minute)),
			})
			w.Header().Set("Content-Type", "application/x-protobuf")
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer cpServer.Close()
	if err := h.node.Store.SaveControlPlaneURL(cpServer.URL); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := h.node.MintBorderJWT(ctx, h.nodeBiscuit, "cloud.example", "aud-1")
		errCh <- err
	}()
	<-inFlight
	// Downgrade lands WHILE /sts/token RPC is in flight!
	time.Sleep(2 * time.Millisecond)
	h.node.DowngradePeerTier(h.peerID.String(), api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY, time.Now().Add(time.Hour))
	close(release)

	if err := <-errCh; err == nil {
		t.Fatal("in-flight MintBorderJWT succeeded despite concurrent HW_TIER_DOWNGRADED")
	}
	if h.node.stsTokenCache != nil && h.node.stsTokenCache.Len() != 0 {
		t.Fatalf("in-flight downgraded STS token poisoned cache: len=%d", h.node.stsTokenCache.Len())
	}
}

func TestPeerLabelGatePurgedOnRevocationAndInspectedEgressRejectsBeforeCallout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	h := newSTSNodeHarness(t)
	h.node.peerLabelGate = newIndexedTokenCache[struct{}](16)

	providerPeer := randomPeerID(t)
	providerBiscuit, err := identity.MintBootstrapBiscuitToken(h.cpPriv, providerPeer, api.RoleNode, time.Now().Add(time.Hour), nil, map[string]string{"region": "us"})
	if err != nil {
		t.Fatal(err)
	}
	// Pre-populate unified indexed peerLabelGate via checkProviderWithTags + BanPeer purge check.
	tags, err := h.node.checkProviderWithTags(providerBiscuit, providerPeer, map[string]string{"region": "us"}, "")
	if err != nil {
		t.Fatalf("checkProviderWithTags: %v", err)
	}
	gateKey := labelGateKey(providerPeer, map[string]string{"region": "us"}, nil) + "=svc="
	if !h.node.peerLabelGate.AddIfNotRevoked(gateKey, struct{}{}, time.Now().Add(time.Hour), tags, time.Now(), nil) {
		t.Fatal("failed to insert provider into peerLabelGate")
	}

	// BanPeer must synchronously purge peerLabelGate!
	h.node.BanPeer(providerPeer, time.Now())
	if h.node.peerLabelGate.Len() != 0 {
		t.Fatalf("peerLabelGate entry survived BanPeer: len=%d", h.node.peerLabelGate.Len())
	}
	if err := h.node.VerifyProvider(ctx, providerPeer, map[string]string{"region": "us"}, ""); err == nil {
		t.Fatal("VerifyProvider succeeded for banned peer")
	}

	// AgentMeshNode.HandleAuthHandshake MUST reject revoked subject/Biscuit/HW key fail-closed.
	serverHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverHost.Close() })
	clientHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientHost.Close() })
	if err := clientHost.Connect(ctx, peer.AddrInfo{ID: serverHost.ID(), Addrs: serverHost.Addrs()}); err != nil {
		t.Fatal(err)
	}
	authNode := &AgentMeshNode{
		Host:           serverHost,
		trustedKeys:    []TrustedKey{{Key: h.cpPub, ReceivedAt: time.Now()}},
		BiscuitTimeout: 2 * time.Second,
	}
	serverHost.SetStreamHandler(api.AuthProtocolID, authNode.HandleAuthHandshake)
	revokedPeerBiscuit, err := identity.MintDelegatedBiscuitToken(
		h.cpPriv,
		jwt.MapClaims{"iss": "https://idp.example", "sub": "revoked-peer-sub"},
		clientHost.ID(),
		time.Now().Add(time.Hour),
		[]string{"developer"},
		nil,
		nil,
		false,
	)
	if err != nil {
		t.Fatal(err)
	}
	subDig, _ := api.SubjectRevocationDigest("https://idp.example", "revoked-peer-sub")
	authNode.RevokeSubjectDigest(subDig, time.Now().Add(time.Hour))
	hs, err := clientHost.NewStream(ctx, serverHost.ID(), api.AuthProtocolID)
	if err != nil {
		t.Fatal(err)
	}
	hsFrame, _ := proto.Marshal(&api.AuthFrame{Biscuit: revokedPeerBiscuit})
	_ = msgio.NewVarintWriter(hs).WriteMsg(hsFrame)
	_, readErr := msgio.NewVarintReaderSize(hs, 64*1024).ReadMsg()
	_ = hs.Close()
	if readErr == nil {
		t.Fatal("HandleAuthHandshake accepted a peer presenting a revoked subject Biscuit")
	}
	if authNode.isAdmitted(clientHost.ID()) {
		t.Fatal("revoked-subject peer was admitted by HandleAuthHandshake")
	}

	// serveInspectedEgress MUST reject a revoked caller BEFORE invoking Model Armor!
	var inspectorCalls atomic.Int32
	maServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inspectorCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer maServer.Close()

	aliceBiscuit, err := identity.MintDelegatedBiscuitToken(
		h.cpPriv,
		jwt.MapClaims{"iss": "https://idp.example", "sub": "alice"},
		h.peerID,
		time.Now().Add(time.Hour),
		[]string{"developer"},
		nil,
		nil,
		false,
	)
	if err != nil {
		t.Fatal(err)
	}
	aliceDigest, _ := api.SubjectRevocationDigest("https://idp.example", "alice")
	h.node.RevokeSubjectDigest(aliceDigest, time.Now().Add(time.Hour))

	egressSvc, err := newEgressServiceForNode(h.node, &api.EgressDestination{
		Name:      "inspected.example",
		TargetUrl: maServer.URL,
		Inspection: &api.Inspection{
			Inspectors: []*api.Inspector{{
				Kind: &api.Inspector_ModelArmor{
					ModelArmor: &api.ModelArmor{
						Template: "projects/p/locations/us-central1/templates/t",
					},
				},
			}},
		},
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	egressSvc.modelArmorBaseURL = maServer.URL
	if err := egressSvc.Init(ctx); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat", strings.NewReader(`{"prompt":"hi"}`))
	req = req.WithContext(WithCallerBiscuit(req.Context(), aliceBiscuit))
	egressSvc.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("revoked caller inspected egress status = %d, want 403", rec.Code)
	}
	if inspectorCalls.Load() != 0 {
		t.Fatalf("Model Armor inspector was called %d times for a revoked caller, want 0", inspectorCalls.Load())
	}
}

func TestNonMCPStreamingIngressTargetedTeardown(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	const issuer = "https://idp.example"
	cpPub, cpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverHost.Close() })
	clientHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientHost.Close() })
	if err := clientHost.Connect(ctx, peer.AddrInfo{ID: serverHost.ID(), Addrs: serverHost.Addrs()}); err != nil {
		t.Fatal(err)
	}

	policyRoles := []*api.PolicyRole{{
		Name:            "developer",
		AllowedServices: []string{"inference://stream-svc"},
		AllowedTargets:  []string{"*"},
	}}
	aliceBiscuit, err := identity.MintDelegatedBiscuitToken(cpPriv, jwt.MapClaims{"iss": issuer, "sub": "alice"}, clientHost.ID(), time.Now().Add(time.Hour), []string{"developer"}, policyRoles, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	bobBiscuit, err := identity.MintDelegatedBiscuitToken(cpPriv, jwt.MapClaims{"iss": issuer, "sub": "bob"}, clientHost.ID(), time.Now().Add(time.Hour), []string{"developer"}, policyRoles, nil, false)
	if err != nil {
		t.Fatal(err)
	}

	serverBiscuit, err := identity.MintBootstrapBiscuitToken(cpPriv, serverHost.ID(), api.RoleNode, time.Now().Add(time.Hour), policyRoles, nil)
	if err != nil {
		t.Fatal(err)
	}
	serverNode := &AgentMeshNode{
		Host:           serverHost,
		trustedKeys:    []TrustedKey{{Key: cpPub, ReceivedAt: time.Now()}},
		BiscuitTimeout: 2 * time.Second,
	}
	serverNode.SetIdentityCache(serverBiscuit)
	serverNode.services = NewServiceRegistry(nil, time.Second)

	aliceStarted := make(chan struct{})
	bobStarted := make(chan struct{})
	aliceCanceled := make(chan struct{})
	bobCanceled := make(chan struct{})
	streamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		if r.URL.Path == "/alice" {
			close(aliceStarted)
			<-r.Context().Done()
			close(aliceCanceled)
			return
		}
		close(bobStarted)
		<-r.Context().Done()
		close(bobCanceled)
	})
	serverNode.services.insertService(&fakeHTTPService{
		info:    &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_INFERENCE, Name: "stream-svc"},
		handler: streamHandler,
	})
	if err := serverNode.StartIngressServer(ctx); err != nil {
		t.Fatal(err)
	}

	libp2pClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return gostream.Dial(dctx, clientHost, serverHost.ID(), "/libp2p-http")
			},
		},
	}

	streamErrCh := make(chan error, 4)
	openStream := func(path string, biscuitBytes []byte) context.CancelFunc {
		rctx, rcancel := context.WithCancel(ctx)
		go func() {
			req, _ := http.NewRequestWithContext(rctx, http.MethodGet, "http://mesh/inference/stream-svc"+path, nil)
			req.Header.Set(api.HeaderMeshBiscuit, base64.StdEncoding.EncodeToString(biscuitBytes))
			resp, err := libp2pClient.Do(req)
			if err != nil {
				streamErrCh <- fmt.Errorf("%s dial/do: %w", path, err)
				return
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
				streamErrCh <- fmt.Errorf("%s status=%d body=%q", path, resp.StatusCode, string(body))
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
		}()
		return rcancel
	}

	cancelAlice := openStream("/alice", aliceBiscuit)
	defer cancelAlice()
	cancelBob := openStream("/bob", bobBiscuit)
	defer cancelBob()

	for _, waitCh := range []chan struct{}{aliceStarted, bobStarted} {
		select {
		case <-waitCh:
		case err := <-streamErrCh:
			t.Fatalf("stream request failed before handler started: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for streaming handler to start")
		}
	}

	aliceDigest, _ := api.SubjectRevocationDigest(issuer, "alice")
	serverNode.RevokeSubjectDigest(aliceDigest, time.Now().Add(time.Hour))

	select {
	case <-aliceCanceled:
	case <-time.After(time.Second):
		t.Fatal("Alice's live /libp2p-http streaming request was NOT terminated within 1s on SUBJECT_REVOKED")
	}
	select {
	case <-bobCanceled:
		t.Fatal("co-located Bob's live /libp2p-http streaming request was unexpectedly canceled")
	case <-time.After(80 * time.Millisecond):
	}

	// handleLocalEgress MUST also register and cancel streaming HTTP egress requests on SUBJECT_REVOKED.
	localStarted := make(chan struct{})
	localCanceled := make(chan struct{})
	egressRoles := []*api.PolicyRole{{
		Name:            "developer",
		AllowedServices: []string{"egress://local-stream.example"},
		AllowedTargets:  []string{"*"},
	}}
	carolBiscuit, err := identity.MintDelegatedBiscuitToken(cpPriv, jwt.MapClaims{"iss": issuer, "sub": "carol"}, serverHost.ID(), time.Now().Add(time.Hour), []string{"developer"}, egressRoles, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	serverNode.services.insertService(&fakeHTTPService{
		info: &api.ServiceInfo{Type: api.ServiceType_SERVICE_TYPE_EGRESS, Name: "local-stream.example"},
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(localStarted)
			<-r.Context().Done()
			close(localCanceled)
		}),
	})
	go func() {
		req := httptest.NewRequest(http.MethodGet, "/egress/local-stream.example/stream", nil)
		req = req.WithContext(WithCallerBiscuit(ctx, carolBiscuit))
		handleLocalEgress(serverNode, httptest.NewRecorder(), req)
	}()
	<-localStarted
	carolDigest, _ := api.SubjectRevocationDigest(issuer, "carol")
	serverNode.RevokeSubjectDigest(carolDigest, time.Now().Add(time.Hour))
	select {
	case <-localCanceled:
	case <-time.After(time.Second):
		t.Fatal("handleLocalEgress live streaming request was NOT canceled within 1s on SUBJECT_REVOKED")
	}
}

type fakeHTTPService struct {
	info    *api.ServiceInfo
	handler http.Handler
}

func (f *fakeHTTPService) Info() *api.ServiceInfo { return f.info }
func (f *fakeHTTPService) Init(context.Context) error {
	return nil
}
func (f *fakeHTTPService) Handler() http.Handler { return f.handler }
func (f *fakeHTTPService) Teardown() error       { return nil }
