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
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	cpclient "github.com/google/agentmesh/internal/controlplane/client"
	"github.com/google/agentmesh/internal/identity"
	golog "github.com/ipfs/go-log/v2"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var logger = golog.Logger("agentmesh-node")

// expireUnix is the unix seconds of a control plane's expire_time for the
// store; an unset one is 0, an already-expired credential, so the node
// refreshes at once instead of trusting a token of unknown lifetime.
func expireUnix(t *timestamppb.Timestamp) int64 {
	if t == nil {
		return 0
	}
	return t.AsTime().Unix()
}

// LoadOrGenerateKey retrieves the persistent libp2p private key from s or
// generates and saves a new Ed25519 identity without terminating the process
// on error.
func LoadOrGenerateKey(s *Store) (crypto.PrivKey, error) {
	kb, err := s.LoadKey()
	if err != nil {
		return nil, fmt.Errorf("load key: %w", err)
	}
	if len(kb) > 0 {
		priv, unmarshalErr := crypto.UnmarshalPrivateKey(kb)
		if unmarshalErr != nil {
			return nil, fmt.Errorf("corrupt key in store: %w", unmarshalErr)
		}
		return priv, nil
	}
	logger.Info("[Store] Generating new Peer Identity...")
	priv, _, genErr := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if genErr != nil {
		return nil, fmt.Errorf("generate key: %w", genErr)
	}
	raw, marshalErr := crypto.MarshalPrivateKey(priv)
	if marshalErr != nil {
		return nil, fmt.Errorf("marshal private key: %w", marshalErr)
	}
	if saveErr := s.SaveKey(raw); saveErr != nil {
		return nil, fmt.Errorf("save key: %w", saveErr)
	}
	return priv, nil
}

// GetOrGenerateKey retrieves a persistent private key or creates one if it's the first run
func GetOrGenerateKey(s *Store) crypto.PrivKey {
	priv, err := LoadOrGenerateKey(s)
	if err != nil {
		logger.Fatalf("Failed to load or generate key: %v", err)
	}
	return priv
}

func (n *AgentMeshNode) Enroll(ctx context.Context, controlPlaneURL string, jwt string) error {
	// If this node already holds a trust root, enforce trustedOnly so a live
	// renewal fallback cannot swap the trust root and router list via a rogue
	// /register responder (R3-S08-01).
	return n.enroll(ctx, controlPlaneURL, jwt, len(n.getTrustedPublicKeys()) > 0)
}

// EnrollWithRecovery performs an explicit operator-authorized enrollment (e.g.
// `agentmesh-node join` after being offline past a signing-key grace period),
// allowing adoption of a new control-plane trust root verified with the
// caller-supplied credential.
func (n *AgentMeshNode) EnrollWithRecovery(ctx context.Context, controlPlaneURL string, jwt string) error {
	return n.enroll(ctx, controlPlaneURL, jwt, false)
}

func (n *AgentMeshNode) enroll(ctx context.Context, controlPlaneURL string, jwt string, trustedOnly bool) error {
	peerID, err := n.localPeerID()
	if err != nil {
		return err
	}
	enrollResp, err := n.enrollHTTPWithOpts(ctx, controlPlaneURL, jwt, peerID, n.config.PrivKey, trustedOnly)
	if err != nil {
		return err
	}
	if n.Store != nil {
		if saveErr := n.Store.SaveControlPlaneURL(controlPlaneURL); saveErr != nil {
			logger.Warnw("Failed to save control plane URL", "peer_id", peerID.String(), "error", saveErr)
		}
	}
	if n.Host == nil {
		return nil
	}

	// Routers already holding a session are shown the new credential;
	// connectToRouters skips them, as their sessions are live.
	n.readmitRouters(ctx)
	if len(enrollResp.RouterAddresses) == 0 && n.IsConnected() {
		return nil
	}
	return n.connectToRouters(ctx, controlPlaneURL, enrollResp.RouterAddresses)
}

// EnrollBootstrapCredential obtains and persists a member credential via
// POST /enroll (polling /enroll/status if pending) without attaching to routers.
func (n *AgentMeshNode) EnrollBootstrapCredential(ctx context.Context, controlPlaneURL, bootstrapToken string, trustedOnly bool) (*api.BootstrapEnrollResponse, error) {
	if n.config.PrivKey == nil && n.Store != nil {
		priv, err := LoadOrGenerateKey(n.Store)
		if err != nil {
			return nil, err
		}
		n.config.PrivKey = priv
	}
	resp, err := n.enrollBootstrapCredential(ctx, controlPlaneURL, bootstrapToken, trustedOnly)
	if err != nil {
		return nil, err
	}
	if n.Store != nil {
		if err := n.Store.SaveControlPlaneURL(controlPlaneURL); err != nil {
			return nil, fmt.Errorf("save control plane URL: %w", err)
		}
	}
	if n.Host != nil {
		n.readmitRouters(ctx)
	}
	return resp, nil
}

// adoptEnrolledKeys widens the trust set from the single key an enrollment
// response carries to every key the control plane currently signs with.
// The router handshake that follows verifies the router's own biscuit, and
// right after a rotation that is still signed by the retiring key; with only
// the newest key loaded the node would refuse every router. Best effort: a
// control plane too old to serve /keys still enrolls with one key.
func (n *AgentMeshNode) adoptEnrolledKeys(ctx context.Context, controlPlaneURL string, newest []byte) {
	if len(n.getTrustedTier0Keys()) == 0 && len(newest) == ed25519.PublicKeySize {
		n.addTrustedKey(ed25519.PublicKey(newest))
	}
	if err := n.syncTrustedKeys(ctx, controlPlaneURL); err != nil {
		logger.Warnw("Could not fetch the control plane's full key set after enrollment (continuing with the enrollment key only)", "error", err)
	}
	n.recordIdentityKeySet()
}

// enrollHTTP performs the HTTP half of enrollment for an explicit peer
// identity, so it can run before the libp2p host exists (startup recovery).
// privKey signs the proof-of-possession challenge; peerID must be its own.
func (n *AgentMeshNode) enrollHTTP(ctx context.Context, controlPlaneURL, jwt string, peerID peer.ID, privKey crypto.PrivKey) (*api.EnrollResponse, error) {
	return n.enrollHTTPWithOpts(ctx, controlPlaneURL, jwt, peerID, privKey, false)
}

func (n *AgentMeshNode) enrollHTTPWithOpts(ctx context.Context, controlPlaneURL, jwt string, peerID peer.ID, privKey crypto.PrivKey, trustedOnly bool) (*api.EnrollResponse, error) {
	pubBytes, err := crypto.MarshalPublicKey(privKey.GetPublic())
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %w", err)
	}

	if !strings.HasPrefix(controlPlaneURL, "http://") && !strings.HasPrefix(controlPlaneURL, "https://") {
		return nil, fmt.Errorf("control plane address must be an HTTP or HTTPS URL for enrollment: %s", controlPlaneURL)
	}
	url := strings.TrimSuffix(controlPlaneURL, "/") + "/register"
	logger.Infow("Enrolling via HTTP", "peer_id", peerID.String(), "url", url)

	client := n.cpHTTPClient(30 * time.Second)
	resp, err := cpclient.DoWithChallengeRetry(ctx, client, time.Now, cpclient.DefaultEnrollBackoff, func(ts int64) (*http.Request, error) {
		sig, err := privKey.Sign(api.RegisterChallenge(peerID.String(), ts))
		if err != nil {
			return nil, fmt.Errorf("failed to sign registration challenge: %w", err)
		}
		req := &api.EnrollRequest{
			Jwt:                jwt,
			PeerId:             peerID.String(),
			PublicKey:          pubBytes,
			RequestedRole:      n.config.RequiredRole,
			Labels:             n.labels(),
			ChallengeUnixMs:    ts,
			ChallengeSignature: sig,
		}
		data, err := proto.Marshal(req)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal enroll request: %v", err)
		}
		httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("failed to create HTTP request: %v", err)
		}
		httpReq.Header.Set("Content-Type", "application/x-protobuf")
		return httpReq, nil
	})
	if err != nil {
		return nil, fmt.Errorf("HTTP request failed: %v", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			logger.Errorw("Failed to close response body", "error", err)
		}
	}()

	enrollResp, err := n.processEnrollResponseWithOpts(ctx, controlPlaneURL, resp, peerID, trustedOnly)
	if err != nil {
		return nil, err
	}
	n.adoptEnrolledKeys(ctx, controlPlaneURL, enrollResp.ControlPlanePublicKey)
	return enrollResp, nil
}

// ReEnrollWithRefreshToken re-enrolls over HTTP with a JWT from the stored
// refresh token, keeping the PeerID. Must not touch n.Host: startup recovery
// runs it before the host exists. When the node already trusts a control-plane
// key, trustedOnly is enforced so live renewal cannot replace the trust root.
func (n *AgentMeshNode) ReEnrollWithRefreshToken(ctx context.Context) error {
	return n.reEnrollWithRefreshToken(ctx, len(n.getTrustedPublicKeys()) > 0)
}

func (n *AgentMeshNode) reEnrollWithRefreshToken(ctx context.Context, trustedOnly bool) error {
	controlPlaneURL, err := n.Store.LoadControlPlaneURL()
	if err != nil || controlPlaneURL == "" {
		return fmt.Errorf("no control plane URL in store")
	}
	jwt, err := n.renewWithRefreshToken(ctx, "")
	if err != nil {
		return err
	}
	privKey, err := LoadOrGenerateKey(n.Store)
	if err != nil {
		return err
	}
	peerID, err := peer.IDFromPublicKey(privKey.GetPublic())
	if err != nil {
		return fmt.Errorf("failed to derive peer ID from stored key: %w", err)
	}
	_, err = n.enrollHTTPWithOpts(ctx, controlPlaneURL, jwt, peerID, privKey, trustedOnly)
	return err
}

func isValidControlPlaneKeyBytes(pub []byte, allowP256 bool) bool {
	if len(pub) == ed25519.PublicKeySize {
		return true
	}
	if allowP256 && len(pub) == 33 {
		_, err := api.ParseSigningPublicKey("secp256r1", pub)
		return err == nil
	}
	return false
}

func (n *AgentMeshNode) processEnrollResponse(resp *http.Response) (*api.EnrollResponse, error) {
	peerID, _ := n.localPeerID()
	return n.processEnrollResponseWithOpts(context.Background(), "", resp, peerID, false)
}

func (n *AgentMeshNode) processEnrollResponseForPeer(ctx context.Context, controlPlaneURL string, resp *http.Response, peerID peer.ID) (*api.EnrollResponse, error) {
	return n.processEnrollResponseWithOpts(ctx, controlPlaneURL, resp, peerID, false)
}

func (n *AgentMeshNode) processEnrollResponseWithOpts(ctx context.Context, controlPlaneURL string, resp *http.Response, peerID peer.ID, trustedOnly bool) (*api.EnrollResponse, error) {
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxControlPlaneBodyBytes))
		return nil, fmt.Errorf("enrollment failed with status %s: %s", resp.Status, string(body))
	}

	respData, err := cpclient.ReadBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("enrollment response: %w", err)
	}

	var enrollResp api.EnrollResponse
	if err := proto.Unmarshal(respData, &enrollResp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %v", err)
	}

	if enrollResp.ErrorMessage != "" {
		return nil, fmt.Errorf("enrollment failed: %s", enrollResp.ErrorMessage)
	}
	if len(enrollResp.BiscuitToken) == 0 {
		return nil, fmt.Errorf("received empty biscuit token")
	}

	// In external KMS/HSM or BFT threshold, sync /keys v2 before verifying so Tier-1 intermediate certs
	// are loaded before checking a Tier-1-signed enrollment biscuit.
	if controlPlaneURL != "" && len(n.getTrustedTier0Keys()) > 0 && len(n.cloneIntermediateCerts()) == 0 {
		_ = n.syncTrustedKeys(ctx, controlPlaneURL)
	}
	opts := n.scopedVerifyOptions(time.Now())
	if !isValidControlPlaneKeyBytes(enrollResp.ControlPlanePublicKey, len(opts.TrustedTier0) > 0) {
		return nil, fmt.Errorf("received invalid control plane public key size: %d bytes", len(enrollResp.ControlPlanePublicKey))
	}
	if peerID == "" {
		var pidErr error
		peerID, pidErr = n.localPeerID()
		if pidErr != nil {
			return nil, fmt.Errorf("cannot verify enrolled biscuit peer binding: %w", pidErr)
		}
	}

	if len(opts.TrustedTier0) > 0 {
		b, key, _, _, err := identity.VerifyBiscuitWithScope(enrollResp.BiscuitToken, peerID, n.BiscuitTimeout, opts)
		if err != nil {
			return nil, fmt.Errorf("enrolled biscuit token failed scoped verification: %w", err)
		}
		if n.config.RequiredRole != "" {
			if err := identity.RequireRoleWithKey(b, key, n.config.RequiredRole, n.BiscuitTimeout); err != nil {
				return nil, fmt.Errorf("enrolled biscuit token lacks required role %q: %w", n.config.RequiredRole, err)
			}
		}
	} else if trustedOnly {
		// Allow a legitimate signing key rotation chained from an already
		// trusted key via signed /keys before rejecting an unknown key.
		if !n.isTrustedKey(enrollResp.ControlPlanePublicKey) && controlPlaneURL != "" {
			_ = n.syncTrustedKeys(ctx, controlPlaneURL)
		}
		if !n.isTrustedKey(enrollResp.ControlPlanePublicKey) {
			return nil, fmt.Errorf("re-enrollment answer names a control plane key this node does not trust (%s); refusing to replace the trust root", keyFingerprintHex(enrollResp.ControlPlanePublicKey))
		}
		_, verifyingKey, err := identity.VerifyBiscuitAndGetKey(enrollResp.BiscuitToken, peerID, n.getTrustedPublicKeys(), n.BiscuitTimeout)
		if err != nil {
			return nil, fmt.Errorf("re-enrollment credential does not verify under a trusted control plane key: %w", err)
		}
		if n.config.RequiredRole != "" {
			if err := identity.VerifyBiscuitRole(enrollResp.BiscuitToken, verifyingKey, n.config.RequiredRole, n.BiscuitTimeout); err != nil {
				return nil, fmt.Errorf("enrolled biscuit token lacks required role %q: %w", n.config.RequiredRole, err)
			}
		}
	} else {
		existingKeys := n.getTrustedPublicKeys()
		if len(existingKeys) > 0 && !n.isTrustedKey(enrollResp.ControlPlanePublicKey) {
			oldFPs := make([]string, 0, len(existingKeys))
			for _, k := range existingKeys {
				oldFPs = append(oldFPs, keyFingerprintHex(k))
			}
			logger.Warnw("[AuthN] Enrollment recovery adopting new control-plane trust root",
				"old_keys", oldFPs,
				"new_key", keyFingerprintHex(enrollResp.ControlPlanePublicKey),
			)
		}
		respKey := ed25519.PublicKey(enrollResp.ControlPlanePublicKey)
		if _, _, err := identity.VerifyBiscuitAndGetKey(enrollResp.BiscuitToken, peerID, []ed25519.PublicKey{respKey}, n.BiscuitTimeout); err != nil {
			return nil, fmt.Errorf("enrolled biscuit token failed peer-binding or expiry verification: %w", err)
		}
		if n.config.RequiredRole != "" {
			if err := identity.VerifyBiscuitRole(enrollResp.BiscuitToken, respKey, n.config.RequiredRole, n.BiscuitTimeout); err != nil {
				return nil, fmt.Errorf("enrolled biscuit token lacks required role %q: %w", n.config.RequiredRole, err)
			}
		}
	}

	if err := n.saveIdentityIfUnfrozen(enrollResp.BiscuitToken, expireUnix(enrollResp.ExpireTime)); err != nil {
		return nil, err
	}
	if err := n.Store.SaveMeshConfig(enrollResp.ControlPlanePublicKey, enrollResp.RouterAddresses); err != nil {
		return nil, fmt.Errorf("failed to save mesh config: %v", err)
	}

	return &enrollResp, nil
}

func (n *AgentMeshNode) connectToRouters(ctx context.Context, controlPlaneURL string, addrs []string) error {
	if len(addrs) == 0 {
		return fmt.Errorf("failed to connect and authenticate after HTTP enrollment: control plane returned no router addresses")
	}
	if err := n.joinRouters(ctx, controlPlaneURL, addrs); err != nil {
		return fmt.Errorf("failed to connect and authenticate with any router after HTTP enrollment: %w", err)
	}
	logger.Info("Successfully enrolled via HTTP and stored identity and mesh config.")
	return nil
}

// joinRouters is the handshake that follows an enrollment: the node attaches
// through the same admission as at Start, so the routers are chosen and
// retried the same way. The enrollment answer lists addresses alone, so the
// catalog is read from /info first, where the routers carry the labels a
// selector matches; the answer is the fallback when /info cannot be read.
func (n *AgentMeshNode) joinRouters(ctx context.Context, controlPlaneURL string, addrs []string) error {
	var cands []routerCandidate
	if info, err := n.fetchControlPlaneInfo(ctx, controlPlaneURL); err == nil {
		cands = candidatesFromInfo(ctx, info)
	} else {
		logger.Debugw("Routers not read from /info after enrollment, using the enrollment answer", "error", err)
	}
	if len(cands) == 0 {
		cands = candidatesFromAddrs(ctx, parseMultiaddrs(addrs))
	}
	if len(cands) == 0 {
		return fmt.Errorf("no router peer behind %v", addrs)
	}
	n.setRouterCatalog(cands)
	_, err := n.admitByRouters(ctx)
	return err
}

// EnrollBootstrap enrolls the node with the control plane using a pre-shared bootstrap token.
// If the enrollment status is PENDING, it polls the status endpoint until approved or rejected.
func (n *AgentMeshNode) EnrollBootstrap(ctx context.Context, controlPlaneURL string, bootstrapToken string) error {
	enrollResp, err := n.enrollBootstrapCredential(ctx, controlPlaneURL, bootstrapToken, false)
	if err != nil {
		return err
	}

	// Connect and Auth to router after enrollment to join the mesh
	if len(enrollResp.RouterAddresses) == 0 {
		return fmt.Errorf("failed to connect and authenticate after bootstrap enrollment: control plane returned no router addresses")
	}
	if err := n.joinRouters(ctx, controlPlaneURL, enrollResp.RouterAddresses); err != nil {
		return fmt.Errorf("failed to connect/auth with router after bootstrap enrollment: %w", err)
	}

	logger.Info("Successfully enrolled via Bootstrap token and joined mesh.")
	return nil
}

// enrollBootstrapCredential is the HTTP half of EnrollBootstrap: it obtains
// a credential with the bootstrap token and persists it with the mesh
// configuration, without attaching to routers. With trustedOnly, for a node
// that already has a trust root and only needs the control plane to know it
// again (the control plane lost its store), the answer must verify under a
// key the node already trusts; without it, first enrollment, the key in
// the answer is trusted on first use.
func (n *AgentMeshNode) enrollBootstrapCredential(ctx context.Context, controlPlaneURL string, bootstrapToken string, trustedOnly bool) (*api.BootstrapEnrollResponse, error) {
	// The identity is the node key; the host, when there is one, carries
	// the same key.
	if n.config.PrivKey == nil {
		return nil, errors.New("node has no private key")
	}
	pubKey := n.config.PrivKey.GetPublic()
	peerID, err := peer.IDFromPublicKey(pubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to derive peer ID: %w", err)
	}
	pubBytes, err := crypto.MarshalPublicKey(pubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %w", err)
	}

	if !strings.HasPrefix(controlPlaneURL, "http://") && !strings.HasPrefix(controlPlaneURL, "https://") {
		return nil, fmt.Errorf("control plane address must be an HTTP or HTTPS URL for enrollment: %s", controlPlaneURL)
	}
	enrollURL := controlPlaneURL + "/enroll"
	logger.Infow("Enrolling via bootstrap token", "peer_id", peerID.String(), "url", enrollURL)

	client := n.cpHTTPClient(30 * time.Second)
	resp, err := cpclient.DoWithChallengeRetry(ctx, client, time.Now, cpclient.DefaultEnrollBackoff, func(enrollTS int64) (*http.Request, error) {
		enrollSig, err := n.config.PrivKey.Sign(api.EnrollChallenge(peerID.String(), enrollTS))
		if err != nil {
			return nil, fmt.Errorf("failed to sign enrollment challenge: %w", err)
		}
		req := &api.BootstrapEnrollRequest{
			BootstrapToken:     bootstrapToken,
			PeerId:             peerID.String(),
			PublicKey:          pubBytes,
			RequestedRole:      n.config.RequiredRole,
			Labels:             n.labels(),
			ChallengeUnixMs:    enrollTS,
			ChallengeSignature: enrollSig,
		}
		data, err := proto.Marshal(req)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal bootstrap enroll request: %w", err)
		}
		httpReq, err := http.NewRequestWithContext(ctx, "POST", enrollURL, bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("failed to create HTTP request: %w", err)
		}
		httpReq.Header.Set("Content-Type", "application/x-protobuf")
		return httpReq, nil
	})
	if err != nil {
		return nil, fmt.Errorf("HTTP request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxControlPlaneBodyBytes))
		return nil, fmt.Errorf("enrollment failed with status %s: %s", resp.Status, string(body))
	}

	respData, err := cpclient.ReadBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("bootstrap enrollment response: %w", err)
	}

	enrollResp := &api.BootstrapEnrollResponse{}
	if err := proto.Unmarshal(respData, enrollResp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	if enrollResp.ErrorMessage != "" {
		return nil, fmt.Errorf("enrollment failed: %s", enrollResp.ErrorMessage)
	}

	if enrollResp.Status == api.EnrollmentStatus_ENROLLMENT_STATUS_PENDING {
		logger.Infow("Enrollment is pending approval. Polling status...", "peer_id", peerID.String())

		u, err := url.Parse(controlPlaneURL)
		if err != nil {
			return nil, fmt.Errorf("invalid control plane URL: %w", err)
		}
		u = u.JoinPath("enroll", "status")
		q := u.Query()
		q.Set("peer_id", peerID.String())
		u.RawQuery = q.Encode()
		statusURL := u.String()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()

	pollLoop:
		for {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-ticker.C:
				// Prove possession of the enrollment key on every poll; the
				// control plane returns the biscuit only to the enrollee.
				hResp, err := cpclient.DoWithChallenge(client, time.Now, func(ts int64) (*http.Request, error) {
					hReq, err := http.NewRequestWithContext(ctx, http.MethodGet, statusURL, nil)
					if err != nil {
						return nil, fmt.Errorf("failed to create status request: %w", err)
					}
					if err := cpclient.SetChallengeHeaders(hReq, n.config.PrivKey, api.EnrollStatusChallenge(peerID.String(), ts), ts); err != nil {
						return nil, fmt.Errorf("failed to sign enrollment status challenge: %w", err)
					}
					return hReq, nil
				})
				if err != nil {
					logger.Warnw("Failed to check enrollment status", "peer_id", peerID.String(), "error", err)
					continue
				}

				if hResp.StatusCode != http.StatusOK {
					body, _ := io.ReadAll(io.LimitReader(hResp.Body, maxControlPlaneBodyBytes))
					_ = hResp.Body.Close()
					logger.Warnw("Enrollment status check returned an error status", "peer_id", peerID.String(), "status", hResp.Status, "body", string(body))
					continue
				}

				hRespData, err := cpclient.ReadBody(hResp.Body)
				_ = hResp.Body.Close()
				if err != nil {
					logger.Warnw("Enrollment status response not read", "peer_id", peerID.String(), "error", err)
					continue
				}

				statusResp := &api.BootstrapEnrollResponse{}
				if err := proto.Unmarshal(hRespData, statusResp); err != nil {
					logger.Warnw("Failed to unmarshal enrollment status response", "peer_id", peerID.String(), "error", err)
					continue
				}

				if statusResp.ErrorMessage != "" {
					return nil, fmt.Errorf("enrollment failed: %s", statusResp.ErrorMessage)
				}

				if statusResp.Status == api.EnrollmentStatus_ENROLLMENT_STATUS_APPROVED {
					enrollResp = statusResp
					break pollLoop
				} else if statusResp.Status == api.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED {
					return nil, fmt.Errorf("enrollment was rejected by administrator")
				}
			}
		}
	}

	if len(enrollResp.BiscuitToken) == 0 {
		return nil, fmt.Errorf("received empty biscuit token from enrollment response")
	}

	if len(n.getTrustedTier0Keys()) > 0 && len(n.cloneIntermediateCerts()) == 0 {
		_ = n.syncTrustedKeys(ctx, controlPlaneURL)
	}
	opts := n.scopedVerifyOptions(time.Now())
	if !isValidControlPlaneKeyBytes(enrollResp.ControlPlanePublicKey, len(opts.TrustedTier0) > 0) {
		return nil, fmt.Errorf("received invalid control plane public key size: %d bytes", len(enrollResp.ControlPlanePublicKey))
	}

	if trustedOnly {
		// This node already has a trust root. Whoever answered may name any
		// key in the response; only a credential that verifies under a key
		// this node trusts, for this node, with the required role, replaces
		// the one it holds, and a response naming another key is refused:
		// a party able to answer the control plane URL would otherwise
		// swap the trust root and the router list with a single 401.
		if !n.isTrustedKey(enrollResp.ControlPlanePublicKey) {
			return nil, fmt.Errorf("re-enrollment answer names a control plane key this node does not trust (%s); refusing to replace the trust root", keyFingerprintHex(enrollResp.ControlPlanePublicKey))
		}
		if err := n.verifyOwnBiscuit(enrollResp.BiscuitToken); err != nil {
			return nil, fmt.Errorf("re-enrollment credential does not verify under a trusted control plane key: %w", err)
		}
	} else if len(opts.TrustedTier0) > 0 {
		b, key, _, _, err := identity.VerifyBiscuitWithScope(enrollResp.BiscuitToken, peerID, n.BiscuitTimeout, opts)
		if err != nil {
			return nil, fmt.Errorf("enrolled biscuit token failed scoped verification: %w", err)
		}
		if n.config.RequiredRole != "" {
			if err := identity.RequireRoleWithKey(b, key, n.config.RequiredRole, n.BiscuitTimeout); err != nil {
				return nil, fmt.Errorf("enrolled biscuit token lacks required role %q: %w", n.config.RequiredRole, err)
			}
		}
	} else if err := identity.VerifyBiscuitRole(enrollResp.BiscuitToken, ed25519.PublicKey(enrollResp.ControlPlanePublicKey), n.config.RequiredRole, n.BiscuitTimeout); err != nil {
		return nil, fmt.Errorf("enrolled biscuit token lacks required role %q: %w", n.config.RequiredRole, err)
	}

	if err := n.saveIdentityIfUnfrozen(enrollResp.BiscuitToken, expireUnix(enrollResp.ExpireTime)); err != nil {
		return nil, err
	}

	if err := n.Store.SaveMeshConfig(enrollResp.ControlPlanePublicKey, enrollResp.RouterAddresses); err != nil {
		return nil, fmt.Errorf("failed to save mesh config: %v", err)
	}

	n.adoptEnrolledKeys(ctx, controlPlaneURL, enrollResp.ControlPlanePublicKey)
	return enrollResp, nil
}

// isTrustedKey reports whether pub is one of the control plane keys this
// node trusts now (supporting both local-dev Ed25519 keys and external KMS/HSM or BFT threshold Tier-0
// Ed25519/P-256 root keys). When Tier-0 keys are pinned, legacy trustedKeys
// are never consulted.
func (n *AgentMeshNode) isTrustedKey(pub []byte) bool {
	if tier0 := n.getTrustedTier0Keys(); len(tier0) > 0 {
		var parsed stdcrypto.PublicKey
		switch len(pub) {
		case ed25519.PublicKeySize:
			parsed = ed25519.PublicKey(pub)
		case 33:
			p, err := api.ParseSigningPublicKey("secp256r1", pub)
			if err != nil {
				return false
			}
			parsed = p
		default:
			return false
		}
		for _, k := range tier0 {
			if eq, ok := k.(interface {
				Equal(stdcrypto.PublicKey) bool
			}); ok && eq.Equal(parsed) {
				return true
			}
		}
		return false
	}
	if len(pub) == ed25519.PublicKeySize {
		for _, k := range n.getTrustedPublicKeys() {
			if k.Equal(ed25519.PublicKey(pub)) {
				return true
			}
		}
	}
	return false
}

// keyFingerprintHex identifies a public key in a message the way the
// control plane and routers do in theirs.
func keyFingerprintHex(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}
