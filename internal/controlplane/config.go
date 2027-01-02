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

package controlplane

import (
	"fmt"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/tlsconfig"
)

// Options holds configuration for the control plane.
type Options struct {
	ListenAddr     string
	TLSCertPath    string
	TLSKeyPath     string
	DriverName     string
	DataSourceName string
	OIDCIssuer     string
	// WorkloadIssuer is a comma-separated list of OIDC issuers (subset of or
	// addition to OIDCIssuer) that issue machine/workload tokens rather than
	// human user tokens. Tokens from a workload issuer are accepted at
	// /register, /refresh, and /token/exchange, and refused at /user/* and
	// /oauth/authorize.
	WorkloadIssuer      string
	OIDCClientID        string // OAuth client id advertised via /info; defaults to the first allowed audience
	AllowedAudiences    []string
	LeaseDuration       time.Duration
	KeyRotationInterval time.Duration
	KeyGracePeriod      time.Duration
	// SigningKeyPath names a PEM file with the control plane's private
	// signing keys (PKCS#8 or SEC 1): Ed25519 for Biscuits, P-256 for the
	// ES256 JWTs. For each kind the first key signs and later keys only
	// verify. When set, the operator owns rotation: the control plane
	// installs these keys through its normal rotation path at start-up and
	// never rotates on its own.
	SigningKeyPath string
	// DHTReplication and DHTReprovideInterval are the mesh's directory
	// parameters, published on /info for every member and router
	// (api.DirectoryParameters); 0 is the api default of each.
	DHTReplication        int
	DHTReprovideInterval  time.Duration
	DHTQuorumW            uint32
	DHTQuorumR            uint32
	DHTMaxPerHWFamily     uint32
	DHTMaxPerOperator     uint32
	DHTMinDomains         uint32
	PartitionMaxHorizon   time.Duration
	PartitionMinStratum0  uint32
	PartitionMinDomains   uint32
	QuorumEpoch           uint64
	KademliaEpochSalt     []byte
	InsecureSkipTLSVerify bool
	BiscuitTimeout        time.Duration
	BiscuitTTL            time.Duration // Lifespan minted into every issued Biscuit's expiration() fact; defaults to api.BiscuitTokenTTL
	OIDCSessionTTL        time.Duration // How long an OIDC enrollment stays refreshable before the identity must re-authenticate interactively; defaults to api.OIDCSessionTTL
	WorkloadSessionTTL    time.Duration // Session TTL for enrollments from a WorkloadIssuer; defaults to DefaultWorkloadSessionTTL (48h)
	// NodeRetention is how long an enrolled node's row is kept after its
	// session expired, or, for a bootstrap enrollment, after its last
	// refresh, before being deleted; unset is DefaultNodeRetention, and
	// Validate refuses a negative value. Every pod restart without a
	// persistent data dir enrolls a fresh identity, so without a bound the
	// nodes table only ever grows.
	NodeRetention time.Duration
	// EphemeralNodeRetention is NodeRetention for a member an ephemeral
	// bootstrap token enrolled; unset is DefaultEphemeralNodeRetention.
	EphemeralNodeRetention time.Duration
	AdminToken             string // Optional: administrative bearer token for protecting policy and enrollment queue REST APIs
	AutoApproveEnrollment  bool   // If true, valid bootstrap token enrollment requests are immediately approved without administrative manual gate
	// STSIssuerURL is the public issuer URL advertised in
	// /.well-known/openid-configuration and minted as the "iss" claim in
	// outbound /sts/token JWTs. If empty, derived from the incoming HTTP request.
	STSIssuerURL string
	// DelegatedBiscuitTTL bounds the lifespan of Delegated Session Biscuits
	// minted by POST /token/exchange and OAuth 2.1 flows (defaults to 1h).
	DelegatedBiscuitTTL time.Duration
	// STSTokenTTL is the default lifespan of short-lived ES256 border JWTs
	// minted by POST /sts/token (defaults to 5m, capped at 15m).
	STSTokenTTL time.Duration
	// OIDCSigner signs outbound border JWTs and serves /jwks. If nil, a
	// LocalES256Signer is initialized automatically.
	OIDCSigner OIDCSigner
	// STSRateLimit is the per-node request rate limit (requests/second) for
	// /token/exchange and /sts/token (defaults to STSRateLimitDefault).
	STSRateLimit float64
	// STSRateBurst is the per-node burst size for /token/exchange and
	// /sts/token (defaults to STSRateBurstDefault).
	STSRateBurst int
	// OAuthAllowedRedirectOrigins optionally lists non-loopback https://
	// origins (scheme + host[:port], e.g. "https://app.example.com") allowed
	// as redirect_uri targets on /oauth/authorize. When empty, only loopback
	// http:// and https:// redirect URIs are accepted.
	OAuthAllowedRedirectOrigins []string
	// FIPS enables strict FIPS 140-3 TLS and peer key-type enforcement for this
	// control plane. Also activated automatically when fipsmode.Active() is true.
	FIPS bool
	// HardwareAttestation holds the trusted X.509 roots for verifying
	// HardwareEvidence at enrollment, refresh, and /token/exchange.
	HardwareAttestation HardwareAttestationConfig
	// RootSigner selects the control-plane signing custody model (local-dev
	// SQL default when nil, external KMS/HSM, or BFT threshold ROAST+FROST).
	RootSigner RootSigner
	// GenesisManifest supplies the immutable root-of-trust and FIDO2 admin
	// quorum bundle for BFT threshold (and optional quorum-gated) meshes.
	GenesisManifest *GenesisManifest
	// RequireBFTThreshold forces strict BFT threshold signing invariants,
	// refusing AdminToken, SigningKeyPath, SQL-stored keys, and non-BFT signers.
	RequireBFTThreshold bool
}

const (
	// STSRateLimitDefault sizes per-node STS throughput for workload JWT
	// rotation and egress border JWT minting.
	STSRateLimitDefault = 100
	// STSRateBurstDefault sizes per-node STS burst capacity.
	STSRateBurstDefault = 200
	// DefaultWorkloadSessionTTL is the default session TTL for workload OIDC
	// issuers (48h, twice BiscuitTokenTTL so a single missed refresh does not
	// sever the node).
	DefaultWorkloadSessionTTL = 48 * time.Hour
)

// Default sets default values for control plane options.
func (o *Options) Default() {
	if o.ListenAddr == "" {
		o.ListenAddr = "0.0.0.0:8080"
	}
	if o.DriverName == "" {
		o.DriverName = "sqlite"
		o.DataSourceName = "control-plane.db"
	}
	if o.LeaseDuration <= 0 {
		o.LeaseDuration = 15 * time.Minute
	}
	if o.KeyRotationInterval <= 0 {
		o.KeyRotationInterval = 24 * time.Hour
	}
	if o.KeyGracePeriod <= 0 {
		o.KeyGracePeriod = 1 * time.Hour
	}
	if o.DHTReplication == 0 {
		o.DHTReplication = api.DefaultDHTReplication
	}
	if o.DHTReprovideInterval == 0 {
		o.DHTReprovideInterval = api.DefaultReprovideInterval
	}
	if o.BiscuitTTL <= 0 {
		o.BiscuitTTL = api.BiscuitTokenTTL
	}
	if o.OIDCSessionTTL <= 0 {
		o.OIDCSessionTTL = api.OIDCSessionTTL
	}
	if o.WorkloadSessionTTL <= 0 {
		o.WorkloadSessionTTL = DefaultWorkloadSessionTTL
	}
	if o.NodeRetention == 0 {
		o.NodeRetention = DefaultNodeRetention
	}
	if o.EphemeralNodeRetention == 0 {
		o.EphemeralNodeRetention = DefaultEphemeralNodeRetention
	}
	if o.DelegatedBiscuitTTL <= 0 {
		o.DelegatedBiscuitTTL = 1 * time.Hour
	}
	if o.STSTokenTTL <= 0 {
		o.STSTokenTTL = 5 * time.Minute
	}
	if o.STSRateLimit <= 0 {
		o.STSRateLimit = STSRateLimitDefault
	}
	if o.STSRateBurst <= 0 {
		o.STSRateBurst = STSRateBurstDefault
	}
}

// Validate ensures options are valid.
func (o *Options) Validate() error {
	if o.DriverName == "" {
		return fmt.Errorf("DriverName must be specified")
	}
	if o.DataSourceName == "" {
		return fmt.Errorf("DataSourceName must be specified")
	}
	if err := tlsconfig.ValidatePair(o.TLSCertPath, o.TLSKeyPath); err != nil {
		return err
	}
	if err := api.ValidateDirectorySettings(api.DirectorySettings{
		Replication:          o.DHTReplication,
		Reprovide:            o.DHTReprovideInterval,
		RecordTTL:            api.RecordTTL(o.DHTReprovideInterval),
		QuorumW:              o.DHTQuorumW,
		QuorumR:              o.DHTQuorumR,
		MaxPerHWFamily:       o.DHTMaxPerHWFamily,
		MaxPerOperator:       o.DHTMaxPerOperator,
		MinDomains:           o.DHTMinDomains,
		MaxPartitionHorizon:  o.PartitionMaxHorizon,
		MinPartitionStratum0: o.PartitionMinStratum0,
		MinPartitionDomains:  o.PartitionMinDomains,
	}); err != nil {
		return err
	}
	if o.QuorumEpoch > api.MaxRootKeyEpoch {
		return fmt.Errorf("QuorumEpoch (%d) exceeds 16-bit root key epoch limit (%d)", o.QuorumEpoch, api.MaxRootKeyEpoch)
	}
	if len(o.KademliaEpochSalt) != 0 && len(o.KademliaEpochSalt) != api.KademliaEpochSaltBytes {
		return fmt.Errorf("KademliaEpochSalt must be %d bytes when set, got %d", api.KademliaEpochSaltBytes, len(o.KademliaEpochSalt))
	}
	if o.NodeRetention <= 0 {
		return fmt.Errorf("NodeRetention must be positive, got %s: node records are never kept forever", o.NodeRetention)
	}
	if o.EphemeralNodeRetention <= 0 {
		return fmt.Errorf("EphemeralNodeRetention must be positive, got %s", o.EphemeralNodeRetention)
	}
	for _, origin := range o.OAuthAllowedRedirectOrigins {
		if _, err := normalizeHTTPSOrigin(origin); err != nil {
			return fmt.Errorf("invalid OAuthAllowedRedirectOrigins entry: %w", err)
		}
	}
	if fipsmode.BuildStrict() {
		if err := fipsmode.Validate(true); err != nil {
			return err
		}
	}
	if (o.FIPS || fipsmode.Active()) && o.InsecureSkipTLSVerify {
		return fmt.Errorf("FIPS 140-3 mode forbids InsecureSkipTLSVerify")
	}
	if o.RootSigner != nil && api.IsNilInterfaceOrValue(o.RootSigner) {
		return fmt.Errorf("RootSigner holds a typed nil implementation")
	}
	if o.OIDCSigner != nil && api.IsNilInterfaceOrValue(o.OIDCSigner) {
		return fmt.Errorf("OIDCSigner holds a typed nil implementation")
	}
	requireBFT := o.RequireBFTThreshold ||
		(o.GenesisManifest != nil && o.GenesisManifest.RequireBFTThreshold) ||
		(o.RootSigner != nil && o.RootSigner.Mode() == ModeBFTThreshold)
	if (o.FIPS || fipsmode.Active()) && requireBFT {
		return fmt.Errorf("FIPS 140-3 mode forbids software FROST(Ed25519) BFT threshold signing (custom curve math outside the validated FIPS module); use external KMS/HSM or local-dev signing")
	}
	if (o.FIPS || fipsmode.Active()) && (o.PartitionMaxHorizon > 0 || o.PartitionMinStratum0 > 0 || o.PartitionMinDomains > 0) {
		return fmt.Errorf("FIPS 140-3 mode forbids RFC 9381 ECVRF-P256 partition contingency mode (custom curve math outside the validated FIPS module)")
	}
	if o.GenesisManifest != nil {
		if requireBFT && !o.GenesisManifest.RequireBFTThreshold {
			return fmt.Errorf("GenesisManifest.RequireBFTThreshold must be true in BFT threshold mode")
		}
		if err := o.GenesisManifest.Validate(); err != nil {
			return err
		}
	}
	if requireBFT {
		if o.GenesisManifest == nil {
			return fmt.Errorf("BFT threshold mode requires a non-nil GenesisManifest")
		}
		if o.AdminToken != "" {
			return fmt.Errorf("AdminToken is forbidden in BFT threshold mode (use GenesisManifest WebAuthn admin quorum)")
		}
		if o.SigningKeyPath != "" {
			return fmt.Errorf("SigningKeyPath is forbidden in BFT threshold mode (private keys must never reside on local disk or SQL)")
		}
		if o.RootSigner == nil || o.RootSigner.Mode() != ModeBFTThreshold {
			return fmt.Errorf("BFT threshold mode requires a ModeBFTThreshold RootSigner")
		}
	}
	if o.RootSigner != nil && o.RootSigner.Mode() != ModeLocalDev {
		if o.SigningKeyPath != "" {
			return fmt.Errorf("SigningKeyPath cannot be combined with external/BFT RootSigner mode %d", o.RootSigner.Mode())
		}
		effectiveOIDC := o.OIDCSigner
		if effectiveOIDC == nil {
			effectiveOIDC = o.RootSigner.OIDCSigner()
		}
		if api.IsNilInterfaceOrValue(effectiveOIDC) {
			return fmt.Errorf("RootSigner mode %d requires a non-SQL OIDCSigner", o.RootSigner.Mode())
		}
		if _, ok := effectiveOIDC.(*LocalES256Signer); ok {
			return fmt.Errorf("RootSigner mode %d forbids software LocalES256Signer", o.RootSigner.Mode())
		}
	}
	return nil
}
