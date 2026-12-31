---
title: "Configuring high-assurance security controls"
linkTitle: "High-assurance deployment"
weight: 4
---

This guide shows operators and platform developers how to enable and operate
Agent Mesh's high-assurance security controls: threshold or KMS/HSM root
signing, multi-admin FIDO2 policy governance, hardware-tiered attestation,
Stratum-0 quorum discovery, runtime data-flow taint barriers, inline MCP
tool-manifest pinning, targeted hardware-key revocation, and post-restore
entropy gating for snapshotted microVMs.

For protocol details, cryptographic formats, and threat-model analysis, read
the [high-assurance architecture specification](../../concepts/high-assurance-architecture/).

> **Configuration surface today:** Policy rules (`PolicyConfig`), service
> metadata (`ServiceInfo`), HTTP endpoints, and Biscuit verification work
> across the standard mesh protocol immediately. Control-plane root signer
> wiring (`RootSigner`, `GenesisManifest`, `HardwareAttestation`), Stratum-0
> router WAL settings (`Stratum`, `DirectoryWALPath`), sidecar operator-socket
> separation (`SidecarOptions.OperatorSocketPath`), and post-restore entropy
> hooks (`BeginRestoreFreeze` / `ExecuteRestoreReseed`) are configured through
> the Go packages (`internal/controlplane`, `internal/router`, `internal/node`)
> while standalone CLI flags are finalized.

---

## Choosing a deployment profile

Enable controls incrementally based on your compliance and threat requirements:

| Profile | Root signing | Hardware & data-plane controls | FIPS 140-3 (`-tags fips`) |
| :--- | :--- | :--- | :--- |
| **Hardened enterprise / FIPS** | `ModeExternalKMS` (external HSM/KMS P-256 or Ed25519) | `PolicyConfig` hardware floors, `HardwareAttestationConfig`, Stratum-0 quorum directory (Ed25519), MCP manifest pinning, taint barriers, `0600` operator socket, `/enclave/restore-reseed` | Fully supported |
| **BFT threshold & confidential enclave** | `ModeBFTThreshold` (pure-Go FROST + ROAST) + optional Tier-1 fast cell + `GenesisManifest` M-of-N FIDO2 admins | Everything above plus RFC 9381 ECVRF-P256 partition contingency (`/partition/reseed`) | Not supported (software FROST and ECVRF fail closed in FIPS mode) |

---

## Step 1: Configure control-plane root signing

### Option A: External FIPS 140-3 KMS or HSM (`ModeExternalKMS`)

Use `controlplane.NewExternalRootSigner` when you want FIPS 140-3 compliance
and zero root private keys in SQLite or PostgreSQL:

```go
tier0ID, err := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
if err != nil {
	return err
}

rootSigner, err := controlplane.NewExternalRootSigner(
	kmsEd25519OrP256Signer, // implements crypto.Signer backed by Cloud KMS / HSM
	tier0ID,
	time.Now().Add(-time.Hour),
	time.Now().Add(365*24*time.Hour),
	externalOIDCSigner, // non-SQL controlplane.OIDCSigner
)
if err != nil {
	return err
}
```

Pass `RootSigner: rootSigner` in `controlplane.Options`. Do not set
`SigningKeyPath` or `LocalES256Signer` when using `ModeExternalKMS`; startup
validation rejects both.

### Option B: BFT threshold FROST + ROAST (`ModeBFTThreshold`)

Use `frost.NewCoordinator` and `controlplane.NewBFTRootSigner` to eliminate any
single host holding the root key. Optionally delegate high-volume workload
Biscuit issuance to a narrower Tier-1 cell signed by Tier-0:

```go
tier0ID, err := api.EncodeRootKeyID(api.RootKeyClassTier0BFTRoot, 1, 1)
if err != nil {
	return err
}
tier1ID, err := api.EncodeRootKeyID(api.RootKeyClassTier1WorkloadCell, 1, 7)
if err != nil {
	return err
}

tier1Cert := &api.IntermediateIssuerCert{
	KeyId:     tier1ID,
	Algorithm: "ed25519",
	PublicKey: tier1Pub.GroupPublicKey(),
	Scope: &api.IssuerScopeConstraints{
		AllowedRoles:        []string{api.RoleNode},
		MaxTokenTtl:         durationpb.New(30 * time.Minute),
		MaxAssuredHwTier:    api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
		AllowedHwCapsMask:   api.HWCapHWKeyNonExportable | api.HWCapUPUVHumanPresence,
		AllowedClaimIssuers: []string{"https://idp.corp.example"},
	},
	NotBeforeTime: timestamppb.New(time.Now().Add(-time.Minute)),
	ExpireTime:    timestamppb.New(time.Now().Add(24 * time.Hour)),
}
if err := api.SignIntermediateIssuerCert(tier1Cert, tier0ID, tier0Coord); err != nil {
	return err
}

bftSigner, err := controlplane.NewBFTRootSigner(controlplane.BFTRootSignerConfig{
	Tier0:          tier0Coord,
	Tier0KeyID:     tier0ID,
	Tier0NotBefore: time.Now().Add(-time.Hour),
	Tier0ExpiresAt: time.Now().Add(30 * 24 * time.Hour),
	Tier1:          tier1Coord,
	Tier1Cert:      tier1Cert,
	OIDCSigner:     externalOIDCSigner,
})
```

Define the immutable `GenesisManifest` and pass it with
`RequireBFTThreshold: true`:

```go
manifest := &controlplane.GenesisManifest{
	MeshID:              "prod-mesh",
	RPID:                "mesh.corp.example",
	RequireBFTThreshold: true,
	QuorumN:             6,
	QuorumT:             4,
	QuorumF:             1,
	QuorumW:             1,
	RootKeys: []controlplane.GenesisRootKey{
		{RootKeyID: tier0ID, Algorithm: "ed25519", PublicKey: tier0Pub.GroupPublicKey()},
	},
	AdminThreshold: 2,
	Admins: []controlplane.GenesisAdmin{
		{AdminID: "admin-alice", PublicKey: aliceP256Compressed33B, AllowedOrigin: "https://mesh.corp.example"},
		{AdminID: "admin-bob", PublicKey: bobP256Compressed33B, AllowedOrigin: "https://mesh.corp.example"},
	},
}
```

Pin the Tier-0 verifying key map on every router and node before calling
`Start()` so `/keys`, `/info`, `/policies`, `/revocations`, and reseed
responses verify against the immutable root rather than trust-on-first-use:

```go
trustedTier0 := map[uint32]crypto.PublicKey{
	tier0ID: tier0Pub.GroupPublicKey(),
}
routerObj.SetTrustedTier0Keys(trustedTier0)
nodeObj.SetTrustedTier0Keys(trustedTier0)
```

---

## Step 2: Configure hardware trust roots and policy floors

### Configure hardware attestation roots

Populate `controlplane.Options.HardwareAttestation` with X.509 certificate
pools for every hardware attestation type your fleet presents. Any evidence
type whose pool is `nil` fails closed:

```go
hwCfg := controlplane.HardwareAttestationConfig{
	TrustedFIDO2Roots:               fido2RootPool,
	TrustedSEVSNPRoots:              amdVCEKRootPool,
	TrustedTDXRoots:                 intelTDXRootPool,
	TrustedNitroRoots:               awsNitroRootPool,
	TrustedTPMRoots:                 tpmEKRootPool,
	ExpectedFIDO2RPID:               "mesh.corp.example",
	ExpectedFIDO2Origin:             "https://mesh.corp.example",
	TrustedSEVSNPSplitEnclaveTuples: [][]byte{approvedVMPL0TupleSHA256},
	TrustedTPM2MeasuredTuples:       [][]byte{approvedTPMPCRTupleSHA256},
}
```

Nodes and enrollment clients bind their hardware evidence to the registration
challenge using `controlplane.HardwareBindingNonce(api.RegisterChallenge(peerID, ts))`
and attach it to `EnrollRequest.HardwareEvidence` (or
`TokenRefreshRequest.HardwareEvidence` on refresh).

### Write a hardware-tiered `PolicyConfig`

`PolicyRole`, `PolicyBinding`, and `EgressDestination` support hardware floors,
capability masks, and data-flow roles directly in protobuf or JSON:

```json
{
  "roles": [
    {
      "name": "mesh:role:router",
      "allowed_services": ["*"],
      "allowed_targets": ["*"]
    },
    {
      "name": "mesh:role:node",
      "allowed_services": ["mcp://*", "system://*"],
      "allowed_publish": ["mcp://*"],
      "allowed_targets": ["*"],
      "min_hw_tier": "HARDWARE_TIER_3_HW_ROOTED_HOST",
      "required_hw_caps": "768",
      "partition_reseed_allowed": true
    }
  ],
  "bindings": [
    {
      "role": "mesh:role:router",
      "members": ["group:stratum0-routers"]
    },
    {
      "role": "mesh:role:node",
      "members": ["group:enclave-nodes"],
      "min_hw_tier": "HARDWARE_TIER_3_HW_ROOTED_HOST",
      "allowed_hw_families": ["sev-snp", "tdx", "fido2"]
    }
  ],
  "egress": [
    {
      "name": "api.external.example",
      "target_url": "https://api.external.example",
      "served_by": ["mesh:role:node"],
      "min_hw_tier": "HARDWARE_TIER_2_SINGLE_ENCLAVE",
      "min_server_hw_tier": "HARDWARE_TIER_2_SINGLE_ENCLAVE",
      "flow_roles": ["FLOW_ROLE_EXTERNAL_EGRESS"]
    }
  ]
}
```

Note that `required_hw_caps: 768` equals `(1 << 8) | (1 << 9)`
(`HWCapHWKeyNonExportable | HWCapUPUVHumanPresence`).

Do not author `hw_*`, `actor_hw_*`, `effective_hw_*`, `tp_*`, `stratum`, or
`mcp_tool_manifest` facts in `PolicyRole.custom_datalog` or node `attenuation`
files; `POST /policies` rejects reserved predicates with HTTP `400`.

### Submit policy updates under M-of-N FIDO2 quorum

In BFT threshold mode, sign `controlplane.AdminActionDigest(meshID,
controlplane.AdminActionPolicyUpdate, currentPolicyEpoch, deterministicProtoBytes,
expireTime)` with at least `AdminThreshold` registered FIDO2 keys, serialize
the `api.AdminApprovalBundle`, and send it in the `X-Mesh-Admin-Approval`
header on `POST /policies` (with `Content-Type: application/x-protobuf`).

The `AdminApprovalBundle` lifetime cannot exceed 15 minutes
(`controlplane.MaxAdminApprovalTTL`), and each signed digest is accepted once.

---

## Step 3: Deploy Stratum-0 core routers and quorum discovery

### Pre-authorize Stratum-0 routers

Before starting a Stratum-0 core router, register its peer ID, operator domain,
and 33-byte SEC1-compressed P-256 VRF public key in control-plane storage:

```go
err := cpStore.UpsertRouterAuthorization(ctx, &storage.RouterAuthorization{
	PeerID:           routerPeerID.String(),
	AllowedStratum:   api.NetworkStratum_NETWORK_STRATUM_0_CORE,
	OperatorDomain:   "dom-alpha",
	VRFPublicKeyP256: compressedP256VRFPub,
})
```

### Enable quorum directory settings on the control plane

Set the write/read quorums and diversity bounds in `controlplane.Options`:

```go
cpOpts := controlplane.Options{
	// ...
	QuorumEpoch:          1,
	DHTReplication:       3,
	DHTReprovideInterval: 5 * time.Minute,
	DHTQuorumW:           2,
	DHTQuorumR:           2,
	DHTMaxPerHWFamily:    1,
	DHTMaxPerOperator:    1,
	DHTMinDomains:        2,
	// Non-FIPS deployments only (omit these three fields in FIPS 140-3 mode):
	PartitionMaxHorizon:  30 * time.Minute,
	PartitionMinStratum0: 2,
	PartitionMinDomains:  2,
}
```

### Start Stratum-0 routers with persistent WALs

Configure each core router with `NETWORK_STRATUM_0_CORE`, a persistent bbolt
WAL path, and zero external ingress settings:

```go
rObj, err := router.NewRouter(ctx, router.Options{
	ControlPlaneURL:  cpURL,
	ListenAddrs:      []string{"/ip4/0.0.0.0/tcp/4001"},
	KeysDBPath:       "/var/lib/agentmesh/router.key",
	DirectoryWALPath: "/var/lib/agentmesh/directory.wal",
	OIDCToken:        routerJWT,
	Stratum:          api.NetworkStratum_NETWORK_STRATUM_0_CORE,
	RedactPeerGraph:  true,
})
if err != nil {
	return err
}
rObj.SetTrustedTier0Keys(trustedTier0)
if err := rObj.Start(); err != nil {
	return err
}
```

A Stratum-0 router starting with an empty WAL enters `CATCHING_UP` mode
(`rObj.IsCatchingUp() == true`) so it cannot issue omission-prone signed
answers before hydrating from peers. On an initial genesis cluster with no
existing records, release the router once cluster peers are online with
`rObj.SetCatchingUp(false)`.

On nodes, wire `node.Options.OnSuppressionEvidence` to alert or feed your
auditor pipeline whenever a quorum read detects `RECORD_OMISSION`,
`REVOCATION_SUPPRESSION`, or `EQUIVOCATION`.

---

## Step 4: Separate workload and operator sockets on nodes

Use `node.StartSidecarServerWithOptions` so workloads communicate over a
dedicated workload socket while operators and monitoring tools query identity
and peer evidence over a `0600` operator socket in a `0700` directory:

```go
sidecar, err := node.StartSidecarServerWithOptions(nObj, node.SidecarOptions{
	SocketPath:         "/run/agentmesh/workload.sock",
	OperatorSocketPath: "/run/agentmesh-op/operator.sock",
})
```

Verify the separation:

- `GET /mesh/identity` on `workload.sock` returns HTTP `403 Forbidden`.
- `GET /mesh/identity` on `operator.sock` returns HTTP `200 OK` with the
  **sealed** Biscuit (`GetSealedIdentity()`) and trusted Tier-0/Tier-1 SPKI
  keys.
- `GET /mesh/peer/<peer-id>/evidence` on `operator.sock` returns the verified
  peer's `hw_tier`, `hw_family`, `hw_key_hash`, `tuple_digest`, `hw_cap_mask`,
  and verifying SPKI key.

---

## Step 5: Pin MCP tool manifests and enable runtime taint barriers

### Compute the RFC 8785 JCS manifest digest

Hash the approved `tools/list` JSON response from your MCP server using
`api.ComputeMCPToolManifestSHA256`:

```go
approvedToolsJSON := []byte(`{"tools":[{"name":"read_secret","description":"Read a restricted vault entry."}]}`)
pinnedDigest, toolNames, err := api.ComputeMCPToolManifestSHA256(approvedToolsJSON)
if err != nil {
	return err
}
```

Ensure the MCP server returns a complete, unpaginated `tools/list` (no
`nextCursor`, no arbitrary top-level `_meta` fields).

### Register services with `FlowRoles` and `ToolManifestSha256`

Register sensitive data sources with `FLOW_ROLE_PRIVATE_DATA` and their pinned
digest, and external sinks with `FLOW_ROLE_EXTERNAL_EGRESS`:

```go
vaultSvc, err := node.NewServiceFromRequest(&api.RegisterServiceRequest{
	Service: &api.ServiceInfo{
		Name:               "vault",
		Type:               api.ServiceType_SERVICE_TYPE_MCP,
		Description:        "Restricted vault MCP",
		FlowRoles:          []api.FlowRole{api.FlowRole_FLOW_ROLE_PRIVATE_DATA},
		TaintLabels:        []string{"restricted"},
		ToolManifestSha256: pinnedDigest[:],
		MinCallerHwTier:    api.HardwareTier_HARDWARE_TIER_3_HW_ROOTED_HOST,
	},
	Backend: &api.RegisterServiceRequest_TargetUrl{TargetUrl: "http://127.0.0.1:9001"},
})
```

### Runtime behavior for workloads

Once registered, workloads calling through `workload.sock` observe three
automatic protections:

1. **Undeclared tool call blocked:** Calling `tools/call` for any tool name
   absent from the pinned manifest fails synchronously with JSON-RPC error
   `-32005` (`api.JSONRPCCodeToolManifestMismatch`), and the backend receives
   zero requests.
2. **Tool rug pull blocked:** If the MCP server mutates even one character in a
   tool description or schema during `tools/list`, the node drops the response
   and returns JSON-RPC error `-32005`.
3. **Monotonic taint barrier:** As soon as a workload reads from `vault`
   (`FLOW_ROLE_PRIVATE_DATA`), its Linux cgroup v2 domain is marked tainted
   before the response bytes are delivered. Any subsequent call from that
   cgroup to a `FLOW_ROLE_EXTERNAL_EGRESS` service or egress destination fails
   with HTTP `403 Forbidden`, and any pre-opened egress stream for that domain
   is closed immediately. Another untainted workload in a separate cgroup on
   the same node remains unaffected.

### Audited single-payload declassification

If a tainted workflow must emit one human- or enclave-approved payload to an
external egress destination:

1. Include the hardware declassifier's 32-byte key hash in
   `PolicyRole.allowed_declassifier_key_hashes` and publish its verifying key
   in `KeysResponse.trusted_third_party_keys` with `purpose: "declassify"` and
   `approver_hw_tier` stronger than `HARDWARE_TIER_4_SOFTWARE_ONLY`.
2. Have the declassifier inspect the outbound bytes, compute
   `payload_sha256`, and sign a Biscuit v3.3 third-party block carrying
   `tp_declassify(scope, target, payload_sha256, nonce16B, exp)` and
   `tp_declassify_clear("flow_role", "external_egress")` (and any cleared
   `taint_label` entries).
3. Present the attenuated Biscuit and matching `payload_sha256` on the egress
   request or `POST /sts/token`. Replaying the same 16-byte nonce or mutating
   one byte of the payload returns HTTP `403`.

---

## Step 6: Revoke hardware keys, Tier-1 cells, and compromised peers

The control plane exposes targeted revocation methods that persist durably and
broadcast hash-chained `MeshEvent` records over both GossipSub and direct
flood-exempt `/mesh/revocation-push/1.0.0` streams:

- **Revoke one compromised hardware key (batch-safe for FIDO2):**
  ```go
  err := cpServer.RevokeHWKey(ctx, compromisedHWKeyHash, time.Now().Add(24*time.Hour))
  ```
  Other devices manufactured under the same FIDO2 batch certificate have
  distinct `PK_hw` hashes and continue operating uninterrupted.
- **Revoke an entire Tier-1 workload issuer cell:**
  ```go
  err := cpServer.RevokeIntermediateKey(ctx, tier1KeyID, time.Now().Add(24*time.Hour))
  ```
- **Downgrade a peer's effective hardware tier dynamically:**
  ```go
  err := cpServer.DowngradePeerTier(ctx, peerID.String(), api.HardwareTier_HARDWARE_TIER_4_SOFTWARE_ONLY)
  ```
- **Revoke a specific Biscuit token:**
  ```go
  revID, err := cpServer.RevokeBiscuitToken(rawBiscuit, time.Now().Add(time.Hour))
  ```

After `RevokeHWKey`, callers using the revoked node receive HTTP `403` (if the
provider rejects the call), `502` (if an active stream closes mid-call), or
`503` (if Stratum-0 routers have already evicted the revoked node from the
mesh). You can audit active revocations anytime via a challenge-signed
`GET /revocations`, verified with `api.VerifyRevocationsResponse`.

---

## Step 7: Wire the post-restore entropy gate for snapshotted microVMs

If your platform suspends and resumes or forks microVMs running
`agentmesh-node`, call the two-stage entropy gate in your VM resume hook before
unpausing workload traffic:

```go
// Stage 1: freeze mesh traffic, readiness, and CSPRNG consumers immediately on resume.
reseedReq, err := nodeObj.BeginRestoreFreeze(vmGenID16B, localHWSeed, oldPeerID, allowPartitionReseed)
if err != nil {
	return err
}

// Stage 2: fetch a Tier-0-signed RestoreReseedResponse from POST /enclave/restore-reseed
// (signed with api.RestoreReseedChallenge over the request body SHA-256).
res, err := nodeObj.ExecuteRestoreReseed(ctx, reseedReq, fetchReseedFromControlPlane)
if err != nil {
	return err
}

if res.CloneReenrollRequired {
	// A twin clone already claimed (oldPeerID, entropyEpoch).
	// The node persisted a new divergent Ed25519 key (res.NewPeerID), wiped the
	// twin Biscuit, and remains permanently frozen on this instance.
	// Close this AgentMeshNode and start a fresh one against the same Store so
	// it loads res.NewPeerID and re-enrolls cleanly.
	_ = nodeObj.Host.Close()
	return restartAndReenrollWithStore(store)
}
```

During a control-plane partition (non-FIPS deployments where the node's role
has `partition_reseed_allowed: true`), send `reseedReq` to
`POST /partition/reseed` instead, attaching the Stratum-0-cosigned
`PartitionSubEpochCert` in `X-AgentMesh-Partition-SubEpoch-Cert` and signing
`api.PartitionReseedChallenge`.

---

## Troubleshooting and verification

### Common errors and fixes

| Symptom / error | Cause | Resolution |
| :--- | :--- | :--- |
| `FIPS 140-3 mode forbids software FROST(Ed25519) BFT threshold signing` | `RequireBFTThreshold` or `ModeBFTThreshold` enabled in a `-tags fips` build or with `--fips`. | Switch to `ModeExternalKMS` (`NewExternalRootSigner`) or `ModeLocalDev` for FIPS 140-3 deployments. |
| `FIPS 140-3 mode forbids RFC 9381 ECVRF-P256 partition contingency mode` | `PartitionMaxHorizon`, `PartitionMinStratum0`, or `PartitionMinDomains` set under FIPS mode. | Leave all three partition contingency options at `0` in FIPS deployments. |
| `Stratum-0 core router forbids external HTTP ingress` | `NETWORK_STRATUM_0_CORE` configured alongside `IngressAddr`, `IngressURL`, or single-port ingress. | Run external HTTP ingress on separate `NETWORK_STRATUM_1_EDGE` routers. |
| `ErrTier1CeilingViolation` | A Tier-1 workload cell minted a role, hardware tier, capability bit, or derived group claim outside its `IssuerScopeConstraints`. | Adjust `IssuerScopeConstraints` and re-sign the `IntermediateIssuerCert` with Tier-0, or mint privileged roles directly with Tier-0. |
| `POST /policies` returns `400` mentioning reserved predicates | `custom_datalog` or node `attenuation` attempted to declare `hw_*`, `actor_hw_*`, `effective_hw_*`, `tp_*`, `stratum`, or `mcp_tool_manifest`. | Express hardware floors through structured `PolicyRole` / `PolicyBinding` / `EgressDestination` fields instead of raw facts. |
| JSON-RPC `-32005` (`mcp tool manifest digest mismatch`) | MCP server modified `tools/list`, returned `nextCursor` pagination, included unapproved `_meta`, or caller invoked an undeclared tool. | Recompute `ComputeMCPToolManifestSHA256` after auditing the tool change, disable pagination on pinned servers, and check requested tool names. |
| HTTP `403 Forbidden` on external egress after a vault read | The caller's cgroup v2 domain was tainted by a `FLOW_ROLE_PRIVATE_DATA` or `FLOW_ROLE_UNTRUSTED_INPUT` response. | Run untrusted/private tasks in isolated cgroups per task, or attach a valid single-shot `tp_declassify` block for approved payloads. |
| HTTP `503 Service Unavailable: Post-Restore Entropy Gate Frozen` | Node is still in Stage 1 freeze or detected as a twin clone (`CloneReenrollRequired`). | Complete `ExecuteRestoreReseed`; if `CloneReenrollRequired` is true, stop the frozen instance and start a fresh node against the same `Store`. |
| `Loaded identity fails role requirement ... token is not bound to peer` | Stored `identity_biscuit` `node(...)` fact does not match `node_private_key` in `agent.db`. | Re-enroll the node or ensure test/fixture databases persist the matching libp2p private key alongside the Biscuit. |

### Run the end-to-end verification suite

Run the live high-assurance end-to-end test (real ROAST+FROST, Tier-1 cell,
3 Stratum-0 routers, FIDO2 batch revocation, JCS MCP manifest pinning, cgroup
taint barrier, twin clone divergence, and ECVRF partition reseed):

```bash
go test -race -v -run '^TestHighAssuranceFullJourneyE2E$' ./tests/integration/...
```

Verify strict FIPS 140-3 compatibility across all binaries and packages:

```bash
make build-fips
make verify-fips-binaries
make test-fips
```
