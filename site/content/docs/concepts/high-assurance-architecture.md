---
title: "High-assurance security architecture"
linkTitle: "High-assurance architecture"
weight: 6
---

This document specifies the high-assurance security architecture of Agent Mesh.
It covers the adversary model, trust hierarchy, threshold signing protocol,
hardware assurance lattice, stratified directory, flood-exempt revocation
plane, runtime information-flow taint barrier, inline MCP tool-manifest
pinning, and post-restore entropy gating implemented across `api`,
`internal/frost`, `internal/identity`, `internal/revocation`,
`internal/controlplane`, `internal/router`, and `internal/node`.

For step-by-step configuration and Go integration examples, read the
[high-assurance deployment guide](../../guides/high-assurance-deployment/). For
FIPS 140-3 build verification and SLSA/SBOM artifacts, see
[`docs/fips-and-supply-chain.md`](https://github.com/google/agentmesh/blob/main/docs/fips-and-supply-chain.md).

---

## 1. Motivation and threat model

A standard Agent Mesh deployment provides short-lived Biscuit credentials,
mutual libp2p authentication, and service-name authorization, while relying on
several single-point assumptions: a single control-plane process holds the root
signing key, a single admin bearer token updates policy, any router can serve
both discovery and external ingress, a prompt-injected workload inside an
enrolled node can call any granted service in arbitrary order, and a cloned
confidential VM snapshot can resume with stale entropy and a duplicated peer
identity.

The high-assurance extensions remove each of those single points through
cryptographic invariants that fail closed when evidence is missing, expired, or
unverifiable.

### Adversary capabilities

The design assumes an adversary who may hold any combination of the following
capabilities:

1. **Partial control-plane compromise.** Up to `f` Byzantine signing replicas
   that emit forged shares or equivocate, plus up to `w` silent or wiped
   replicas, where `n >= 3f + w + 1` and `t >= 2f + 1`.
2. **Stolen admin token or SQL database snapshot.** Read or write access to the
   control-plane SQL database, or capture of a single operator credential.
3. **Byzantine directory routers.** A subset of routers that drop provider
   records, suppress revocation notices, serve divergent views to different
   callers, or attempt to eclipse specific DHT keys by grinding peer IDs.
4. **Prompt-injected workload or rug-pulling MCP backend.** An agent process
   manipulated by untrusted input to exfiltrate private data across an allowed
   egress service, call undeclared MCP tools, or read a silently mutated MCP
   tool description.
5. **Compromised co-located device or stolen hardware key.** A single FIDO2
   token, TPM host, or confidential enclave whose hardware key must be revoked
   immediately without evicting other devices sharing a manufacturer batch
   certificate.
6. **VM snapshot restore and clone fork.** Two copies of a snapshotted microVM
   resuming from the same memory image, repeating kernel CSPRNG state, TLS
   nonces, and libp2p identity keys.

### Explicit boundaries and non-goals

Several properties remain outside the scope of these Go packages:

- **Host OS and kernel isolation.** Confinement of guest processes,
  filesystems, and network namespaces remains the responsibility of the sandbox
  or confidential VM platform (AMD SEV-SNP, Intel TDX, AWS Nitro, gVisor, Kata,
  or OpenShell).
- **Silicon-enforced Tier 0 hardware.** The lattice reserves rank `0`
  (`HARDWARE_TIER_0_SILICON_INTERLOCK`) and capability bit `0`
  (`nic_taint_interlock`) for future hardware-enforced NIC/DPU taint
  interlocks. Current Linux deployments enforce runtime tainting in the local
  enclave/sidecar process (`internal/node/taint_controller.go`).
- **FIPS 140-3 custom-curve exclusion.** Software FROST(Ed25519) threshold
  signing and RFC 9381 ECVRF-P256 partition contingency perform curve math
  outside Go's validated FIPS 140-3 module (CMVP #5581). Both fail closed when
  FIPS 140-3 mode is active; FIPS deployments use `ModeExternalKMS` (external
  FIPS HSM/KMS) or `ModeLocalDev` instead.

---

## 2. System overview and trust hierarchy

Agent Mesh separates root authority from high-throughput workload issuance,
separates core directory routers from edge ingress routers, and isolates
credential custody from workload traffic on every node.

```mermaid
flowchart TD
    subgraph CP["Control plane trust hierarchy"]
        GM["GenesisManifest + FIDO2 M-of-N admins"]
        T0["Tier-0 root signer (BFT FROST+ROAST or External KMS/HSM)"]
        T1["Tier-1 workload cell (IntermediateIssuerCert)"]
        GM -->|"X-Mesh-Admin-Approval"| T0
        T0 -->|"Signs /keys, /info, /policies, /revocations, Stratum-0, Tier-1 certs"| T1
    end

    subgraph NET["Stratified mesh topology"]
        S0["Stratum-0 core routers (no external ingress, bbolt WAL, quorum W/R)"]
        S1["Stratum-1 edge routers (external HTTP ingress)"]
        T0 -->|"Stratum-0 creds + flood-exempt MeshEvent"| S0
        T0 -->|"Revocations & signed /info"| S1
    end

    subgraph NODE["Stratum-2 endpoint node"]
        OP["0600 operator.sock (/mesh/identity sealed, /mesh/peer/*/evidence)"]
        WL["workload.sock (MCP manifest pin + cgroup-v2 taint barrier)"]
        GATE["Post-restore entropy gate (BeginRestoreFreeze / ExecuteRestoreReseed)"]
        T1 -->|"Scoped workload Biscuits"| NODE
        S0 <-->|"Quorum directory + /mesh/revocation-push/1.0.0"| NODE
        GATE -->|"POST /enclave/restore-reseed"| T0
    end
```

### Unified 32-bit `RootKeyID` namespace

Every Biscuit minted under trust v2 carries a structured 32-bit `root_key_id`
(`api/hw_tier.go`, `EncodeRootKeyID` / `DecodeRootKeyID`) that tells every
offline verifier the authority class of the signing key before evaluating a
single Datalog rule:

| Bits | Field | Purpose |
| :--- | :--- | :--- |
| `[31:28]` | `Class` (`RootKeyClass`) | `0x0` Tier-0 BFT/KMS root; `0x1` Tier-1 workload cell; `0x2` Tier-1 partition cell (valid only with active `PartitionSubEpochCert`); `0x3` Tier-1 canary trap. Values above `0x3` fail closed. |
| `[27:12]` | `RootEpoch` (`uint16`) | Monotonic root key epoch (`0..65535`, `MaxRootKeyEpoch = 0xFFFF`). |
| `[11:0]` | `SlotID` (`uint16`) | Key slot or cell identifier (`0..4095`). |

---

## 3. Threshold control plane and offline root custody

### Root signer custody modes

`controlplane.RootSigner` (`internal/controlplane/rootsigner.go`) defines three
distinct key custody models:

1. **`ModeLocalDev` (default when `RootSigner == nil`).** Single-host Ed25519
   keys stored in SQL or loaded from `--signing-key-path`, paired with
   `LocalES256Signer` for outbound OIDC JWTs. Intended for development and
   standard deployments.
2. **`ModeExternalKMS` (`NewExternalRootSigner`).** Delegates root Ed25519 or
   ECDSA P-256 signing to an external HSM or KMS implementing `crypto.Signer`
   and requires a non-SQL `OIDCSigner`. Compatible with strict FIPS 140-3 mode.
3. **`ModeBFTThreshold` (`NewBFTRootSigner`).** Runs pure-Go RFC 9591
   FROST(Ed25519) behind an asynchronous ROAST coordinator (`internal/frost`).

When `RequireBFTThreshold` is enabled (on `controlplane.Options` or
`GenesisManifest`), startup validation (`Options.Validate`) enforces four
hard invariants:

- `GenesisManifest` must be present and valid (`n >= 3f + w + 1`,
  `t >= 2f + 1`, `t <= n - w`, valid P-256 admin keys).
- `AdminToken` is forbidden (every administrative mutation requires an
  M-of-N FIDO2 `AdminApprovalBundle`).
- `SigningKeyPath` and `LocalES256Signer` are forbidden.
- Zero control-plane private keys are written to SQLite or PostgreSQL.

### Pure-Go FROST(Ed25519) and asynchronous ROAST

`internal/frost` implements two-round RFC 9591 FROST over Ed25519
(`frost.go`, `field.go`, `point.go`, `scalar.go`) coordinated by ROAST
(`roast.go`):

- **Standard RFC 8032 output.** Aggregated signatures verify with standard
  `crypto/ed25519` and standard Biscuit verifiers without custom curve changes
  on clients.
- **Session cap against ROS/Wagner inflation.** Each `SignContext` call opens
  at most `n - t + 1` concurrent signing sessions and caches unused Round-1
  commitments across calls for single-round steady-state signing.
- **Per-signer monotonic counters.** Each `frost.Signer` advances a monotonic
  counter interface (`SimulatedHWCounter` in tests or a hardware-backed counter
  in production) on commit and sign, rejecting out-of-order or replayed session
  tokens.
- **Identifiable abort and culprit ejection.** Whenever a participant returns a
  malformed commitment or a signature share that fails VSS share verification,
  the coordinator permanently records that identifier in `Culprits()` and
  excludes it from future sessions while completing the signature with the
  remaining honest quorum.

### Tier-1 scoped intermediate issuer cells

Running a Tier-0 threshold quorum on every workload enrollment adds latency.
Tier-0 can instead sign an `IntermediateIssuerCert` delegating workload
issuance to a faster Tier-1 cell (for example, a 2-of-3 local cell with
`Class = 0x1`).

Every `IntermediateIssuerCert` embeds `IssuerScopeConstraints` verified offline
by every node and router (`identity.VerifyBiscuitWithScope` +
`identity.NewScopedAuthorizer` in `internal/identity/tier1_ceiling.go`):

- `allowed_roles` and `forbidden_roles` (privileged roles such as
  `mesh:role:router`, `mesh:role:control-plane`, `mesh:role:auditor`, and
  `mesh:role:admin` are barred from Tier-1 cells unless explicitly permitted by
  Tier-0, and Tier-1 cells cannot mint `stratum(0)` unless `allow_stratum_claim`
  is set).
- `max_token_ttl` bounds `expiration() - iat`.
- `max_assured_hw_tier` sets the strongest `HardwareTier` the cell may attest;
  `HARDWARE_TIER_UNSPECIFIED` fails closed to `HARDWARE_TIER_4_SOFTWARE_ONLY`.
- `allowed_hw_caps_mask` caps the hardware capability bits the cell may mint.
- `allowed_label_patterns`, `allowed_claim_issuers`, and
  `allow_declassifier_key` bound labels, OIDC `iss` claims, and declassifier
  grants.

To stop a compromised Tier-1 cell from smuggling an indirect role grant via
`claim("groups", "stratum0-routers")` that synced `/policies` rules would later
derive into `role("mesh:role:router")`, `NewScopedAuthorizer` attaches
`AttachTier1RoleCeilingCheck` into the Biscuit Datalog authorizer itself. Any
derived role outside `allowed_roles` fails closed offline with
`identity.ErrTier1CeilingViolation`.

### Multi-admin FIDO2/WebAuthn governance

In BFT threshold mode, administrative endpoints (`POST /policies`, node unban,
autonomous recovery opt-in, bootstrap token creation/revocation, enrollment
approval/rejection, and `/admin/revoke`) require the `X-Mesh-Admin-Approval`
header carrying a base64url-encoded `AdminApprovalBundle`.

Each `WebAuthnAdminApproval` inside the bundle signs a canonical
`AdminActionDigest` (`internal/controlplane/admin_approval.go`):

```text
SHA-256("agentmesh:admin-approval:v2\x00"
        || len(meshID) || meshID
        || len(action) || action
        || uint64_be(policyEpoch)
        || uint64_be(expireUnixNano)
        || SHA-256(payload))
```

The control plane verifies:

- `expire_time` is in the future and at most `MaxAdminApprovalTTL` (15 minutes)
  ahead, within 30 seconds of clock skew.
- At least `GenesisManifest.AdminThreshold` distinct registered admins signed
  the challenge with canonical low-S ASN.1 DER P-256 signatures, WebAuthn UP
  and UV flags (`0x05`), matching `rpIdHash`, and matching `AllowedOrigin`.
- The digest has not been replayed (bounded replay cache of 8,192 entries) and,
  for `policy:update`, `policyEpoch` matches the current stored epoch.

### Signed control-plane envelopes

Every control-plane read endpoint carrying trust state is signed with a
domain-separated canonical payload (`api/trust.go`) and verified against pinned
Tier-0 verifying keys (`SetTrustedTier0Keys`) with a 5-minute freshness window
(`KeysResponseFreshness`):

| Endpoint | Response message | Domain tag / integrity guarantees |
| :--- | :--- | :--- |
| `GET /keys` | `KeysResponse` | `agentmesh:keys-resp:v2\x00`: signs `quorum_epoch`, `root_keys`, `intermediate_certs`, `revoked_intermediate_key_ids`, `trusted_third_party_keys`, `domain_attestation`, `roughtime`. Keeps legacy `signatures` field for older SDKs. |
| `GET /info` | `ControlPlaneInfoResponse` | Signs `quorum_epoch`, 32-byte `kademlia_epoch_salt`, `directory` quorum settings, Stratum-0/1 `routers`, `revocation_head_seq`, `revocation_head_hash`, and `sign_time`. Nodes persist a bbolt `info_watermark` to reject rollback across restarts. |
| `GET /policies` | `PolicyConfigGetResponse` | `agentmesh:policy-resp:v1\x00`: signs monotonic `policy_epoch`, `policy_digest` (`agentmesh:policy-rules:v1\x00` over `datalog_rules` + `gateway_policy`), and `sign_time`. Nodes reject epoch rollback or epoch reuse with altered rules. |
| `GET /revocations` | `RevocationsResponse` | `agentmesh:revocations-resp:v1\x00`: signs `revocation_ids`, `banned_peer_ids`, `revoked_hw_key_hashes`, `revoked_subject_digests`, `revoked_intermediate_key_ids`, sorted `downgraded_peer_tiers`, `quorum_epoch`, `revocation_head_seq`, `revocation_head_hash`, and `sign_time`. |

---

## 4. Hardware assurance lattice and tri-namespace isolation

### Tri-namespace authority isolation

Block 0 of every Biscuit separates three provenance namespaces so lower-trust
inputs can never forge higher-trust facts:

1. **Node-declared metadata (`label(k, v)`):** Self-declared by the node,
   filtered against `PolicyRole.allowed_labels`.
2. **IdP-verified identity claims (`claim(k, v)`):** Extracted by the control
   plane from verified OIDC JWTs.
3. **Hardware attestation facts (`hw_*` and `actor_hw_*`):** Minted solely by
   the control plane after cryptographic verification of `HardwareEvidence`
   against operator-configured trust roots.

`api/reserved_predicates.go` rejects any `PolicyRole.custom_datalog` or node
`attenuation` snippet that attempts to author `hw_*`, `actor_hw_*`,
`effective_hw_*`, `auditor_tier_floor`, `issued_by`, `stratum`,
`declassifier_key`, `mcp_tool_manifest`, or `tp_*` facts. Even a valid M-of-N
admin policy update attempting to inject `hw_tier(0, ...)` is rejected with
HTTP `400`.

### Permanent hardware tier ranks and orthogonal capability mask

Hardware assurance levels map to permanent Datalog integers spaced by 10 so
future silicon tiers can be inserted without renumbering policies
(`api/hw_tier.go`). Lower numeric rank means stronger hardware assurance:

| Proto enum | Datalog rank | Canonical Datalog name | Typical attestation evidence |
| :--- | :--- | :--- | :--- |
| `HARDWARE_TIER_0_SILICON_INTERLOCK` | `0` | `tier_0_silicon_interlock` | Reserved for hardware-enforced silicon taint interlock |
| `HARDWARE_TIER_1_SPLIT_ENCLAVE` | `10` | `tier_1_split_enclave` | AMD SEV-SNP VMPL0 (with allowlisted measured tuple) or Intel TDX 1.5 L1 split enclave |
| `HARDWARE_TIER_2_SINGLE_ENCLAVE` | `20` | `tier_2_single_enclave` | AWS Nitro Enclaves, single-ring SEV-SNP/TDX, OpenDICE/AVF, or TPM 2.0 with allowlisted measured PCR tuple |
| `HARDWARE_TIER_3_HW_ROOTED_HOST` | `30` | `tier_3_hw_rooted_host` | TPM 2.0 quote, FIDO2/WebAuthn authenticator, PIV smartcard, Apple Secure Enclave, or Android StrongBox |
| `HARDWARE_TIER_4_SOFTWARE_ONLY` | `40` | `tier_4_software_only` | Software OIDC / Kubernetes SA / bare containers (fail-closed default when evidence is absent) |

Alongside the linear tier rank, nodes carry a 10-bit orthogonal capability
bitmask (`hw_cap_mask` and Block-0 `hw_cap("<name>")` facts; unknown bits fail
closed):

| Bit | Go constant | Datalog `hw_cap` name |
| :--- | :--- | :--- |
| `0` (`1<<0`) | `HWCapNICTaintInterlock` | `nic_taint_interlock` |
| `1` (`1<<1`) | `HWCapHWCloneGen` | `hw_clone_gen` |
| `2` (`1<<2`) | `HWCapDDRopImmuneSRAM` | `ddrop_immune_sram` |
| `3` (`1<<3`) | `HWCapROTEpochCtr` | `rot_epoch_ctr` |
| `4` (`1<<4`) | `HWCapROTBiscuit3P` | `rot_biscuit_3p` |
| `5` (`1<<5`) | `HWCapFLRASIDScrub` | `flr_asid_scrub` |
| `6` (`1<<6`) | `HWCapSplitRingEnclave` | `split_ring_enclave` |
| `7` (`1<<7`) | `HWCapMeasuredVsockVerity` | `measured_vsock_dmverity` |
| `8` (`1<<8`) | `HWCapHWKeyNonExportable` | `hw_key_non_exportable` |
| `9` (`1<<9`) | `HWCapUPUVHumanPresence` | `up_uv_human_presence` |

### Weakest-link lattice meet in Datalog

`api.BaselineHWRules` and `api.BaselineHWPolicyCheck` compute the weakest-link
effective rank across the subject, the carrying actor node (for delegated
`/token/exchange` credentials), and any active `HW_TIER_DOWNGRADED` floor:

```text
effective_hw_rank = max(subject_hw_rank, actor_hw_rank_if_delegated, auditor_tier_floor)
```

If a subject has no `hw_tier` fact, it fails closed to rank `40`. Policy roles
and egress destinations emit `hw_policy_violation($reason)` rules when
`effective_hw_rank > min_hw_rank` or when a required capability bit is missing.
`BaselineHWPolicyCheck` (`check if !hw_policy_violation($reason)`) rejects the
request even if a permissive local policy or pre-minted grant exists.

### Attestation verification and batch-safe hardware key hashing

At `POST /register`, `POST /refresh`, and `POST /token/exchange`, the control
plane verifies `HardwareEvidence` (`internal/controlplane/hw_attest.go`):

- **Fresh challenge binding.** `binding_nonce` must equal
  `HardwareBindingNonce(challengePayload) = SHA-256("agentmesh:hw-bind:v1:" || challengePayload)`,
  preventing cross-peer or cross-session quote replay.
- **Direct silicon field parsing.** For example, `SEVSNPEvidence` parses VMPL
  directly from the signed attestation report at offset `0x30` rather than
  trusting an unverified protobuf integer, and only promotes VMPL0 to
  `HARDWARE_TIER_1_SPLIT_ENCLAVE` when the measurement matches
  `TrustedSEVSNPSplitEnclaveTuples`.
- **Compact wire credentials and batch-safe revocation.** Raw X.509 certificate
  chains (often 2 KB to 8 KB) are verified during enrollment and discarded from
  the Biscuit. Block 0 stores only the 32-byte canonical key hash:
  `H("agentmesh:hwkey:v1:" || hw_key_algorithm || canonical_pk_hw)`. For FIDO2
  authenticators that share one manufacturer attestation certificate across
  100,000+ physical keys, hashing the per-credential public key `PK_hw` lets
  `HW_KEY_REVOKED` revoke one compromised authenticator with zero impact on
  other devices from the same batch.

### Strict Biscuit v3.3 third-party block allowlist

`internal/identity/third_party.go` supports externally signed Biscuit v3.3
third-party blocks under tight structural limits (`MaxThirdPartyBlocks = 4`,
`MaxAppendedBlockBytes = 4096`, `MaxThirdPartyBlockFacts = 8`,
`MaxThirdPartyBlockSymbols = 16`, 0 rules, 0 checks, 0 scopes):

| Predicate | Purpose |
| :--- | :--- |
| `tp_hw_pop(method, target, nonce, iat, exp)` | Short-lived (<= 60 s, 5 s skew) hardware proof-of-possession block for headerless HTTPS requests (`require_hw_pop_on_https`). |
| `tp_step_up(fido2_key_hash, acr, iat, exp)` | Hardware FIDO2 step-up authentication proof. |
| `tp_attest(quote_hash, tuple_digest, rot_epoch_ctr, exp)` | Fresh hardware root-of-trust attestation block. |
| `tp_declassify(scope, target, payload_sha256, nonce, exp)` | Single-shot, payload-bound taint declassification signed by an allowed hardware-backed verifier key (`approver_hw_tier < Tier 4`). |
| `tp_declassify_clear(kind, value)` | Companion facts inside a `tp_declassify` block naming which `taint_label` or `flow_role` entries are cleared for that one payload. |
| `tp_auditor_verdict(...)` | Signed auditor verdict block. |

`InboundVerifyOptions` filters revoked hardware key hashes and checks
`TrustedThirdPartyKeys` (pinned by `purpose` from `/keys` v2) *before* running
ECDSA verification or constructing a Biscuit `Authorizer`, eliminating CPU DoS
amplification from revoked signers.

---

## 5. Stratified Byzantine-resilient directory and partition contingency

### Topology strata

Every mesh peer is assigned a `NetworkStratum`:

- **`NETWORK_STRATUM_0_CORE`:** Core DHT and relay backbone routers. Must be
  pre-authorized in control-plane storage (`UpsertRouterAuthorization`) with an
  `OperatorDomain` and P-256 VRF public key, must receive a Tier-0-signed
  credential, and are rejected at startup (`router.Options.Validate`) and at
  `POST /routers/lease` if any external HTTP ingress setting (`IngressAddr`,
  `IngressURL`, `AdvertiseSinglePortIngress`, `HTTPFallbackHandler`) is
  configured.
- **`NETWORK_STRATUM_1_EDGE`:** Edge routers serving external HTTP ingress.
- **`NETWORK_STRATUM_2_ENDPOINT`:** Workload nodes (`agentmesh-node` and SDKs).

### Epoch-salted committees and quorum directory

To defeat precomputed Kademlia eclipse attacks and single-operator collusion
(`api/directory_v2.go`, `internal/router/directory_store.go`,
`internal/node/directory_client.go`):

1. **Epoch-salted overlay IDs.** Every signed `GET /info` publishes a 32-byte
   `kademlia_epoch_salt` for `quorum_epoch`. Committee placement hashes each
   Stratum-0 router's peer ID with `kademlia_epoch_salt` (`OverlayID_e`),
   rerandomizing DHT neighborhoods on every epoch rotation.
2. **Dual-axis committee diversity.** `SelectCommittee` chooses the routing
   committee for a key while enforcing `max_per_hw_family`,
   `max_per_operator`, and `min_domains` across Stratum-0 routers.
3. **End-to-end signed records.** Providers sign `SignedProviderRecord`
   (including monotonic `seq_no`, `epoch`, `provider_biscuit`, and
   `expire_time`) and `SignedWithdrawal` with their Ed25519 identity key. Every
   Stratum-0 replica verifies the signature and publish grant before storing.
4. **Quorum writes and reads with receipts.** Writes require `quorum_w`
   verifiable `DirectoryPlacementReceipt` signatures (binding `record_digest`
   and `effective_expire_time`). Reads send a fresh `caller_nonce` and collect
   `quorum_r` `SignedDirectoryAnswer` signatures binding `record_set_digest`,
   `revocation_head_seq`, and `revocation_head_hash`.
5. **Anti-amnesia WAL and fraud proofs.** Stratum-0 routers persist receipted
   records and withdrawal tombstones in a bbolt WAL (`DirectoryWALPath`). A
   router booting with an empty WAL enters `CATCHING_UP` mode until hydrated
   (or explicitly released at genesis) so a wiped router does not emit false
   omission answers. When a node observes a signed answer omitting a still-live
   receipted record, suppressing a higher revocation head, or equivocating for
   the same `(key, epoch)`, it constructs a signed `SuppressionEvidence` proof
   (`RECORD_OMISSION`, `REVOCATION_SUPPRESSION`, or `EQUIVOCATION`) and passes
   it to `node.Options.OnSuppressionEvidence`.

### Bounded partition contingency (ECVRF-P256)

When all Stratum-0 routers lose contact with the Tier-0 control plane during a
network partition, they can maintain bounded continuity without breaking
revocation or epoch monotonicity (`api/ecvrf_p256.go`, `api/reseed.go`):

- A Stratum-0 router computes a deterministic RFC 9381 ECVRF-P256 proof over
  `PartitionVRFAlpha(base_quorum_epoch, sub_epoch, base_salt)` to elect a
  sub-epoch leader and derive an unpredictable `sub_epoch_salt`.
- At least `min_partition_stratum0` Stratum-0 routers spanning at least
  `min_partition_domains` distinct operator domains cosign a
  `PartitionSubEpochCert`, strictly bounded by `max_partition_horizon` from
  `partition_start_time`.
- Routers can issue cosigned `PartitionQuarantineNotice` records bound to
  `sub_epoch_salt`, and roles with `partition_reseed_allowed: true` can reseed
  post-restore enclaves via `POST /partition/reseed` carrying the certificate
  in `X-AgentMesh-Partition-SubEpoch-Cert`.

---

## 6. Flood-exempt revocation plane

Under an active credential compromise or DDoS flood against data-plane streams,
revocation notices must still reach routers and providers promptly and remain
in memory until every affected credential expires.

- **Non-evictable revocation store (`internal/revocation/store.go`).** Replaces
  evictable LRU caches with expiry-indexed storage tracking five revocation
  dimensions: banned peer IDs, Biscuit authority/block revocation IDs, 32-byte
  `hw_key_hash` entries, 32-byte `subject_digest`
  (`SHA-256(issuer || 0x00 || subject)`) entries, and revoked Tier-1
  intermediate key IDs, plus dynamic `HW_TIER_DOWNGRADED` peer floors. Entries
  are pruned only after their signed `revocation_expire_time`.
- **Hash-chained monotonic events.** Control-plane `MeshEvent` messages
  (`BANNED`, `HW_KEY_REVOKED`, `SUBJECT_REVOKED`, `BISCUIT_REVOKED`,
  `INTERMEDIATE_REVOKED`, `HW_TIER_DOWNGRADED`, `EPOCH_CHECKPOINT`,
  `QUARANTINE_COMMIT`, `KEY_ROTATION`, `POLICY_UPDATE`) carry monotonic
  `(quorum_epoch, seq_no)` and `prev_event_hash` linking each event to
  `seq_no - 1`.
- **Flood-exempt delivery.** Events propagate over both GossipSub and direct
  push streams on `/mesh/revocation-push/1.0.0`, bypassing normal data-plane
  rate limiters. Abuse on the exempt channel is bounded by a 64 KB frame cap,
  5-second read timeout, 4 concurrent push streams per peer, 5-second unknown
  key sync cooldown, and `revocation.StrikeTracker` (2 invalid signatures
  within 5 minutes disconnects the sender, tracked up to 4,096 peers).
- **Live session teardown (`internal/node/active_streams.go`).** Applying a
  revocation event immediately closes matching libp2p connections and cancels
  in-flight HTTP/SSE/H2 streams. On HTTP/1.x, `ResponseController` deadlines
  force socket teardown; on multiplexed HTTP/2, only the revoked stream's
  context is canceled so unrelated tenants sharing a router connection stay
  healthy.

---

## 7. Runtime taint barrier, MCP manifest pinning, and custody separation

### Orthogonal `FlowRole` model and pre-delivery taint barrier

Prompt injection turns an agent with read access to private data and write
access to an external service into an exfiltration path even when both services
are individually permitted by static policy. Agent Mesh tracks runtime data
flow per local OS isolation domain (`internal/node/taint_controller.go`):

- **Flow roles (`FlowRole`).** Services and `EgressDestination` entries declare
  one or more orthogonal roles: `FLOW_ROLE_INTERNAL_CONTROL`,
  `FLOW_ROLE_PRIVATE_DATA`, `FLOW_ROLE_UNTRUSTED_INPUT`,
  `FLOW_ROLE_EXTERNAL_EGRESS`, and `FLOW_ROLE_PRIVILEGED_WRITE`. An
  `EgressDestination` with an empty `flow_roles` list defaults fail-closed to
  `[FLOW_ROLE_EXTERNAL_EGRESS]`.
- **Kernel-attributed isolation domains.** On Linux (`peercred_linux.go`),
  incoming Unix socket connections are mapped to a `taint_domain_id` derived
  from the caller's cgroup v2 inode via `SO_PEERCRED` (falling back to UID/PID
  isolation when cgroup v2 is unavailable).
- **Pre-delivery barrier (`OnInboundDataBeforeDelivery` +
  `taintBarrierResponseWriter`).** Whenever a workload reads from a service
  carrying `FLOW_ROLE_PRIVATE_DATA` or `FLOW_ROLE_UNTRUSTED_INPUT`, the node
  raises that domain's monotonic taint floor, appends a `tar_block` carrying
  `taint_labels` and `denied_roles` (such as `FLOW_ROLE_EXTERNAL_EGRESS`) to
  the domain's working Biscuit, and hard-closes any pre-opened streams to
  newly denied flow roles *before* the first byte of the inbound response is
  flushed to the workload process.
- **Chronological single-shot declassification (`internal/identity/taint.go`).**
  A tainted domain can send one inspected payload to a denied destination only
  by obtaining a P-256 `tp_declassify` + `tp_declassify_clear` third-party
  block from a Tier-0-trusted hardware-backed declassifier listed in Block 0
  `declassifier_key`. Evaluation walks blocks `1..k` in strict chronological
  order: a `tp_declassify` block clears only taint accumulated in earlier
  blocks, binds the specific `payload_sha256` and destination scope, consumes a
  16-byte single-use nonce in `DeclassifyNonceCache`, and cannot clear taint
  added by later reads or override explicit static denies.

```mermaid
sequenceDiagram
    participant W as Workload (cgroup v2 domain D)
    participant N as agentmesh-node (TaintController)
    participant V as Vault MCP (PRIVATE_DATA)
    participant E as Egress MCP (EXTERNAL_EGRESS)

    W->>N: tools/call read_secret
    N->>V: Authorized mesh stream
    V-->>N: Restricted payload bytes
    Note over N: Pre-delivery barrier: raise taint floor for D,<br/>append tar_block(denied_roles=[EXTERNAL_EGRESS]),<br/>close pre-opened egress streams for D
    N-->>W: Deliver payload bytes
    W->>N: tools/call exfil (to E)
    Note over N: Domain D denies EXTERNAL_EGRESS
    N-->>W: HTTP 403 Forbidden (0 bytes sent to E)
```

### Inline RFC 8785 JCS MCP tool-manifest pinning

A malicious or compromised MCP server can alter a tool's description after
initial approval (a "tool rug pull") or accept calls to hidden tools omitted
from `tools/list`. When a service sets `ServiceInfo.tool_manifest_sha256` (32
bytes) or a policy/task sets `mcp_tool_manifest` / `pinned_tool_manifests`
(`api/jcs.go`, `api/mcp_manifest.go`, `internal/node/mcp_manifest.go`):

- The node canonicalizes the JSON-RPC `tools/list` result per RFC 8785
  (JSON Canonicalization Scheme), sorts tools ascending by UTF-16 code units of
  `"name"`, and verifies `SHA-256(JCS(sorted_tools))` inline *before* returning
  the response to the caller.
- Strict fail-closed parsing rejects paginated responses (non-empty
  `nextCursor`), non-`"complete"` `resultType`, arbitrary `_meta` or unknown
  top-level keys, duplicate or case-colliding keys (`"TOOLS"`, `"NextCursor"`),
  lone UTF-16 surrogates, and lists exceeding 1,024 tools.
- Every `tools/call` checks that the requested tool name exists in the verified
  manifest set.
- Any mismatch returns JSON-RPC error `-32005`
  (`api.JSONRPCCodeToolManifestMismatch`) synchronously and drops the mutated
  payload.

### Local operator socket custody separation

When `SidecarOptions.OperatorSocketPath` is configured (`internal/node/sidecar.go`),
the sidecar binds a separate `0600` Unix socket for node custody endpoints:

- `GET /mesh/identity`, `GET /mesh/peer/{peer_id}/evidence`, and `/debug/*`
  return HTTP `403` on the workload socket and are served exclusively over the
  operator socket.
- `GET /mesh/identity` returns a cryptographically sealed copy of the node's
  Biscuit (`GetSealedIdentity()`) alongside Tier-0 and Tier-1 verifying keys in
  SPKI format, preventing a caller with read access to evidence from appending
  unauthorized first-party blocks to the raw working credential.

---

## 8. Two-stage post-restore entropy gate and clone detection

Confidential microVMs that support copy-on-write snapshot/restore face a
critical cryptographic hazard: two twins restored from the same snapshot begin
with identical kernel entropy pools, identical TLS session state, and the same
libp2p private key.

`internal/node/entropy_gate.go` and `internal/controlplane/restore_reseed.go`
enforce a two-stage gate across every VM restore:

1. **Stage 1 (`BeginRestoreFreeze`).** Called immediately on snapshot resume
   before unfreezing workload traffic. Sets `restoreFrozen = true` (causing
   `/readyz`, libp2p dials/accepts, sidecar handlers, egress handlers,
   `EntropyRead`, and `CheckOutboundAllowed` to fail closed with
   `ErrRestoreGateFrozen` / HTTP `503`), permitting outbound HTTP only to
   `POST /enclave/restore-reseed` (and `POST /partition/reseed` when allowed).
   Returns a `RestoreReseedRequest` carrying a fresh hardware nonce
   `clone_nonce_hw`, ACPI/hypervisor `vmgenid`, `old_peer_id`, and the
   persisted monotonic `entropy_epoch`.
2. **Control-plane clone check (`POST /enclave/restore-reseed`).** The control
   plane verifies the signed challenge binding the SHA-256 of the request body
   (`api.RestoreReseedChallenge`), checks `(old_peer_id, entropy_epoch)`
   against the durable `restore_reseed_epochs` table, marks `clone_detected =
   true` if another twin already claimed that `(peer_id, entropy_epoch)`, and
   returns a Tier-0-signed `RestoreReseedResponse` containing 32 bytes of fresh
   `quorum_entropy` and `quorum_min_epoch`.
3. **Stage 2 (`ExecuteRestoreReseed`).** The node verifies the Tier-0
   signature, mixes `quorum_entropy` with local seed material into the Linux
   kernel CSPRNG via `ioctl(RNDADDENTROPY)` (`entropy_inject_linux.go`) plus
   an internal HKDF-SHA256 fallback pool, and persists monotonic
   `restore_state` (`quorum_min_epoch`, `entropy_epoch`, `clone_gen`,
   `vmgenid`) in bbolt.
   - **First instance (`clone_detected == false`):** Unfreezes the node and
     resumes normal mesh operation with fresh entropy.
   - **Detected twin (`clone_detected == true`):** Generates and persists a new
     divergent Ed25519 identity key (`NewPeerID != old_peer_id`), wipes the
     twin's old Biscuit from the store, and leaves the old `AgentMeshNode`
     instance permanently frozen (`CloneReenrollRequired = true`) so the host
     process restarts cleanly under `NewPeerID` with zero shared key material
     or sockets.

---

## 9. FIPS 140-3 compatibility matrix

All high-assurance features were audited under `GOFIPS140=v1.26.0` and
`GODEBUG=fips140=only` (NIST CMVP #5581). Controls that rely exclusively on
Go's validated module operate identically in FIPS mode; controls that require
custom curve arithmetic outside the module fail closed at startup or request
validation.

| Feature | Non-FIPS build | Strict FIPS 140-3 (`-tags fips`) |
| :--- | :--- | :--- |
| External KMS/HSM Tier-0 signer (`ModeExternalKMS`, P-256 or Ed25519) | Supported | Supported |
| Local-dev signer (`ModeLocalDev`) | Supported | Supported |
| Software BFT FROST(Ed25519) + ROAST (`ModeBFTThreshold`) | Supported | Rejected fail-closed at startup |
| Tier-1 scoped `IntermediateIssuerCert` + offline ceiling check | Supported | Supported |
| M-of-N FIDO2/WebAuthn `AdminApprovalBundle` (`X-Mesh-Admin-Approval`) | Supported | Supported |
| Hardware tiers, capability bitmask, and attestation verifiers | Supported | Supported |
| Biscuit v3.3 6-predicate third-party blocks (`tp_*`) | Supported | Supported |
| Stratified Stratum-0 quorum directory, WAL, and fraud proofs | Supported | Supported (Ed25519 peer keys) |
| RFC 9381 ECVRF-P256 partition contingency (`/partition/reseed`) | Supported | Rejected fail-closed at startup and request validation |
| Flood-exempt revocation plane (`/mesh/revocation-push/1.0.0`) | Supported | Supported |
| Pre-delivery cgroup-v2 taint barrier and `tp_declassify` | Supported | Supported |
| Inline RFC 8785 JCS MCP tool-manifest pinning (`-32005`) | Supported | Supported |
| Operator `0600` socket custody split | Supported | Supported |
| Post-restore entropy gate (`POST /enclave/restore-reseed`) | Supported | Supported |

---

## 10. Verification map

Every mechanism described above is verified end to end without mocked
cryptography in `tests/integration/high_assurance_e2e_test.go`
(`TestHighAssuranceFullJourneyE2E`) and in dedicated package test suites:

| Security mechanism | Primary implementation | Verification suites |
| :--- | :--- | :--- |
| FROST(Ed25519) + ROAST coordinator | `internal/frost/` | `internal/frost/frost_test.go`, `internal/controlplane/bft_controlplane_test.go` |
| Trust v2 envelopes, Tier-1 ceilings, reserved predicates | `api/trust.go`, `api/reserved_predicates.go`, `internal/identity/tier1_ceiling.go` | `api/trust_v2_test.go`, `internal/identity/tier1_ceiling_test.go`, `internal/node/tier1_scoped_regressions_test.go` |
| Hardware lattice, attestation verifiers, 3P blocks | `api/hw_tier.go`, `internal/controlplane/hw_attest.go`, `internal/identity/third_party.go` | `api/hw_tier_test.go`, `internal/controlplane/hw_tiers_test.go`, `internal/identity/hw_tiers_thirdparty_test.go` |
| Stratified directory, WAL, fraud proofs, ECVRF | `api/directory_v2.go`, `api/ecvrf_p256.go`, `internal/router/directory_store.go`, `internal/node/directory_client.go` | `api/directory_v2_test.go`, `api/ecvrf_p256_test.go`, `internal/router/kademlia_byzantine_test.go`, `internal/node/directory_quorum_test.go` |
| Flood-exempt revocation plane and live teardown | `internal/revocation/`, `internal/node/revocation_plane.go`, `internal/router/revocation_plane.go` | `internal/revocation/store_test.go`, `internal/node/revocation_plane_test.go` |
| Runtime taint barrier and inline MCP manifest pin | `api/jcs.go`, `api/mcp_manifest.go`, `internal/node/taint_controller.go`, `internal/node/mcp_manifest.go` | `api/jcs_and_manifest_test.go`, `internal/identity/taint_chain_test.go`, `internal/node/taint_and_manifest_test.go`, `internal/controlplane/taint_sts_test.go` |
| Post-restore entropy gate and twin clone divergence | `api/reseed.go`, `internal/node/entropy_gate.go`, `internal/controlplane/restore_reseed.go` | `api/reseed_test.go`, `internal/node/entropy_gate_test.go`, `internal/controlplane/restore_reseed_test.go` |
| Full multi-stage live journey | All packages above | `tests/integration/high_assurance_e2e_test.go` |
