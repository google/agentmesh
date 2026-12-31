# FIPS 140-3 Transport Mode and Supply Chain Hardening

Agent Mesh supports strict FIPS 140-3 cryptographic operation and verifiable SLSA/SBOM supply chain releases using pure Go (`CGO_ENABLED=0`) without BoringCrypto, OpenSSL, or external C libraries.

## Cryptographic Baseline

- **Validated module:** Go 1.27 pure-Go FIPS 140-3 Cryptographic Module (`GOFIPS140=v1.26.0`, NIST CMVP Certificate #5581).
- **Zero bypasses:** No runtime, authentication, or transport code calls `crypto/fips140.WithoutEnforcement`.
- **Fail-closed startup guard:** Binaries compiled with `-tags fips` embed `//go:debug fips140=only` in `package main`, enabling strict enforcement by default even if `GODEBUG=fips140=only` is omitted from the environment. Passing `--fips` or `AGENTMESH_FIPS=true` fails closed at startup unless `fips140.Enforced()` is `true` and `fips140.Version()` matches a validated frozen module (`v1.26.0` or `v1.0.0`).
- **Hardened libp2p transports:** In FIPS mode, Noise (`/noise`), WebRTC (`pion/dtls`, `pion/srtp`), WebTransport (X25519 static keypair rejected by `fips140=only`), and pure P2P WebSocket (`/ws`, `/wss`, whose RFC 6455 `Sec-WebSocket-Accept` handshake mandates SHA-1, forbidden by `fips140=only`) are disabled. Peers communicate exclusively over:
  - TCP + `libp2ptls` (TLS 1.3 with Go's FIPS AES-128-GCM / AES-256-GCM suites; zero ChaCha20-Poly1305)
  - QUIC (`quic-v1`, verified live under `GOFIPS140=v1.26.0 GODEBUG=fips140=only` using Go's FIPS TLS 1.3 AES-GCM AEAD)
- **Peer identity key policy:** FIPS mode accepts Ed25519 and ECDSA NIST P-256/P-384/P-521 peer identity keys and rejects non-FIPS key types (such as `secp256k1` and P-224) across enrollment, registration, control-plane challenges, and libp2p connection gating. Stratified directory mode (`quorum_w > 0` or `quorum_r > 0`) uses inline Ed25519 peer identities for signed provider records and placement receipts and therefore requires Ed25519 peer identity keys (which are FIPS-approved under CMVP #5581).
- **Control-plane root signing in FIPS mode:** Use either an external FIPS 140-3 KMS/HSM signer (`ExternalRootSigner` with ECDSA P-256 or Ed25519) or the local-dev signer (`LocalRootSigner`), both of which execute exclusively inside Go's validated FIPS 140-3 module. Software FROST(Ed25519) threshold signing (`ModeBFTThreshold` / `RequireBFTThreshold`) and RFC 9381 ECVRF-P256 partition contingency reseed (`/partition/reseed` and `PartitionSubEpochCert`) perform custom curve arithmetic outside Go's validated module and are rejected fail-closed whenever FIPS 140-3 mode is active.
- **Hardened HTTP/gRPC TLS:** All control-plane, sidecar, router ingress, egress proxy, console, `mcp-client`, and Envoy `ext_proc` TLS configs pass through `internal/fipsmode.TLSConfig`, enforcing `MinVersion: tls.VersionTLS13` and failing closed on `InsecureSkipVerify=true` or non-FIPS curves.
- **Observability:** Every binary logs active FIPS state and module version on startup, prints it in `--version`, and exports the Prometheus gauge `agentmesh_fips_info{enabled,enforced,module_version}`.

## Building Locally

### FIPS Binaries

```bash
make build-fips
make verify-fips-binaries
make test-fips
```

Every binary in `bin/fips/` is built with `CGO_ENABLED=0 GOFIPS140=v1.26.0 -trimpath -tags fips -buildvcs=false`.

### FIPS Container Images

```bash
make docker-build-fips
```

Or build an individual component image:

```bash
docker build --load \
  --build-arg FIPS=1 \
  --build-arg GOFIPS140_VERSION=v1.26.0 \
  --build-arg VERSION="$(git describe --tags --always)" \
  -f Dockerfile.agentmesh-node \
  -t agentmesh-node:fips .
```

Each Dockerfile uses digest-pinned `golang:1.27.5` for building and `gcr.io/distroless/static:nonroot` for runtime (`USER nonroot:nonroot`, compatible with `--read-only` root filesystems and standard `org.opencontainers.image.*` annotations). The build fails automatically if `go version -m` does not confirm `CGO_ENABLED=0`, `GOFIPS140=v1.26.0`, and `fips140=only`.

## Deploying in FIPS Mode

Use the `-fips` container tags (multi-arch `linux/amd64`, `linux/arm64`), for example:

```text
ghcr.io/google/agentmesh-control-plane:<tag>-fips
ghcr.io/google/agentmesh-router:<tag>-fips
ghcr.io/google/agentmesh-node:<tag>-fips
ghcr.io/google/agentmesh-one:<tag>-fips
ghcr.io/google/agentmesh-console:<tag>-fips
```

`-fips` binaries enforce FIPS 140-3 by default. You can also set `--fips` or `AGENTMESH_FIPS=true` explicitly in pod specs or systemd units so that an accidental substitution of a non-FIPS image fails closed at startup:

```bash
agentmesh-node --fips run --control-plane https://hub.example.gov ...
```

Attempting to set `AGENTMESH_FIPS=false` or `GODEBUG=fips140=off` on a `-tags fips` binary causes immediate fail-closed exit.

## Verifying Artifacts

### 1. Binary Cryptographic Module Metadata

```bash
go version -m bin/fips/agentmesh-node | grep -E 'CGO_ENABLED|GOFIPS140|DefaultGODEBUG|-tags'
```

Expected settings:
- `CGO_ENABLED=0`
- `GOFIPS140=v1.26.0` (with snapshot suffix, e.g. `v1.26.0-cd900eea`)
- `DefaultGODEBUG=fips140=only,...`
- `-tags=fips,fips140v1.26`

Runtime verification on a read-only container:

```bash
docker run --rm --read-only ghcr.io/google/agentmesh-node:latest-fips --version
```

### 2. SLSA v1 Build Provenance

Verify a published container image digest:

```bash
gh attestation verify oci://ghcr.io/google/agentmesh-node@sha256:<digest> \
  --owner google
```

Verify a GitHub Release archive or `checksums.txt`:

```bash
gh attestation verify agentmesh_Linux_x86_64-fips.tar.gz --owner google
gh attestation verify checksums.txt --owner google
```

### 3. Keyless Cosign Signature (Cosign v3+)

Images are signed with Cosign v3+ (OCI 1.1 bundle format):

```bash
cosign verify \
  --certificate-identity-regexp '^https://github\.com/google/agentmesh/\.github/workflows/deploy\.yaml@' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/google/agentmesh-node@sha256:<digest>
```

> **Note on excluded desktop/helper binaries:** `agentmesh-tray` (desktop menu-bar UI requiring CGO on macOS/Linux) and `agentmesh-webapp` (static PWA host) are not included in `-fips` release archives or `-fips` container builds. Deploy the core mesh components (`agentmesh-control-plane`, `agentmesh-router`, `agentmesh-node`, `agentmesh-one`, `agentmesh-console`, `mcp-client`) for FIPS 140-3 environments.

### 4. SPDX SBOM Inspection

Every release attaches `<archive>.spdx.json` SBOMs, and every container image includes both BuildKit inline SPDX SBOM attestations and uploaded `sbom-<component>-fips` workflow artifacts:

```bash
docker buildx imagetools inspect ghcr.io/google/agentmesh-node@sha256:<digest> \
  --format '{{ json .SBOM }}'
```

## DoD Iron Bank and FedRAMP High Readiness Notes

- **Zero OS package surface:** Runtime images are built on `gcr.io/distroless/static:nonroot` (no shell, no package manager, no glibc/OpenSSL, non-root UID `65532`, read-only rootfs compatible). For Iron Bank / DoD hardening pipelines that require a UBI/Iron Bank base image, swap only the `FROM` line of Stage 2 with the approved Iron Bank scratch/static nonroot base image while preserving the Stage 1 pure-Go static build and `go version -m` gate.
- **Vulnerability gates:** CI runs `govulncheck` on Go modules and `trivy` (`CRITICAL,HIGH`, fixable CVEs) on built container images before publishing.
- **Supply chain traceability:** All workflow actions in release and deploy pipelines are pinned by full commit SHA with least-privilege `permissions:` blocks and OIDC-backed SLSA v1 provenance + Cosign signatures.

## CNSA 2.0 Post-Quantum Cryptography Roadmap

- **Available today (TLS 1.3 key agreement):** Go 1.27's FIPS 140-3 TLS 1.3 stack includes hybrid ML-KEM key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), which `internal/fipsmode.TLSConfig` permits by default alongside NIST P-256 and P-384.
- **Planned (CNSA 2.0 signatures):** Once ML-DSA (FIPS 204) is standardized in `libp2p` peer identity specs and Biscuit token formats (v4+), Agent Mesh will add ML-DSA-65/87 peer identities and root signing keys behind the same `internal/fipsmode` key-policy gate without breaking pure-Go zero-CGO builds.

## See also

- [High-assurance security architecture](../site/content/docs/concepts/high-assurance-architecture.md): technical specification of threshold/KMS root custody, hardware assurance tiers, stratified quorum discovery, flood-exempt revocations, runtime taint barriers, MCP manifest pinning, post-restore entropy gating, and the full FIPS 140-3 compatibility matrix.
- [Configuring high-assurance security controls](../site/content/docs/guides/high-assurance-deployment.md): operator and developer guide for configuring these controls in FIPS and non-FIPS deployments.
