---
title: "SPIFFE/SPIRE workload identity"
linkTitle: "SPIFFE/SPIRE"
weight: 3
---

This guide uses [SPIRE](https://spiffe.io/) to issue verifiable workload
identities (JWT-SVIDs) for Agent Mesh without distributing mesh bootstrap
secrets. Two workloads in trust domain `mesh.example` — `calc-client`
(authorized) and `rogue` (unauthorized) — enroll and call `mcp://calc` through
a shared node. The control plane verifies each JWT-SVID through SPIRE's OIDC
Discovery Provider, rejects tokens with the wrong audience, and enforces
short-lived SVID expiry and renewal.

The whole setup runs on one machine with Docker:
[`development/examples/spire-workload-identity/`](https://github.com/google/agentmesh/tree/main/development/examples/spire-workload-identity)
in the repository has the Compose project, and its `run.sh` runs every step
below and checks each result.

## How the pieces fit

```mermaid
flowchart LR
  CalcClient["calc-client<br/>spiffe://mesh.example/workload/calc-client"]
  Rogue["rogue<br/>spiffe://mesh.example/workload/rogue"]
  subgraph Docker["one Compose network"]
    SPIRE["SPIRE Server<br/>trust domain mesh.example"]
    OIDC["SPIRE OIDC Discovery Provider<br/>http://spire-oidc:8008"]
    CP["agentmesh-control-plane<br/>--workload-issuer http://spire-oidc:8008"]
    GW["shared agentmesh-node"]
    R["router"]
    P["agentmesh-node<br/>mcp://calc"]
    Calc["calc MCP server"]
  end
  SPIRE -- "JWT-SVID" --> CalcClient
  SPIRE -- "JWT-SVID" --> Rogue
  OIDC -. "Unix socket" .-> SPIRE
  CalcClient -- "JWT-SVID" --> GW
  Rogue -- "JWT-SVID" --> GW
  GW -- "POST /token/exchange" --> CP
  CP -. "OIDC discovery, JWKS" .-> OIDC
  GW --> R --> P --> Calc
```

## OIDC-based verification vs. native SPIFFE trust bundles

Agent Mesh currently verifies SPIRE JWT-SVIDs through **OIDC Discovery**
(`--workload-issuer` pointing at SPIRE's `oidc-discovery-provider`, which
serves `/.well-known/openid-configuration` and `/keys`).

Native SPIFFE bundle-endpoint trust (fetching and validating SPIFFE trust
bundles directly without an OIDC discovery provider) is **not** implemented
yet. Today's integration requires `oidc-discovery-provider` alongside
`spire-server`.

## Before you start

You need Docker with Compose v2 and bash (Linux, macOS, or Git Bash on
Windows).

```sh
cd development/examples/spire-workload-identity
./run.sh
```

The agentmesh images are pinned to the release the example was tested with;
`AGENTMESH_TAG` selects another published commit or release.

## 1. SPIRE server and OIDC discovery provider

`spire-server.conf` configures trust domain `mesh.example` with:

```hcl
jwt_issuer = "http://spire-oidc:8008"
```

Every JWT-SVID minted by `spire-server` carries `iss: "http://spire-oidc:8008"`,
`sub: "spiffe://mesh.example/workload/..."`, and the requested `aud`.

`oidc-discovery-provider.conf` reads the server's signing keys over the shared
Unix socket and exposes OIDC metadata and JWKS at `http://spire-oidc:8008`.

## 2. Control plane trust and policy bindings

`agentmesh-control-plane` starts with:

```text
--workload-issuer=http://spire-oidc:8008
--allowed-audiences=agentmesh
```

`policy.json` binds only `spiffe://mesh.example/workload/calc-client` to
`mesh:role:node` and `calc-user`:

```json
{
  "roles": [
    { "name": "mesh:role:node", "allowed_targets": ["*"], "allowed_publish": ["mcp://*"] },
    { "name": "calc-user", "allowed_services": ["mcp://calc"], "allowed_targets": ["*"] }
  ],
  "bindings": [
    { "role": "mesh:role:node", "members": ["user:spiffe://mesh.example/workload/calc-client"] },
    { "role": "calc-user", "members": ["user:spiffe://mesh.example/workload/calc-client"] }
  ]
}
```

## 3. What `run.sh` verifies

1. **Direct enrollment (`--jwt-path`):** `calc-client` enrolls without any
   bootstrap token; `rogue` is refused (`403`); a `calc-client` JWT-SVID with
   `aud: other-service` is refused (`401`).
2. **Shared-node token exchange (`mcp://calc`):** `calc-client` succeeds
   (`200`); `rogue`, wrong-audience JWT-SVIDs, and the shared node's own API
   token are refused (`403`).
3. **Expiry and renewal:** a short-lived JWT-SVID (20s TTL) succeeds before
   `exp`, fails once expired (`403`), and succeeds again as soon as a newly
   minted JWT-SVID is presented (`200`).

## Production boundaries

- **TLS for OIDC discovery:** `allow_insecure_scheme = true` and `http://` in
  `oidc-discovery-provider.conf` are for this local Docker example only. In
  production, serve `oidc-discovery-provider` over HTTPS with a trusted
  certificate and point `--workload-issuer` at the `https://` URL.
- **Workload attestation and rotation:** `run.sh` calls `spire-server jwt mint`
  so the example stays self-contained without host Docker-socket privileges. In
  production, run `spire-agent` with a node/workload attestor and pair
  `agentmesh-node --jwt-path` with [`spiffe-helper`](../headless-enrollment/#spiffe--spire-spiffe-helper---jwt-path)
  so JWT-SVIDs are fetched from the Workload API and rotated automatically
  before expiry.
- **Cached exchanged credentials:** removing a policy binding blocks newly
  exchanged tokens after policy sync (`--control-plane-sync-interval`), while
  already-exchanged credentials remain valid until their `exp`.
