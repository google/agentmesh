# Native Signed Egress (RFC 9421, Web Bot Auth & UCP)

This example runs **Web Bot Auth (WBA)** and **Universal Commerce Protocol (UCP `2026-08-25`, REST + MCP)** live against `https://flowers.ucpsandbox.com` using **only stock `agentmesh-one` and `agentmesh-node` binaries** — zero sidecars, zero external plugins, and zero secrets in the calling agent.

## How It Works

One `EgressDestination` in [`policy.json`](policy.json) wires three native Agent Mesh primitives together:

1. **Outbound RFC 9421 Signing (`signing`):** `agentmesh-node` signs outbound HTTP requests with an `ES256` or `Ed25519` PEM key from `--secrets-dir`, computes RFC 9530 `Content-Digest`, passes `tag` verbatim, and emits `Signature-Agent` from `key_directory_url` (`{{ingress_url}}/.well-known/http-message-signatures-directory`).
2. **Signed Read-Only DHT Ingress Documents (`publish_public_key` + `ingress_documents`):** The PEP signs `.well-known/jwks.json`, pre-signed `.well-known/http-message-signatures-directory`, and templated `.well-known/ucp-profile.json` with its Ed25519 libp2p identity key and publishes them into the Kademlia directory. Routers verify and serve them over HTTPS at `/ingress/<peer_id>/.well-known/...` with **zero inbound stream to the PEP node**.
3. **Stateless Declarative Transforms (`transforms`):** Injects `UCP-Agent`, defaults `Idempotency-Key`, and stamps `params.arguments.meta["ucp-agent"].profile` on UCP MCP `tools/call` payloads before `Content-Digest` and RFC 9421 signing.

## Run Live Against `flowers.ucpsandbox.com`

```bash
make build
TUNNEL=cloudflare ./development/examples/egress-commerce/run.sh
```

Omit `TUNNEL=cloudflare` to run against loopback ingress only.

## Record the Documentation Video

```bash
./development/examples/egress-commerce/record.sh
```

Publishes `site/static/demo-signed-egress.mp4`.

## External Adapter: PAP 1.0 (Poppy)

Protocols that require **stateful per-user OAuth token vaults and interactive human browser redirects (`/oauth/callback`)** — such as [Personal Agent Protocol (PAP 1.0 / Poppy)](https://personalagentprotocol.org/) — intentionally live outside stateless `agentmesh-node`. Reference Go packages for running PAP 1.0 as an external adapter behind `egress://` `target_url` + `forward_context` live under [`external-pap/`](external-pap/README.md).
