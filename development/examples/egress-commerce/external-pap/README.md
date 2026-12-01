# External PAP 1.0 (Poppy) Adapter Packages

This directory holds reference Go packages for integrating [Personal Agent Protocol (PAP 1.0 / Poppy)](https://personalagentprotocol.org/) as an **external stateful adapter** behind an Agent Mesh `EgressDestination` (`target_url` + `preserve_host: true` + `forward_context: true`).

## Why PAP 1.0 Is External (Not Embedded in `agentmesh-node`)

`agentmesh-node` is intentionally stateless: it handles RFC 9421 signing, declarative transforms, and read-only signed DHT documents natively without a user database. By contrast, PAP 1.0 requires:

1. **Persistent per-`(principal, company)` state:** Random opaque pairwise `sub` identifiers, per-user delegated `ES256` keys (`poppy_dlg`), DPoP-bound OAuth 2.1 access/refresh tokens, and PKCE `state` storage.
2. **Interactive human browser callbacks:** Signed-in merchant actions require a one-time human OAuth consent flow returning to `GET /oauth/callback`.
3. **Multi-roundtrip OAuth state machines:** PRM/AS discovery, `private_key_jwt` token exchange, and automatic `401` + `DPoP-Nonce` retries.

## Packages

- [`oauthdpop/`](oauthdpop/oauthdpop.go): RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server discovery (with mandatory `protected_resources` binding and SSRF-safe dialing), OAuth 2.1 CIMD, PKCE `S256`, `ES256` `private_key_jwt`, RFC 9207 `iss` enforcement, RFC 7009 revocation on re-consent, singleflight refresh, and RFC 9449 DPoP with `use_dpop_nonce` retry and per-`(principal, issuer)` isolation.
- [`pap/`](pap/pap.go): `/.well-known/poppy.json` discovery, `poppy-delegation+jwt` + `Poppy-Session` signing (per-`(principal, company)` pairwise `sub` and per-`(principal, company, task)` `sid`), RFC 9421 operator signatures (reusing `github.com/google/agentmesh/internal/httpsig`), fail-closed `HopToken` and `AuthenticateCallback` (anti-login-CSRF), `401` → `interaction_required` translation, and `/agent.json`, `/jwks.json`, `/oauth/callback` handlers.

> **Production note:** `NewProxy` fails closed unless both `HopToken` (authenticating the hop from `agentmesh-node`) and `AuthenticateCallback` (binding browser `/oauth/callback` requests to the authenticated human principal against OAuth login CSRF) are configured. Production deployments must also persist pairwise `(principal, company) -> sub` mappings across restarts per PAP §5.1.

Run unit tests:

```bash
CGO_ENABLED=1 go test -race ./development/examples/egress-commerce/external-pap/...
```
