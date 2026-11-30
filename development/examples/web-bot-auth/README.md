# Web Bot Auth signing at the egress node

Sites and CDNs increasingly let an automated client in only when the request
carries a Web Bot Auth signature: an HTTP Message Signature (RFC 9421) whose
key the site finds through the `Signature-Agent` header
([draft-ietf-webbotauth-httpsig-protocol](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/)).
This example signs every request an egress node forwards to a destination,
so agents behind the mesh reach those sites without holding the signing key.

The signature says which operator's agents sent the request. It is not a task
credential and says nothing about what a caller may do, so it does not take
the destination's `broker` slot. It runs as an `ext_proc` inspector instead,
next to whatever broker the destination already uses. Here that broker is
`oidc_federation`, so the site receives both the operator's signature and a
short-lived federated `Authorization` token.

```mermaid
flowchart LR
  Agent["Agent"] -->|"egress://shop.example"| Node["agentmesh-node<br/>(policy, then inspectors, then broker)"]
  Node <-->|"ext_proc gRPC"| Signer["signer<br/>(holds the Ed25519 key)"]
  Node -->|"border JWT"| STS["Provider STS<br/>(RFC 8693)"]
  Node -->|"Signature-Agent, Signature-Input, Signature<br/>+ Authorization"| Site["shop.example"]
  Site -.->|"fetches keys"| Dir["Key directory<br/>(Signature-Agent URL)"]
```

## The destination

Everything is in the mesh policy ([`policy.json`](policy.json)):

```json
{
  "name": "shop.example",
  "served_by": ["site=edge"],
  "broker": {
    "oidc_federation": {
      "token_endpoint": "https://sts.googleapis.com/v1/token",
      "audience": "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/agents/providers/agentmesh"
    }
  },
  "inspection": {
    "inspectors": [
      {
        "ext_proc": {
          "target": "unix:/run/agentmesh/wba-signer.sock",
          "processing_mode": { "response_header_mode": "SKIP" }
        }
      }
    ]
  }
}
```

Why this works with no change to the node:

- Inspectors run before the broker injects `Authorization`, so the signer
  never sees the federated token, and the signature does not cover it.
- The node lets an inspector set any header except `Authorization`, `Host`,
  `Cookie`, `X-Mesh-*` and `X-Forwarded-*`. `Signature-Agent`,
  `Signature-Input` and `Signature` reach the forwarded request.
- The processor receives `:authority` as the destination name, which is the
  `Host` the site sees. If `target_url` sends the request somewhere else, such
  as an operator inspection chain, set `preserve_host: true` so the site still
  sees the destination name; otherwise `@authority` will not match.
- `failure_mode_allow` defaults to `false`. If the signer is down, the node
  fails the request with `502` instead of sending an unsigned request.
- `response_header_mode: SKIP` saves the response round trip; the signer has
  nothing to do on responses.

Policy stays on the destination name: a caller still needs the
`egress://shop.example` grant and passes the same method, path and task checks
as before.

## The signer

[`signer`](signer) is a small Envoy external processor. It uses only the
standard library for the cryptography and the gRPC and Envoy packages the
node already depends on.

```sh
go build -o signer ./development/examples/web-bot-auth/signer

# A key, readable by the owner only. openssl genpkey -algorithm ed25519 also works.
./signer -generate-key /etc/wba/signing-key.pem

# The key directory to publish at the Signature-Agent URL.
./signer -key /etc/wba/signing-key.pem -directory

./signer -listen unix:/run/agentmesh/wba-signer.sock \
  -key /etc/wba/signing-key.pem \
  -signature-agent https://agents.example.com/.well-known/http-message-signatures-directory
```

Publish the `-directory` output over HTTPS at the `-signature-agent` URL with
media type `application/http-message-signatures-directory+json`. Sites fetch
the key from there.

On each request it sets:

```text
Signature-Agent: sig1="https://agents.example.com/.well-known/http-message-signatures-directory"
Signature-Input: sig1=("@authority" "signature-agent";key="sig1");created=1767225600;expires=1767225660;keyid="<JWK thumbprint>";nonce="<random>";tag="web-bot-auth"
Signature: sig1=:<Ed25519 signature>:
```

Things to know:

- The key is read from a file on the signer's host. It never appears in the
  policy, a flag value or a log line; the banner names the file and the keyid.
- The signer serves plaintext gRPC. Run it on a Unix socket or loopback next
  to the node. A signer on another host needs TLS in front of it, which the
  node supports through `ext_proc.ca` and `ext_proc.client_certificate`.
- It signs the minimum the draft requires, `@authority` and the
  `Signature-Agent` member. Such a signature is valid for any request to that
  site until it expires, so `-validity` defaults to one minute. Covering
  `@method` or `@path` as well is a small change in `signer.go`.
- A `Signature`, `Signature-Input` or `Signature-Agent` the caller sent is
  replaced, so the site only sees the operator's signature.
- To rotate the key, publish the new key in the directory next to the old one,
  restart the signer with the new key, then remove the old one.

## Run it

[`run.sh`](run.sh) runs the whole setup on loopback: `agentmesh-one`, one
egress node, the signer, and [`demo-site`](demo-site), which plays both the
provider STS and a shop that refuses unsigned bots.

```sh
cd development/examples/web-bot-auth
./run.sh
```

```text
== An agent calls egress://shop.example through the node
  PASS  shop verified the operator's signature                         keyid ...
  PASS  oidc_federation token arrived alongside the signature          Authorization: Bearer ...
  PASS  a caller's own Signature-Agent is replaced                     200

== Without the mesh, or without the signer
  PASS  unsigned request straight to the shop is refused               403
  PASS  signer down: the node fails the request closed                 502

All checks passed.
```

Ports `18890` to `18893` are used; override them with `CP_PORT`, `NODE_PORT`,
`SIGNER_PORT` and `SITE_PORT`.

The signer's tests check the signature base against the Ed25519 test vector in
the draft, and drive the processor through the node's own ext_proc client:

```sh
go test ./development/examples/web-bot-auth/...
```
