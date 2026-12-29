---
title: "Node API"
linkTitle: "Node API"
weight: 7
aliases:
  - /docs/development/testnet-validation/
---

The local API that `agentmesh-node run` serves to agents, gateways, and scripts on
the same machine or cluster. It is available on TCP (`--bind-addr`, default
`127.0.0.1:8080`) and on a Unix socket (`--socket-path`, default
`<data-dir>/agentmesh.sock`). The Envoy `ext_authz` and `ext_proc` endpoints are
served on the same listeners.

## Authentication

| Listener | Requirement |
|---|---|
| TCP (`--bind-addr`) | `X-Mesh-Authentication: Bearer <token>` on every request, or a client certificate when `--tls-ca` is set. Every route except the proxy path `/mesh/{peer-id}/...` also accepts `Authorization: Bearer <token>`. |
| Unix socket (`--socket-path`) | None required for node-level access (the socket has mode `0600`). A caller may still pass an Agent Mesh Task Biscuit or platform JWT in `X-Mesh-Authentication` or `Authorization` to scope the request to that caller's identity and task rules. |

The bearer `<token>` accepted by `agentmesh-node` can be:

1. **An ephemeral wrap session token** (`amw_llm_*` for LLM and MCP routes;
   `amw_proxy_*` for HTTP/HTTPS `CONNECT` proxy routes only), minted by
   `agentmesh-node wrap` over `operator.sock` and revoked automatically on
   process exit. Proxy tokens are strictly rejected on LLM, MCP, and UI routes.
2. **The node's static API token** (`--api-token-path` or `AGENTMESH_API_TOKEN`),
   which exercises the node's own enrolled credential.
3. **An Agent Mesh Biscuit** (a Member Biscuit, a Delegated Session Biscuit, or a
   task-attenuated Biscuit with `tar_block` blocks), base64-encoded.
4. **An external platform JWT** (an OIDC ID token, Kubernetes projected service
   account token, or SPIFFE JWT-SVID). On `/mcp`, `/v1/*`, `/mesh/*` (via
   `X-Mesh-Authentication`), and `/egress/*`, `agentmesh-node` exchanges the JWT via
   the control plane's stateless `POST /token/exchange` endpoint (cached until
   expiry) and forwards the resulting Delegated Session Biscuit.

On `/mesh/{peer-id}/{type}/{name}/...`, the `Authorization` header is reserved
exclusively for the destination service's own credential and passes through
untouched; callers of `/mesh/...` pass their Agent Mesh token or platform JWT in
`X-Mesh-Authentication: Bearer <token>`.

When a request on TCP fails authentication with `401 Unauthorized`, `agentmesh-node`
includes `WWW-Authenticate: Bearer resource_metadata="http://<host>/.well-known/oauth-protected-resource"`
per RFC 9728 so standard MCP OAuth 2.1 clients can discover the control plane
Authorization Server.

## Routes

| Route | Auth | Purpose |
|---|---|---|
| `GET /healthz` | none | `200` while the process is up. |
| `GET /readyz` | none | In mesh-only mode, `200` once connected to a router (until then `/readyz`, `/mcp`, `/v1/*`, `/mesh/service/discover`, `/mesh/{peer-id}/...`, and `/mesh/peer/*` answer `503`). In local-first gateway mode (`--gateway` or `gateway.enabled: true`), `/readyz` returns `200` unless the active mode is `mesh` without a router connection, and `/v1/*` and `/mcp` remain available locally. |
| `GET /.well-known/oauth-protected-resource` | none | RFC 9728 OAuth 2.1 Protected Resource Metadata naming the Agent Mesh control plane in `authorization_servers`. |
| `GET /.well-known/oauth-authorization-server` | none | RFC 8414 metadata for this node's token endpoint: the grant types and client authentication methods it accepts. |
| `POST /oauth/token` | token or client assertion | Token endpoint: RFC 8693 token exchange, RFC 7523 client assertion and JWT authorization grants. Every grant returns a Delegated or Task-Attenuated Biscuit. See [Token endpoint (`/oauth/token`)](#token-endpoint-oauthtoken-and-revocation-oauthrevoke). |
| `POST /oauth/revoke` | token, or none when the Biscuit verifies | RFC 7009 Token Revocation: revokes a task Biscuit in this node's local revocation cache. |
| `GET /metrics` | token | Prometheus metrics (`agentmesh_node_*`). |
| `POST /mcp` | token | The MCP server (Streamable HTTP, sessionless: no `Mcp-Session-Id`, `GET` answers `405`). |
| `GET /v1/models` | token | Models visible in the caller's active trust zone across mesh and configured gateway providers. |
| `POST /v1/chat/completions`, `POST /v1/completions` | token | OpenAI Chat Completions inference (native passthrough or cross-dialect translation). |
| `POST /v1/responses`, `POST /responses` | token | OpenAI Responses API inference (Codex CLI and Responses SDKs). |
| `POST /v1/messages`, `POST /v1/messages/count_tokens` | token | Anthropic Messages API inference and token counting (Claude Code and Anthropic SDKs). |
| `POST /v1beta/models/{model}:generateContent`, `:streamGenerateContent` | token | Google Gemini API inference (Gemini CLI and Google GenAI SDKs). |
| `GET /gateway/session-status` | token | Read-only `GatewayStatusResponse` scoped to the caller's wrap session and active trust zone (used by wrapped helpers such as Claude Code `statusLine`). |
| `GET /gateway/session-stats` | token | Read-only `GatewayStatsResponse` scoped to the caller's wrap session and active trust zone. |
| `GET /ui`, `POST /ui/api/*` | operator cookie + CSRF | Local embedded gateway dashboard. Authenticated only via an `HttpOnly; SameSite=Strict` cookie minted over `operator.sock` (`agentmesh-node ui`). Rejects non-loopback `Host` headers on loopback listeners. |
| `GET /mesh/service/discover` | token | Discover services on the mesh. |
| `ANY /mesh/{peer-id}/{type}/{name}[/{path}]` | token | Reverse proxy to one service on one peer. |
| `ANY /egress/{destination}[/{path}]` | token | HTTP proxy to an external destination assigned to this node. See [Egress](#egress). |
| `CONNECT {destination}:{port}` | token | Named TCP tunnel to an `EGRESS_MODE_TCP` destination assigned to this node. |
| `GET /mesh/identity` | token, socket or mTLS only | `IdentityEvidenceResponse`: this node's credential and the control plane keys it trusts. |
| `GET /mesh/peer/{peer-id}/evidence` | token, socket or mTLS only | `PeerEvidenceResponse`: a peer's credential as this node last verified it. |
| `GET /debug/*`, `POST /debug/connect-peer` | token | Operator diagnostics. These answer even when the mesh is unreachable. |

`--metrics-addr` serves `/metrics`, `/healthz` and `/readyz` on a second
listener without authentication, for scrapers that hold no token. Besides
the gauges `/debug/mesh-info` answers on demand, `/metrics` carries
`agentmesh_node_inbound_connections_refused_total{reason}`, the inbound
connections the node turned away before the handshake,
`agentmesh_node_conns_per_source_ip_limit`, the per-address cap they are
read against, and `agentmesh_node_streams_refused_total{scope,protocol}`,
the streams it refused on an admitted connection; see the scalability
guide.

## Token endpoint (`/oauth/token`) and revocation (`/oauth/revoke`)

`POST /oauth/token` takes `application/x-www-form-urlencoded` and accepts
three grant types. Each one ends in a Biscuit: a platform JWT is exchanged at
the control plane's `POST /token/exchange`, a Biscuit is attenuated locally.

| `grant_type` | Subject | Standard |
|---|---|---|
| `urn:ietf:params:oauth:grant-type:token-exchange` | `subject_token` with `subject_token_type` | RFC 8693 token exchange. |
| `client_credentials` | `client_assertion` with `client_assertion_type` | RFC 7523 section 2.2 client authentication. The assertion both authenticates the client and names the subject. |
| `urn:ietf:params:oauth:grant-type:jwt-bearer` | `assertion` | RFC 7523 section 2.1 JWT authorization grant, as produced by OAuth identity chaining. |

| Parameter | Meaning |
|---|---|
| `subject_token` | Token exchange: the input JWT or base64 Biscuit. If omitted when the caller is authenticated (API token, local socket, or `client_assertion`), defaults to that caller's Biscuit, or to the node's own Biscuit. |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:jwt`, `id_token`, `access_token`, or `urn:agentmesh:params:oauth:token-type:biscuit`. |
| `client_assertion`, `client_assertion_type` | A JWT with type `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` or `urn:ietf:params:oauth:client-assertion-type:jwt-spiffe` (a SPIFFE JWT-SVID). Required for `client_credentials`; on any other grant it authenticates the caller. The control plane verifies the JWT against its `--issuer`, `--workload-issuer` and `--allowed-audiences`, so a JWT-SVID must carry one of those audiences. A rejected assertion answers `401 invalid_client`. |
| `assertion` | The JWT authorization grant for `jwt-bearer`. |
| `options` (or `scope` / `resource`) | Optional `TaskAuthorizationRule` as protojson (or space-separated service patterns in `scope`) to append as a `tar_block`. |
| `seal` | Optional (`true` / `1`): seal the returned Biscuit so downstream holders cannot append further blocks. |
| `requested_token_type` | Optional. `urn:ietf:params:oauth:token-type:jwt` with an `egress://<destination>` in `resource` returns a border JWT for that destination in place of a Biscuit. Its holder can exchange it at the cloud provider, so the node returns it only over the Unix socket or to a verified client certificate, as for the upstream credential of `ext_authz` (see the gateway integration below). On any other transport it answers `403`. |

Returns standard RFC 8693 JSON (`access_token`,
`issued_token_type: "urn:agentmesh:params:oauth:token-type:biscuit"`,
`token_type: "Bearer"`, `expires_in`).

`GET /.well-known/oauth-authorization-server` lists these grant types in
`grant_types_supported` and `none`, `private_key_jwt` and `spiffe_jwt` in
`token_endpoint_auth_methods_supported`, so an OAuth client that discovers its
token endpoint can pick the client assertion type it holds.

An OpenShell provider profile that acquires its credential with a
`client_credentials` token grant posts exactly this shape:

```yaml
token_grant:
  grant_type: client_credentials
  token_endpoint: https://agentmesh-node.internal:8080/oauth/token
  client_assertion_type: urn:ietf:params:oauth:client-assertion-type:jwt-spiffe
  jwt_svid_audience: agentmesh-audience
  scopes: ["mcp://github", "inference://*"]
```

`POST /oauth/revoke` accepts `token=<base64-biscuit>` and records its leaf
revocation ID in the node's local revocation cache until the token expires.
When the Biscuit verifies under a trusted control plane key, the node revokes
the Biscuit without authenticating the caller.

## Envoy `ext_authz` and `ext_proc` gateway integration

On the local API listeners, `agentmesh-node` serves:

- **Envoy HTTP `ext_authz` (`/ext_authz`, `/ext_authz/*`)** and **gRPC
  `envoy.service.auth.v3.Authorization/Check`** (also served at the v2 path,
  `envoy.service.auth.v2.Authorization/Check`): evaluates standing Datalog
  policy and any `tar_block` chain on the request. The credential is read
  from `X-Mesh-Biscuit`, or from a Bearer value in `X-Mesh-Authentication` or
  `Authorization`. A Bearer value that is a platform JWT is exchanged at the
  control plane (`POST /token/exchange`) into a delegated Biscuit before
  evaluation; a request with no credential is refused with `401`. The target
  service is taken from `X-Mesh-Target-Service` or from the `/mesh/<peer>/<type>/<name>`
  request path. On `OK`, the response strips any caller-supplied `X-Mesh-*` and
  `X-Peer-Id` headers (`headers_to_remove` on gRPC) and stamps verified
  `X-Mesh-Principal`, `X-Mesh-Roles`, `X-Mesh-Claims`,
  `X-Mesh-Labels`, `X-Mesh-Actor-Node`, `X-Mesh-Origin: mesh-gateway`, and, when the token is
  task-attenuated, `X-Mesh-Task` (the last `TaskAuthorizationRule` as protojson)
  and `X-Mesh-Task-Id`. For mesh-routed targets (`/mesh/...`, `inference://`,
  and remote `mcp://`/`a2a://`/`acp://`/`egress://` services not hosted locally
  on this node), it also stamps a sealed `X-Mesh-Biscuit`; for local
  `mcp://`/`a2a://`/`acp://` backends and local `egress://` targets hosted on
  this node it strips caller auth and omits `X-Mesh-Biscuit` (and for local
  `egress://` with a configured credential broker it injects the brokered
  `Authorization` header), only to a gateway on a trusted transport (see below).
- **Envoy gRPC `envoy.service.ext_proc.v3.ExternalProcessor/Process`**: the
  body-aware gateway processor. It inspects JSON-RPC bodies on MCP `tools/call`
  requests to enforce `operation.allowed_tools` in `TaskAuthorizationRule`
  blocks, strips spoofed inbound `X-Mesh-*` and `X-Peer-Id` headers via
  `remove_headers`, stamps the verified provenance headers above, and injects
  the upstream credential on the same condition.

Inbound mesh streams (`/libp2p-http`) and external router ingress
(`/mesh/ingress/1.0.0`) stamp the same verified `X-Mesh-Principal`,
`X-Mesh-Roles`, `X-Mesh-Claims`, `X-Mesh-Labels`, `X-Mesh-Actor-Node`, and `X-Mesh-Origin`
(`mesh-remote` or `mesh-external-ingress`) headers after stripping inbound
caller values.

The node reads the tool of an MCP `tools/call` from the request body, and from
nothing else. No request header names the tool, because a client can set a
header; the node ignores an `X-Mesh-Mcp-Tool` header. To enforce
`operation.allowed_tools` at the gateway, Envoy must send the body to the node:

- `ext_proc` asks Envoy for the body of a `POST` to an MCP service with a mode
  override. Set `allow_mode_override: true` on the filter.
- `ext_authz` receives the body only when its filter sets `with_request_body`.
  Without a body the node cannot see the tool, so it refuses a `POST` to an
  MCP service from a credential that has `operation.allowed_tools`. A `GET`
  or a `DELETE` carries no call and is decided for the service alone.

These endpoints do not require the node's API token, so an unwrapped
application on the same host can call them too; wrapped coding agents
(`agentmesh-node wrap`) are explicitly blocked from Envoy `ext_authz` /
`ext_proc` routes on `agentmesh.sock`. The node returns the upstream credential
only when the transport authenticates the caller as the gateway:

- the Unix socket (`--socket-path`), or
- the TCP listener with TLS and a verified client certificate (`--tls-cert`,
  `--tls-key` and `--tls-ca`).

On any other transport the node refuses a check that would return the
upstream credential. It answers `403` and logs a warning with the target. It
does not allow the request without the credential. The API token does not
change this, because applications hold it. Checks that return no upstream
credential (`mcp://`, `inference://`, `a2a://`, or an `egress://` destination
with no credential) work on every transport. The same rule applies to a border
JWT from `POST /oauth/token` (`requested_token_type`).

## MCP tools

The `/mcp` endpoint speaks Streamable HTTP and takes `POST` only. The
older SSE transport opens with `GET`, and the node answers that `GET` with
`405`. The server's instructions field tells a client how the tools fit
together. The tools are:

### `get_mesh_info`

No parameters. Returns `peer_id`, `router_peer_id`, `connected_peers`,
`attached_routers` and `local_api_socket`. `attached_routers` are the
routers the node holds, which answer its directory requests;
`connected_peers` is every peer it has a connection with, the routers
among them.

### `list_local_services`

| Parameter | Meaning |
|---|---|
| `type` | Optional filter: `mcp`, `inference`, `a2a`, `egress`, `acp`. |

Services this node publishes.

### `discover_remote_services`

| Parameter | Meaning |
|---|---|
| `type` | Required: `mcp`, `inference`, `a2a`, `egress` or `acp`. |
| `name` | Optional service name. Omit to list every reachable service of the type. |
| `limit`, `offset` | Pagination. Defaults are 20 and 0. |

Each result has `peer_id`, `srv_name`, `srv_description` and
`local_proxy_url`, the proxy path to that provider's service. Service names
are not unique across the mesh. The peer ID identifies the provider. For
`type: inference` the response adds a note that inference is called over
HTTP and not with `call_remote_tool`.

### `find_remote_tools`

| Parameter | Meaning |
|---|---|
| `peer_id` | Restrict the search to one peer. |
| `service_name` | Restrict the search to one service, bare (`code-reviewer`) or namespaced (`mcp://code-reviewer`). |
| `tool_name` | Exact tool name to locate across the mesh (`review_pr`). |
| `intent` | Rank results by words in service/tool names and descriptions. Ignored when `tool_name` is set. |

Returns one row per tool with `peer_id`, `tool_name` (namespaced as
`mcp://service/tool`) and `description`. A peer that could not be
queried appears as a row with an `error` field. The call itself does not
fail.

Intent ranking is lexical: it counts distinct matching words, preferring name
matches when coverage is equal. Matching ignores case, splits punctuation
(including underscores and hyphens), and skips common English function words.
It does not infer synonyms. Ties sort by namespaced tool name, then peer ID.
Nonmatching tools remain after matching tools; error rows remain last. An empty
or function-word-only intent preserves the unranked catalogue order. Peer and
service filters and authorization apply before ranking.

For example, `{"intent":"review pull request","service_name":"code-reviewer"}`
puts `review_pr` ("Review a pull request", three matching words) ahead of
`review_changes` ("Inspect modifications", one matching word in its name),
followed by an unrelated `add_comment` tool. Repeating a word does not increase
its coverage. If no tool matches, all authorized tools are still returned in
tool-name/peer-ID order.
Use `tool_name` for exact lookups.

### `describe_remote_tool`

| Parameter | Meaning |
|---|---|
| `peer_id` | Required. |
| `tool_name` | Required, namespaced as returned by `find_remote_tools`. |

Returns `description`, `input_schema` and `output_schema`.

### `call_remote_tool`

| Parameter | Meaning |
|---|---|
| `peer_id` | Required. |
| `tool_name` | Required, namespaced. |
| `arguments` | Object matching the tool's `input_schema`. |
| `required_labels` | `key=value[,key=value]`. The call is refused unless the peer's credential attests every one of them. |

Returns the tool's result content. If the caller authenticated with a
Delegated or Task-Attenuated Biscuit, `agentmesh-node` forwards that Biscuit on the
mesh stream so the provider enforces the caller's roles and `tar_block` tool
restrictions. A policy denial comes back as a tool error that the caller can
read, not as a transport failure. For an HTTP `target_url` backend, the provider
node stamps verified caller identity headers on every request to the backend,
matching the behavior of the `/mesh/<peer>/mcp/<service>` HTTP proxy path (see
[Verified identity headers on published service backends](#verified-identity-headers-on-published-service-backends)).

### Read-only gateway MCP tools

In gateway mode, `/mcp` always exposes three read-only, trust-zone-scoped
observability tools (and hides the six remote mesh tools above whenever the
caller's session is in `public` or `offline` mode):

- **`get_gateway_status`**: returns `GatewayStatusResponse` (active trust-zone
  mode, pinned provider/model, last served backend, and visible providers;
  private peer IDs and control-plane URL are stripped in `public`/`offline`
  modes).
- **`list_inference_providers`**: returns model IDs reachable in the caller's
  trust zone.
- **`get_usage_stats`**: accepts optional `since` (default `"24h"`) and
  `group_by` (`provider`, `model`, `zone`, `daily`, `blocks`) and returns
  `GatewayStatsResponse` scoped to the caller's session and trust zone.

### When the node has no credential

A node that starts without a credential and without a way to enroll serves
a reduced MCP server with one tool, `get_login_instructions`, and one
prompt, `help_user_login`. Both tell the client to run `agentmesh-node join`.

## Service discovery over HTTP

`GET /mesh/service/discover?type=mcp[&name=calculator][&limit=20&offset=0][&timeout=10s]`
returns the same JSON array as `discover_remote_services`. With
`&stream=true` or `Accept: text/event-stream`, results arrive as
server-sent events as they are found, and the stream ends with
`event: done`.

## The proxy path

```text
/mesh/<peer-id>/<type>/<name>/<path...>
```

The node verifies the peer's credential: that it is an enrolled node, that
its role grants serving `<type>://<name>` (`allowed_publish`), and, if set,
the operator's `egress.require_labels`. A peer whose credential does not
grant the service is refused with `403`, whatever the directory said about
it. It then opens an authenticated stream (presenting the
caller's Task Biscuit when one was supplied in `X-Mesh-Authentication`) and
forwards the request to `/<type>/<name>/<path>` on the peer, which proxies it
to the backend. Headers pass through, including `Authorization`. Paths that
contain `..` are refused. For an `mcp` service, `<path>` is empty and the
request body is the JSON-RPC message. For `inference`, `<path>` is `v1/models`
or `v1/chat/completions`. For `a2a`, `<path>` is whatever the agent serves,
and `.well-known/agent-card.json` is rewritten for the mesh.

| Header | Effect |
|---|---|
| `X-Mesh-Required-Labels: k=v[,k=v]` | Forward only to a peer whose credential attests every listed pair. Otherwise `403`. Removed before forwarding. Also honoured on `/v1/chat/completions`, `/v1/completions` and `CONNECT`. On `/egress/*` this node is the provider, so it checks its own labels. |

### Verified identity headers on published service backends

When callers invoke a published `target_url` service (`mcp`, `a2a`, `acp`, or `inference`) — through the HTTP proxy path (`/mesh/<peer-id>/<type>/<name>`), router external ingress, or MCP progressive discovery tool calls (`call_remote_tool` over `/mesh/mcp/1.0.0`) — the provider node authenticates the caller and attaches transport-verified identity headers to the HTTP requests forwarded to the service's `target_url`:

| Header | Meaning | Example |
|---|---|---|
| `X-Peer-Id` | The libp2p peer ID of the immediate calling node. | `12D3KooW...` |
| `X-Mesh-Origin` | Provenance indicator (`mesh-remote` for in-mesh calls, `mesh-external-ingress` on external edge ingress, `mesh-gateway` on Envoy `ext_authz`). | `mesh-remote` |
| `X-Mesh-Actor-Node` | Peer ID of the initiating actor node (or caller's node peer ID). | `12D3KooW...` |
| `X-Mesh-Principal` | Attested primary principal from the verified Biscuit (email, username, or node identifier). | `alice@example.com` |
| `X-Mesh-Roles` | Comma-separated list of mesh roles granted in the caller's verified Biscuit. | `developer,operator` |
| `X-Mesh-Claims` | Comma-separated `key=value` pairs of verified custom claims. | `dept=platform,tier=gold` |
| `X-Mesh-Labels` | Comma-separated `key=value` pairs of verified node labels. | `env=prod,region=us-central1` |
| `X-Mesh-Task` | On in-mesh `/libp2p-http`, `/mesh/mcp/1.0.0`, and external edge ingress: the active `TaskAuthorizationRule` name if the caller's credential is task-attenuated. On Envoy `ext_authz`: protojson-encoded `TaskAuthorizationRule` (with the rule name in `X-Mesh-Task-Id`). | `tasks/code-review` |

#### Supported backend types
These headers are delivered only to HTTP `target_url` backends (across `mcp`, `a2a`, `acp`, and `inference` service types). Stdio/command backends (`command`) run as local subprocesses and do not receive HTTP headers.

#### Privacy boundary and `forward_context`
The loopback / `forward_context` privacy boundary applies consistently across all published `target_url` service types (`mcp`, `a2a`, `acp`, and `inference`) to prevent accidental leakage of internal identity claims, roles, and labels to external third-party endpoints:
- **Loopback backends** (`127.0.0.1`, `localhost`, `::1`): Verified identity headers (including `X-Peer-Id` and `X-Mesh-Origin`) are stamped and forwarded automatically by default.
- **Non-loopback (external) backends**: All `X-Mesh-*` and `X-Peer-Id` headers are stripped by default. External destinations receive verified identity headers only if `forward_context: true` is explicitly configured on the service entry in `agentmesh-node.yaml`.
- **Contrast with `egress` (`EgressDestination.forward_context`):** Unlike published service backends, `egress://` destinations configured in the mesh policy never auto-forward identity headers on loopback and omit `X-Peer-Id` and `X-Mesh-Origin` even when `forward_context: true` (see [Egress destinations](../policy/#egress-destinations)).

#### Security guidance for backend authors
- **Anti-spoofing:** The provider node strictly strips any caller-supplied `X-Mesh-*` and `X-Peer-Id` headers on inbound requests before stamping verified identity attributes.
- **Trust verified headers:** Backend authors should always inspect the verified headers above (particularly `X-Mesh-Actor-Node`, `X-Mesh-Principal`, and `X-Peer-Id`) rather than relying on unauthenticated caller names passed in tool arguments or payload parameters.

### Talking MCP through the proxy

An MCP session with a remote service, without using the node's own tools:

```bash
SOCK=~/.config/agentmesh/agentmesh.sock
URL=http://localhost/mesh/<peer-id>/mcp/everything

# initialize; the Mcp-Session-Id response header identifies the session
curl -si --unix-socket $SOCK $URL \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}'

# subsequent calls carry the session id
curl -s --unix-socket $SOCK $URL \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H 'Mcp-Session-Id: <id from above>' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
```

Over TCP, add `-H "X-Mesh-Authentication: Bearer $AGENTMESH_API_TOKEN"` and use
`http://127.0.0.1:8080` as the base URL.

### Talking A2A through the proxy

An A2A client starts from the agent card. Fetched through the proxy path,
the card comes back regenerated: its interface URL is the proxy path
itself, so a stock client sends `message/send` there without changes:

```bash
curl -s --unix-socket $SOCK \
  http://localhost/mesh/<peer-id>/a2a/triage/.well-known/agent-card.json
```

The official [`a2a` CLI](https://github.com/a2aproject/a2a-cli) (v0.3.0 or
later) is such a client. It speaks TCP only, so the token travels as a
service parameter, set through the environment to keep it off the command
line; `X-Mesh-Required-Labels` goes in the same variable, comma-separated:

```bash
CARD=http://127.0.0.1:8080/mesh/<peer-id>/a2a/triage/.well-known/agent-card.json
export A2ACLI_SVC_PARAM="X-Mesh-Authentication=Bearer $AGENTMESH_API_TOKEN"
a2a card get $CARD
a2a send -a $CARD "hello"
```

## Inference

`/v1/models` collects the model list of every reachable `inference` provider
(cached for 30 seconds) and returns the union. `owned_by` on each entry is
the peer that serves the model. A completion request names a model, and the
node picks a provider that serves it. It prefers a local provider.
Otherwise it rotates among the remote providers that serve the model, and
skips one that failed recently. A remote provider must attest the labels the
caller required and the operator's floor before the node sends it the
request. A model that no provider lists answers `404`.

```bash
curl -s --unix-socket $SOCK http://localhost/v1/models

curl -s --unix-socket $SOCK http://localhost/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"<model-id>","messages":[{"role":"user","content":"hi"}]}'
```

Any OpenAI SDK works with `base_url` set to `http://127.0.0.1:8080/v1` and
the API token, Task Biscuit, or platform JWT as `api_key`. The node accepts
the token in `Authorization` here and removes it. An `Authorization` header
that is not the token is the backend's credential, and the node forwards
it. Streaming responses are passed through. One provider can also be
addressed directly, at `/mesh/<peer-id>/inference/<name>/v1/chat/completions`.

### Usage metering

For inference services backed by a shared upstream, the provider node meters usage per authenticated caller peer ID and service name on `/metrics`:

| Metric | Labels | Meaning |
|---|---|---|
| `agentmesh_node_inference_requests_total` | `peer_id`, `service` | Total inference requests served by this node. |
| `agentmesh_node_inference_request_bytes_total` | `peer_id`, `service` | Request body bytes received from the caller. |
| `agentmesh_node_inference_response_bytes_total` | `peer_id`, `service` | Response body bytes sent to the caller, including streamed SSE chunks. |
| `agentmesh_node_inference_tokens_total` | `peer_id`, `service`, `model`, `token_type` | Prompt and completion tokens (`token_type="prompt"` or `"completion"`) reported by the upstream provider. |

Attribution uses the transport-authenticated caller's peer ID (or `"unknown"` when caller identity cannot be verified). Request and response payloads (prompts, completions, tool arguments) are never recorded. Discovery probes (`GET /v1/models`) are excluded from these metrics so that request and byte counters strictly reflect actual inference invocations.

## Egress

`/egress/<destination>/<path>` reaches an external HTTP destination that the
control plane assigned to this node (an entry of the
[egress section](../policy/#egress-destinations) of the mesh policy whose
`served_by` selects it). The node is the HTTP origin:

1. It authorizes the request against the caller's Biscuit (or the node's own
   credential for local socket calls), evaluating standing Datalog policy and
   any appended `TaskAuthorizationRule` (`tar_block`) chain against `service`,
   `method`, `path`, `host`, and `port`.
2. It strips the caller's `Authorization`, `Cookie`, `X-Mesh-*`, and
   `X-Forwarded-*` headers (unless `forward_context` is set for an operator
   inspection chain).
3. It runs any configured [content inspectors](../policy/#content-inspection)
   (`model_armor`, `ext_proc`) before injecting secrets.
4. It brokers the upstream credential via `CloudTokenExchanger` (`static_secret`,
   `oidc_federation` via `POST /sts/token`, `aws_assume_role`, or
   `platform_identity`), injects `Authorization: Bearer ...`, and forwards the
   request to `target_url` (preserving `Host: <destination>` when
   `preserve_host` is enabled).

```bash
curl -s --unix-socket $SOCK "http://localhost/egress/api.github.com/repos/acme/dubbing/pulls?state=open"
```

`403` is a policy or inspection decision (`Proxy-Status: agentmesh-node; error=http_request_denied`).
`404` is a destination the control plane did not assign to this node
(`error=destination_not_found`). A destination whose broker cannot obtain a
credential answers `502` with `error=proxy_configuration_error`. The same
destination is reachable from another mesh member at
`/mesh/<peer-id>/egress/<destination>/<path>` on that member's node, authorized
on the caller's Biscuit.

### Named TCP tunnels (`CONNECT` and `agentmesh-node forward`)

For destinations with `mode: EGRESS_MODE_TCP` and an allowed `ports` list, the
node accepts HTTP `CONNECT <destination>:<port>` on its local listener and
verifies that the TLS `ClientHello` SNI matches `<destination>` (and does not
use Encrypted Client Hello) before splicing the stream to the remote egress
node. Clients that do not speak `CONNECT` can use `agentmesh-node forward`:

```bash
agentmesh-node forward egress://pg.internal.example:5432 127.0.0.1:15432
```

## Identity evidence

`GET /mesh/identity` returns `IdentityEvidenceResponse` as protojson:
`peer_id`, `biscuit` (the credential, base64), `biscuit_expire_time`,
`control_plane_url`, `trusted_control_plane_keys` (Ed25519 SPKI DER, base64)
and `check_time`. `GET /mesh/peer/{peer-id}/evidence` returns
`PeerEvidenceResponse` for a peer that the node has authenticated. Its
fields are `peer_id`, `biscuit`, `verifying_key` (the trusted key the
credential verified under), `roles`, `labels`, `expire_time`,
`revocation_ids` and `check_time`. Both refuse plain TCP. They are reachable
only over the Unix socket or over an mTLS-verified connection, because this
material is meant for the node's owner and for auditors, not for agents.

## Operator socket (`operator.sock`)

Mutating gateway controls are served exclusively on the operator-only Unix
domain socket (`--operator-socket-path`, default `<data-dir>/operator.sock`,
mode `0600`) and are never mounted on TCP. Every connection is verified against
the daemon owner's UID/SID and process ancestry tree (`SO_PEERCRED` on Linux,
`LOCAL_PEERPID` on macOS, `SIO_AF_UNIX_GETPEERPID` + Toolhelp snapshot on
Windows) so wrapped coding agents and their child processes
are rejected with `403`. All request and response payloads use strict protojson
of the messages in `api/agentmesh.proto`.

| Route | Request / Response | Purpose |
|---|---|---|
| `GET /gateway/status` | `GatewayStatusResponse` | Active mode, effective policy, mesh status, providers, and active wrap sessions. |
| `POST /gateway/route` | `SetGatewayRouteRequest` → `GatewayStatusResponse` | Switch mode, `both` preference, or provider/model pin (globally or per `session_id`). |
| `GET /gateway/stats` | `GatewayStatsResponse` | Query local usage ledger (`?since=&group_by=&zone=&session=`). |
| `GET /gateway/events` | `GatewayRecentEventsResponse` | Recent metered gateway request events (`?limit=&zone=`). |
| `POST /gateway/usage/reset` | `204 No Content` | Clear local SQLite usage history. |
| `POST /gateway/mesh/attach` | `GatewayMeshAttachRequest` → `GatewayStatusResponse` | Hot-attach a live mesh session into the running gateway daemon. |
| `POST /gateway/mesh/detach` | `GatewayStatusResponse` | Detach the mesh session while keeping local/public routing running. |
| `POST /gateway/sessions` | `CreateWrapSessionRequest` → `CreateWrapSessionResponse` | Mint ephemeral `amw_llm_*` (and optional `amw_proxy_*`) wrap session tokens. |
| `POST /gateway/sessions/{id}/pid` | `BindWrapSessionPIDRequest` (`pid`) → `204 No Content` | Register wrapped child PID for operator-socket ancestry blocking. |
| `GET /gateway/sessions/{id}/hold` | streaming `text/plain` | Crash-proof control pipe: closing this connection immediately revokes the session. |
| `DELETE /gateway/sessions/{id}` | `204 No Content` | Revoke a wrap session immediately. |
| `POST /gateway/ui-session` | `GatewayUISessionResponse` | Mint a short-lived operator token and `/ui` URL. |
| `GET /acp/status` | `ACPStatusResponse` | Active ACP services, detected coding agents, and supervised sessions. |
| `POST /acp/pair` | `ACPPairRequest` → `ACPPairResponse` | Mint a browser/phone pairing deep link (and optional single-use pair code) for an ACP service. |
| `POST /acp/serve` | `ACPServeRequest` → `ACPServeResponse` | Register an ad-hoc directory-scoped ACP supervisor service on the mesh. |
| `GET /acp/serve/{name}/hold` | streaming `text/plain` | Crash-proof control pipe: closing this connection unregisters the ad-hoc ACP service. |
| `DELETE /acp/serve/{name}` | `204 No Content` | Unregister an ad-hoc ACP supervisor service immediately. |

## Debug

`GET /debug/mesh-info`, `GET /debug/connectivity`, `GET /debug/network-info`,
`GET /debug/peer-addrs?peer_id=`, `GET /debug/token-info`, `GET /debug/logs`
and `POST /debug/connect-peer` report and probe the node's view of the mesh
for troubleshooting, and answer even while the mesh is unreachable.
`mesh-info` lists the routers the node holds (`attached_routers`) next to
every peer it is connected to; `network-info` lists the addresses the node
listens on, the ones it announces, and the ones in the records it last
announced to the directory (`directory_addresses`), which follow the
announced ones at the next announcement pass; `peer-addrs` is where the
directory says a peer is reached, looked up and not dialed. `agentmesh-node
debug` on the command line wraps them. Their output is not stable across
releases.
