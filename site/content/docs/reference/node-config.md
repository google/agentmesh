---
title: "Node configuration file"
linkTitle: "Node configuration"
weight: 5
aliases:
  - /docs/user/node-configuration/
---

`agentmesh-node.yaml` declares what a node is (labels), what it publishes
(services), what it requires from callers (attenuation), what it requires
from providers (egress), how its local multi-protocol LLM gateway routes
requests (`gateway`, `workspaces`), and how its local ACP coding-agent
supervisor runs (`acp`). Both `agentmesh-node join` and `agentmesh-node run` read it from
`--config`, by default `./agentmesh-node.yaml`. A missing file means an empty
configuration. Unknown keys are an error, because a typo under `attenuation`
would otherwise weaken the node without notice.

```yaml
version: "v1alpha1"

labels:
  region: eu-west-1
  team: platform

services:
  - type: mcp
    name: code-reviewer
    description: "Reviews diffs"
    target_url: "http://127.0.0.1:7777/mcp"
  - type: mcp
    name: filesystem
    command: ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/srv/docs"]
    env:
      NODE_OPTIONS: "--max-old-space-size=256"
  - type: inference
    name: vllm
    target_url: "http://127.0.0.1:8000"
    target_auth_path: /etc/agentmesh/vllm-key
  - type: a2a
    name: triage
    target_url: "http://127.0.0.1:9999"

attenuation:
  rules:
    - 'maintenance(true) <- time($t), $t > 2026-12-31T00:00:00Z;'
  checks:
    - 'check if label("team", "platform");'
  policies:
    - 'deny if service("mcp", "filesystem"), group("contractors");'
    - 'deny if maintenance(true);'

egress:
  require_labels:
    jurisdiction: eu
```

## `version`

`"v1alpha1"`, or omitted (read as `v1alpha1`). A node refuses a version it
does not know.

## `labels`

A map of `key: value`, at most 64 entries. Keys are 1 to 63 characters from
`[a-zA-Z0-9_.-]`. Values are non-empty and at most 255 characters. Values
contain no `,` or `=`, because the wire form is a comma-separated `key=value`
list. Values also contain no `"`, `\` or control characters, because the
control plane writes the value into Datalog. A malformed label, or more than
64 labels, stops the node at start.

Labels are sent at enrollment. The control plane writes them into the node's
credential as `label(key, value)` facts, but only if a role the node holds
allows them through `allowed_labels`. A label that the role does not permit
fails the enrollment. Changing labels requires a new enrollment. Matching is
exact and case-sensitive.

## `services`

A list. Each entry has these keys:

| Key | Required | Meaning |
|---|---|---|
| `type` | yes | `mcp`, `inference`, `a2a`, or `acp`. `acp` services cannot set `ingress:` (they are private to the mesh) and are typically managed via the top-level [`acp`](#acp) block or `agentmesh-node acp serve`. `egress` is refused here: a destination outside the mesh is assigned to nodes by the control plane, in the [egress section](../policy/#egress-destinations) of the mesh policy. |
| `name` | yes | Dot-separated labels, each 1 to 63 characters of `[a-zA-Z0-9_-]` with no leading `-` (`db-reader`, `build.runner`). The node checks the name as a [service pattern](../policy/#service-patterns), so a wildcard form or a `/path` suffix passes too. A name serves one type. The node refuses a second type under the same name. A later entry with the same name and type replaces the earlier one. Policy grants refer to `type://name`. |
| `description` | no | Shown in discovery results and in the console. |
| `target_url` | `mcp`: this or `command`; `inference` and `a2a`: yes | Backend URL that the node proxies to. Embedded credentials (`http://user:pass@`) are refused. |
| `command` | `mcp` only: this or `target_url` | Argument vector of a subprocess that speaks MCP over stdio. The node starts and supervises it. |
| `env` | no | `command` only. Environment for the subprocess. |
| `target_auth_path` | no | `target_url` only. File whose contents the node presents to the backend: a bare token as `Authorization: Bearer <token>`, or `user:pass` as HTTP Basic. Read once at start, never logged or advertised. It overrides any `Authorization` header that a caller sent. |
| `ingress` | no | Exposes an `a2a`, `mcp` or `inference` service on router HTTP ingress (`<ingress_url>/<peer_id>/<type>/<name>`), subject to the node's `allowed_ingress` role ceiling. Subkeys: `auth_mode` (`edge`, the default, or `passthrough`) and `allow` (optional list of `PolicyBinding.members` patterns narrowing `edge` callers). See the [external ingress guide](../../guides/external-ingress/). |
| `forward_context` | no | `target_url` only. Node-local outbound proxy setting (not advertised in discovery or sent to the control plane) to forward verified caller identity headers (`X-Mesh-Principal`, `X-Mesh-Roles`, `X-Mesh-Claims`, `X-Mesh-Labels`, `X-Mesh-Actor-Node`, `X-Mesh-Task`, `X-Peer-Id`, `X-Mesh-Origin`) to non-loopback `target_url` destinations. Loopback destinations receive them automatically by default. (Unlike `EgressDestination.forward_context`, which never auto-forwards on loopback and omits `X-Peer-Id` and `X-Mesh-Origin`.) |

Rules by type:

- **`mcp`**: `command` or `target_url`. When both are set, the node uses
  `target_url` and ignores `command` and `env`. A `target_url` must be a
  Streamable HTTP MCP endpoint.
- **`inference`**: `target_url` only. It must be the root URL of the backend
  without `/v1`. The node adds the prefix. Callers reach the service through
  the node's `/v1` endpoint or at `/mesh/<peer>/inference/<name>/v1/...`.
- **`a2a`**: `target_url` only. The agent card is fetched from
  `/.well-known/agent-card.json` on the backend and served again with mesh
  URLs. The card must use the A2A 1.0 format.

Before an MCP or A2A service is advertised, the node probes the backend
(`--backend-probe-timeout`, 2 seconds). A backend that does not answer is
not advertised, and the log records this. An inference service is
advertised without a probe.

Services exist only through this file and through the control plane's
egress assignments. There is no runtime API that adds a service. An agent
with access to the node's API therefore cannot point the mesh at a new
backend.

## `attenuation`

Local authorization constraints that the node adds to every authorization
decision for inbound mesh, external ingress, and Envoy gateway requests. Raw
Datalog statements (`rules`, `checks`, `policies`) can be combined with
task-scope guardrails (`require_task_scope`, `max_task_ttl`). A trailing `;`
on Datalog statements is optional. Any invalid entry stops the node at start.

| Key | Meaning |
|---|---|
| `rules` | Derive new facts from existing ones: `head(...) <- body(...)`. |
| `checks` | Conditions that must all hold: `check if ...`. A failing check denies the request regardless of any policy. |
| `policies` | `allow if ...` and `deny if ...`, evaluated before the baseline policies. The first matching policy wins. A `deny` here overrides a mesh grant. An `allow` here admits a caller that the mesh did not grant, but never a caller that fails a check. |
| `require_task_scope` | Boolean. When `true`, rejects unattenuated standing credentials (`len(tar_block) == 0`) on non-local inbound mesh, external ingress, and Envoy gateway requests. |
| `max_task_ttl` | Positive Go duration (for example `15m`). Caps the caller credential's remaining effective lifetime (minimum of Block 0 expiration and appended `tar_block` expirations) and implies `require_task_scope: true`. |

Facts available:

| Fact | Source |
|---|---|
| `service($type, $name)` | The request: which service is being called. |
| `time($now)` | Injected at evaluation. |
| `connection_peer_id($id)` | The authenticated peer. |
| `user($sub)`, `email($e)`, `group($g)`, `idp_role($r)` | The caller's standard OIDC identity claims, from its credential. |
| `claim($k, $v)` | Verified OIDC JWT claims attested into the credential by the control plane (from `PolicyBinding.claims` and `PolicyConfig.attested_claims`, including `"iss"` and multi-valued claims such as `amr`). Structurally separate from node-declared `label($k, $v)`. |
| `role($r)` | The caller's mesh roles. |
| `label($k, $v)` | The caller's node-declared labels (bounded by `PolicyRole.allowed_labels`). |
| `node($id)`, `client_peer_id($id)`, `expiration($t)` | The caller's credential binding and expiry. |
| `granted_*`, `http_granted_service_*` | The caller's grants. [Datalog vocabulary](../policy/#datalog-vocabulary) lists them. |
| `target_fact($name, $value)` | This node's own identity facts, for target matching. |
| `method($m)`, `path($p)` | The request, when it is HTTP: the method as received and the path as the backend sees it. On a tunnel, `CONNECT` and an empty path. Absent on a stream that carries no HTTP request. |
| `host($h)`, `port($n)` | The destination of a request for an egress destination. |

The dialect has no `!=`; write a negation with `!`, as in
`deny if method($m), !($m == "GET")`.

## `egress`

| Key | Meaning |
|---|---|
| `require_labels` | A map of `key: value`. Every remote provider that this node sends a request to must have all of these labels attested in its credential, whether or not the caller asked for labels. Same syntax rules as `labels`. |

This is the operator's floor. A caller's `X-Mesh-Required-Labels` header is
checked separately, with the same rule: every pair it names must be attested.
It can add requirements but cannot remove or relax the floor. A floor that
names a label which no provider carries makes the node unable to reach any
provider, which can serve as an egress kill switch. Omit the block for no
floor.

## `gateway`

Configures the local-first multi-protocol LLM gateway, outbound provider
catalog, usage ledger, and cooperative `HTTP_PROXY` egress filter. See the
[Local-first LLM gateway guide](../../guides/llm-gateway/) for examples.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Start gateway mode without requiring `--gateway` on `agentmesh-node run`. |
| `mode` | `public` (detached) / `mesh` (attached) | Default trust-zone mode: `mesh`, `public`, `both`, or `offline` (accepts aliases such as `private`, `enterprise`, `work`, `personal`, `hybrid`, `airgap`). |
| `preference` | `mesh-first` | Routing order when `mode` is `both`: `mesh-first` or `public-first`. |
| `default_provider` | | Optional fallback provider name when a model prefix is omitted. |
| `max_body_mib` | `32` | Maximum LLM request body size in MiB. |
| `providers` | auto-detected presets | List of outbound LLM providers (see below). |
| `usage` | enabled, 30d retention | Controls local SQLite ledger (`disabled`, `retention_days`, custom `pricing` map of `input_per_million` / `output_per_million` / `cache_read_per_million` / `cache_write_per_million`, and private-only `otlp: {endpoint, headers_path, headers, ca_cert_path}`). |
| `egress_proxy` | disabled | Controls `--proxy-all` cooperative HTTP/HTTPS proxy in `public` / `both` modes (`enabled`, `allow_hosts`, `audit_only`). In `mesh` mode, control-plane `egress://` policy governs exclusively. |

Each entry in `gateway.providers` accepts:

| Key | Required | Meaning |
|---|---|---|
| `name` | yes | Unique provider name (no `/`, `:`, whitespace; `mesh` and `auto` are reserved). |
| `protocol` | yes | Upstream wire dialect: `openai-chat`, `openai-responses`, `anthropic`, or `gemini`. |
| `backend` | no (`direct`) | Transport/auth backend: `direct`, `vertex` (`gemini`/`anthropic`), `bedrock` (`anthropic`), or `azure` (`openai-chat`/`openai-responses`). |
| `trust_zone` | inferred | `private`, `public`, or `on-device`. Defaults to `on-device` for loopback URLs, `private` for `vertex`/`bedrock`/`azure`, and `public` otherwise. |
| `base_url` | for `direct` / `azure` | HTTP(S) base URL without inline credentials. |
| `auth` | no | `api_key`, `passthrough` (public mode only), `adc`, `aws_default`, `border_jwt` (`vertex` backend only; exchanges via an assigned `egress://` `oidc_federation` broker), or `none`. |
| `api_key_path`, `api_key_env` | no | File path or environment variable name holding the provider API key (never inline). |
| `project`, `location` | for `vertex` | Google Cloud project and region (for example `us-central1`). |
| `aws_region`, `aws_profile` | for `bedrock` | AWS region and optional shared config profile. |
| `azure_api_version` | for `azure` | Azure OpenAI `api-version` query parameter. |
| `models`, `model_aliases`, `default_model`, `discover_models` | no | Explicit model list, alias map, fallback model, and optional `/v1/models` or Ollama `/api/tags` discovery. |
| `allow_public_fallback` | `false` | Reserved; private requests never silently fail over to public providers. |
| `labels` | no | Optional key/value metadata labels validated with the same rules as node labels. |

## `workspaces`

A list of directory-to-mode rules evaluated by `agentmesh-node wrap` against
the current working directory (most specific matching rule wins). Workspace
rules live in operator config or OS managed policy, never inside untrusted
repositories.

```yaml
workspaces:
  - path: "~/work/**"
    mode: mesh
  - path: "~/oss/**"
    mode: public
```

| Key | Required | Meaning |
|---|---|---|
| `path` | yes | Directory path or `/**` subtree glob (`~/` expands against the user's home directory). |
| `mode` | yes | Default trust-zone mode for sessions launched inside this directory (`mesh`, `public`, `both`, `offline`). |
| `preference` | no | Optional `mesh-first` or `public-first` preference for `both` mode. |
| `mesh` | no | Optional expected control-plane host. |

## `acp`

Configures the built-in Agent Client Protocol (ACP) coding-agent supervisor
hosted inside `agentmesh-node`. Deny by default: `allowed_roots` must list at
least one workspace directory whenever `enabled: true`. See the
[Remote coding agents (ACP) guide](../../guides/acp/).

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Start the daemon-mode ACP supervisor on `agentmesh-node run`. |
| `service_name` | sanitized hostname (fallback `devbox`) | Service name advertised on the mesh as `acp://<service_name>`. |
| `allowed_roots` | none (required when `enabled: true`) | Explicit list of workspace directories remote sessions may spawn inside. |
| `allowed_principals` | owner identity only | Optional list of prefixed principals (`email:`, `user:`, `group:`, `idp_role:`, or `node:`) allowed to steer sessions. |
| `require_pair_code` | `false` | Require a single-use pairing code (`agentmesh-node pair`) before a peer may attach. |
| `default_gateway_mode` | daemon mode | Default and ceiling gateway trust-zone mode for supervised sessions (`mesh`, `public`, `both`, `offline`). |
| `allow_remote_mcp_tools` | `false` | Expose remote mesh MCP tools (`call_remote_tool`) to supervised child agents instead of read-only local gateway status/usage tools only. |
| `webapp_url` | `<control-plane>/node/` | Base web app URL encoded into pairing QR codes and deep links (HTTPS, or loopback HTTP for local testing; no inline credentials). |
| `auto_detect_agents` | `true` | Auto-detect installed coding-agent binaries (`agy`, `claude-agent-acp`, `codex-acp`, `gemini`) on `PATH`. |
| `agents` | none | Custom or overridden coding-agent definitions: each entry takes `id` (`^[a-z0-9][a-z0-9._-]{0,31}$`), optional `name`, required `command` (argv list), and optional `env` map. |
| `max_sessions` | `8` | Maximum concurrent supervised ACP sessions (`0` uses default). |
| `max_events_per_session` | `5000` | Maximum buffered SSE replay events retained per session in `acp.db` (`0` uses default). |
| `notifications` | disabled | Strictly content-free permission wake-up push settings: `ntfy_url`, `ntfy_token_path`, `webhook_url`, `webhook_token_path` (HTTPS or loopback HTTP; tokens read from files only, never inline), and `min_interval` (default `30s`). |

## OS managed policy (`managed-policy.yaml`)

If `/etc/agentmesh/managed-policy.yaml` (Unix, root-owned) or
`%ProgramData%\agentmesh\managed-policy.yaml` (Windows, owned by Administrators /
SYSTEM / TrustedInstaller with reparse points rejected) exists via MDM,
`agentmesh-node` loads it automatically at startup with strict YAML decoding
and merges it with any control-plane `GatewayPolicy` using **strictest-wins**
semantics:

| Key | Meaning |
|---|---|
| `version` | Optional schema version (`v1alpha1`). |
| `control_plane_url` | Organization control-plane URL. |
| `locked_mode` | Hard ceiling on allowed gateway modes (for example `mesh` forbids `public` and `both`; `offline` permits `offline` only). |
| `allowed_modes` | Explicit allowlist of permitted gateway modes. |
| `forbid_static_local_api_keys` | Rejects direct static API keys on managed endpoints. |
| `forbid_mesh_detach` | Refuses `agentmesh-node detach`. |
| `require_inspected_inference` | Forces private inference through attested mesh peers. |
| `mandatory_egress_floor` | Map of `key: value` labels AND-merged with local `egress.require_labels`. |
| `workspaces` | Mandatory workspace routing rules merged ahead of user rules. |

## Kubernetes

The `agentmesh-node` Helm chart renders its `config:` value as this file and
restarts the pod when it changes. Because the backend runs in the same pod,
`target_url` there is always `http://127.0.0.1:<port>`.
