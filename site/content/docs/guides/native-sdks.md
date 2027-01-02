---
title: "Native SDKs"
linkTitle: "Native SDKs"
weight: 6
---

An agent written in JavaScript or Python can be a member of the mesh itself,
with no `agentmesh-node` beside it. (For Go programs that want an embedded
`tsnet`-style member with directory-published `ListenA2A`, external HTTP
ingress, `WhoIs`, and local `MCPHandler()` / `InferenceHandler()`, see
[Embedded Go SDK (`meshnet`)](../go-sdk/).) The SDK enrolls with the control plane, joins
through a router, finds services, and calls MCP tools and inference or A2A
endpoints. It verifies every provider's credential before it sends anything.

This guide takes you from nothing to two programs on a mesh: a caller that
reaches a service by name, and a caller that talks to an agent with an A2A
SDK's client. Both programs are in the repository under
[`sdk/js/examples`](https://github.com/google/agentmesh/tree/main/sdk/js/examples)
and
[`sdk/python/examples`](https://github.com/google/agentmesh/tree/main/sdk/python/examples),
and the repository's tests run them against a real mesh, so what you read
here is what runs.

An SDK member is a client: it calls what the mesh offers. It publishes
nothing and accepts no calls. A tool, a model or an agent that others call
runs behind a `agentmesh-node`, which publishes it and enforces the policy; see
[Your own mesh](../../getting-started/your-own-mesh/). The reasons are in the
[SDK README](https://github.com/google/agentmesh/blob/main/sdk/README.md#clients-not-providers).

## 1. Get a mesh

A program needs the URL of a control plane and a token that lets it enroll.
You get them in one of two ways.

### Run your own

`agentmesh-one` runs a control plane, a router and a web console in one process.
The [install script](../../getting-started/quickstart/#1-install) provides
it. Start it with a directory for its state:

```bash
agentmesh-one --data-dir ~/agentmesh-one
```

The banner it prints has the URL, and the token is written to
`~/agentmesh-one/join-token`:

```text
API URL:      http://0.0.0.0:33775
Join Token:   mesh_tok_…
```

On first boot `agentmesh-one` seeds an open development policy, so any enrolled
member may publish and call any service. That is right for trying the
programs below on your laptop. Before you share the mesh, replace it, as
[Your own mesh](../../getting-started/your-own-mesh/#5-before-you-share-it)
explains.

This mesh is reachable from your machine only. To let programs on other
machines join, start `agentmesh-one` with `--tunnel cloudflare`, which publishes
the port on a temporary public `https` hostname and prints that URL in the
banner instead. Use that URL as the control plane URL everywhere below. [Your
own mesh](../../getting-started/your-own-mesh/) covers the tunnel, a real
hostname and the console.

### Join a mesh someone else runs

Ask the operator for the control plane URL and a bootstrap token. Operators
mint tokens in the console or with `agentmesh-one token create`; a mesh with an
identity provider lets you mint your own from the console after logging in.
Save the token in a file that only you can read. Do not put it on a command
line: it would sit in `ps` output and shell history.

### Tell the programs about it

The programs below read the mesh from two environment variables. Set them in
every terminal you use:

```bash
export AGENTMESH_CONTROL_PLANE_URL=http://127.0.0.1:33775   # the API URL from the banner
export AGENTMESH_BOOTSTRAP_TOKEN_PATH=~/agentmesh-one/join-token
```

A plain `http://` URL is accepted only for a control plane on the same
machine. Anything else needs `https://`, because the control plane is the
trust root of every member and the SDK refuses to fetch it over plaintext
from a remote address. Inside a network you already trust, such as a
Kubernetes cluster where the control plane is a cluster-local service, set
`AGENTMESH_INSECURE_CONTROL_PLANE=true` (`allowInsecure` in code), the same choice
as `agentmesh-node --insecure-control-plane`.

On a platform that issues workload identity tokens, a program needs no
bootstrap token. A mesh whose control plane trusts the platform's issuer
enrolls the program from that token instead; on Kubernetes that is a
projected service account token, as [Headless enrollment](../headless-enrollment/)
shows for `agentmesh-node`. Set `AGENTMESH_JWT_PATH` (`jwtPath` / `jwt_path`) to the
token file rather than `AGENTMESH_BOOTSTRAP_TOKEN_PATH`, or pass a `jwt` callback
(`() => string | Promise<string>` in JS, `Callable[[], str]` in Python) that
fetches a fresh token (for example, from a cloud metadata server). On every
credential refresh, the SDK re-reads `jwtPath` or invokes the `jwt` callback
and sends the fresh token in `TokenRefreshRequest.jwt` so the control plane
re-attests the member in place.

## 2. Install the SDK

```bash
npm install @agentmesh-p2p/sdk          # Node.js 22 or later
```

```bash
pip install agentmesh-p2p               # Python 3.11 or later
```

The Python package is imported as `agent_mesh`. It runs on trio, because
py-libp2p does; under asyncio, use it through `anyio` with the trio backend.

The JS package also runs in a browser page; see
[In a browser](#in-a-browser) below.

## 3. Call a service

This program calls something on the mesh: a tool of an MCP service or a path
of an inference or A2A service, found by name or on a peer named by its
peer ID.

JavaScript, `call.js`:

<!-- embed: sdk/js/examples/call.ts -->
```ts
// Calls something on the mesh: a tool of an MCP service or a path of an
// inference or A2A service, found by name or on a peer named by its peer ID.
//
//   node call.js mcp://everything echo '{"message": "hi"}'
//   node call.js inference://ollama /v1/models
//   node call.js 12D3KooW... a2a://agent /.well-known/agent-card.json
//
// AGENTMESH_CONTROL_PLANE_URL names the mesh. The first run enrolls with the file
// AGENTMESH_BOOTSTRAP_TOKEN_PATH (a token the mesh operator gave you) or
// AGENTMESH_JWT_PATH (a workload identity token your platform issues, such as a
// Kubernetes projected service account token), and keeps the identity and
// credential in AGENTMESH_STATE_DIR; later runs resume from there without it.
import { homedir } from "node:os";
import { AgentMesh, type DiscoveredProvider } from "@agentmesh-p2p/sdk";

let argv = process.argv.slice(2);
// A first argument that is not a service target is the peer ID of a provider.
let peerId: string | undefined;
if (argv[0] !== undefined && !argv[0].includes("://")) {
  [peerId, ...argv] = argv as [string, ...string[]];
}
if (peerId !== undefined && argv[0] === undefined) {
  throw new Error("usage: call.js <peer-id> <service> [tool|path] [args]");
}
const [service = "mcp://everything", toolOrPath = peerId !== undefined ? "/.well-known/agent-card.json" : "echo", args = '{"message": "hi"}'] = argv;

const mesh = await AgentMesh.enroll({
  controlPlaneUrl: process.env.AGENTMESH_CONTROL_PLANE_URL ?? "https://mesh.example.com",
  bootstrapTokenPath: process.env.AGENTMESH_BOOTSTRAP_TOKEN_PATH,
  jwtPath: process.env.AGENTMESH_JWT_PATH,
  stateDir: process.env.AGENTMESH_STATE_DIR ?? `${homedir()}/.config/agentmesh/caller`,
  // A plaintext http:// control plane is otherwise accepted only on loopback.
  allowInsecure: process.env.AGENTMESH_INSECURE_CONTROL_PLANE === "true",
});
const session = await mesh.join();
console.log(`on the mesh as ${session.peerId}`);

// The peer to call: an agent named by ID, or a provider of a published service.
let provider: DiscoveredProvider = { peerId: peerId ?? "", addrs: [] };
if (peerId !== undefined) {
  // The SDK finds the path to the agent's peer ID through the routers.
  await session.connect(peerId);
} else {
  const providers = await session.discover(service);
  if (providers.length === 0) {
    throw new Error(`no member of the mesh serves ${service}`);
  }
  // A provider record can outlive its member; the first that answers is used.
  let reached = false;
  for (const candidate of providers) {
    try {
      await session.connect(candidate);
      provider = candidate;
      reached = true;
      break;
    } catch (err) {
      console.error(`${candidate.peerId}: ${(err as Error).message}`);
    }
  }
  if (!reached) {
    throw new Error(`no provider of ${service} is reachable`);
  }
}
console.log(`${service} is served by ${provider.peerId}`);

if (service.startsWith("mcp://")) {
  const tools = await session.listTools(provider, service);
  console.log(`tools: ${tools.map((t) => t.name).join(", ")}`);
  const result = await session.callTool(provider, service, toolOrPath, JSON.parse(args));
  console.log(result.text.join("\n"));
} else {
  const response = await session.request(provider, service, toolOrPath);
  console.log(response.status, response.text());
}

await session.close();
```
<!-- /embed -->

Python, `call.py`:

<!-- embed: sdk/python/examples/call.py -->
```python
"""Calls something on the mesh: a tool of an MCP service or a path of an
inference or A2A service, found by name or on a peer named by its peer ID.

    python call.py mcp://everything echo '{"message": "hi"}'
    python call.py inference://ollama /v1/models
    python call.py 12D3KooW... a2a://agent /.well-known/agent-card.json

AGENTMESH_CONTROL_PLANE_URL names the mesh. The first run enrolls with the file
AGENTMESH_BOOTSTRAP_TOKEN_PATH (a token the mesh operator gave you) or AGENTMESH_JWT_PATH
(a workload identity token your platform issues, such as a Kubernetes
projected service account token), and keeps the identity and credential in
AGENTMESH_STATE_DIR; later runs resume from there without it.
"""

import json
import os
import sys

import trio
from agent_mesh import AgentMesh

argv = sys.argv[1:]
# A first argument that is not a service target is the peer ID of a provider.
peer_id = None
if argv and "://" not in argv[0]:
    peer_id, argv = argv[0], argv[1:]
if peer_id and not argv:
    raise SystemExit("usage: call.py <peer-id> <service> [tool|path] [args]")
service = argv[0] if argv else "mcp://everything"
tool_or_path = argv[1] if len(argv) > 1 else ("/.well-known/agent-card.json" if peer_id else "echo")
args = json.loads(argv[2]) if len(argv) > 2 else {"message": "hi"}

mesh = AgentMesh.enroll(
    os.environ.get("AGENTMESH_CONTROL_PLANE_URL", "https://mesh.example.com"),
    bootstrap_token_path=os.environ.get("AGENTMESH_BOOTSTRAP_TOKEN_PATH"),
    jwt_path=os.environ.get("AGENTMESH_JWT_PATH"),
    state_dir=os.environ.get("AGENTMESH_STATE_DIR", "~/.config/agentmesh/caller"),
    # A plaintext http:// control plane is otherwise accepted only on loopback.
    allow_insecure=os.environ.get("AGENTMESH_INSECURE_CONTROL_PLANE") == "true",
)


async def main() -> None:
    async with mesh.join() as session:
        print(f"on the mesh as {session.peer_id}")

        if peer_id:
            # A peer named by its ID needs no lookup; the SDK finds the path
            # to it through the routers.
            await session.connect(peer_id)
            provider = peer_id
        else:
            providers = await session.discover(service)
            if not providers:
                raise SystemExit(f"no member of the mesh serves {service}")
            # A provider record can outlive its member; the first that answers is used.
            for provider in providers:
                try:
                    await session.connect(provider)
                    break
                except (ConnectionError, PermissionError) as err:
                    print(f"{provider.peer_id}: {err}", file=sys.stderr)
            else:
                raise SystemExit(f"no provider of {service} is reachable")
        print(f"{service} is served by {peer_id or provider.peer_id}")

        if service.startswith("mcp://"):
            tools = await session.list_tools(provider, service)
            print("tools:", ", ".join(t.name for t in tools))
            result = await session.call_tool(provider, service, tool_or_path, args)
            print("\n".join(result.text))
        else:
            response = await session.request(provider, service, tool_or_path)
            print(response.status, response.text)


trio.run(main)
```
<!-- /embed -->

A service a `agentmesh-node` publishes is found by name. On a mesh with the
`everything` canary of the public testnets, or your own `agentmesh-node` with
an MCP server behind it:

```bash
node call.js mcp://everything echo '{"message": "hi"}'
```

```text
on the mesh as 12D3KooWHZ2M…
mcp://everything is served by 12D3KooWAb3d…
tools: echo, add, …
Echo: hi
```

The program spent the token, saved its identity and credential under
`~/.config/agentmesh/caller`, joined through the router and made the call.
Run it again and it resumes from that directory, as the same peer; the token
is no longer needed.

A provider is also reached by its peer ID, with no lookup:

```bash
python call.py 12D3KooWAb3d… mcp://everything echo '{"message": "hi"}'
```

## 4. Call an agent that speaks A2A

The program above calls HTTP paths by hand. An agent written with an
[A2A SDK](https://a2a-protocol.org/) speaks the protocol: an agent card,
`message/send`, tasks, streaming. On the mesh it runs behind a
`agentmesh-node` that publishes it as an `a2a` service. A program written
with the mesh SDK talks to it with the A2A SDK's own client, and needs to
know two things: the URL the agent has on the mesh, and how to plug the mesh
in as the client's transport.

- An agent on the mesh has the URL `http://mesh/mesh/<peer-id>/a2a/<name>`
  (`MeshSession.meshURL(peerId, "a2a://agent")`,
  `MeshSession.mesh_url(peer_id, "a2a://agent")`), where the peer ID is the
  one of the `agentmesh-node` that serves it. That is what an A2A client on
  the mesh is given. The peer ID is in the path because URL parsers
  lowercase the host and a peer ID is case-sensitive.
- An agent behind a `agentmesh-node` serves a card naming its own address. The
  SDK hands the client that card rewritten for the mesh, as `agentmesh-node`'s
  egress proxy does, so a stock A2A client given the mesh URL bootstraps
  from it unchanged.
- The A2A JavaScript SDK takes a `fetch` for its client. `session.fetch()`
  is the fetch.
- The A2A Python SDK takes an `httpx.AsyncClient` for its client.
  `httpx.AsyncClient(transport=MeshTransport(session), timeout=60)` is the
  client. Without `timeout`, httpx gives the agent 5 seconds to answer.

Install the A2A SDK next to the mesh SDK:

```bash
npm install @a2a-js/sdk
```

```bash
pip install a2a-sdk
```

The caller, with the A2A SDK's client: it fetches the card, sends one
message and prints the answer.

JavaScript, `a2a-call.js`:

<!-- embed: sdk/js/examples/a2a-call.ts -->
```ts
// Talks to an agent on the mesh with the A2A SDK's client. The mesh SDK hands
// the A2A client a `fetch` bound to the mesh; the client fetches the agent
// card and sends messages as it would to any A2A server, and every request
// travels to the peer through a router with this member's credential.
//
//   node a2a-call.js 12D3KooW... a2a://agent "hello"
//
// The second argument names the service the agent is published under on that
// peer.
//
// AGENTMESH_CONTROL_PLANE_URL names the mesh. The first run enrolls with the file
// AGENTMESH_BOOTSTRAP_TOKEN_PATH (a token the mesh operator gave you) or
// AGENTMESH_JWT_PATH (a workload identity token your platform issues, such as a
// Kubernetes projected service account token), and keeps the identity and
// credential in AGENTMESH_STATE_DIR; later runs resume from there without it.
import { homedir } from "node:os";
import { randomUUID } from "node:crypto";
import { Message, Role, type SendMessageRequest } from "@a2a-js/sdk";
import { ClientFactory, DefaultAgentCardResolver, JsonRpcTransportFactory } from "@a2a-js/sdk/client";
import { AgentMesh, MeshSession } from "@agentmesh-p2p/sdk";

const [peerId, service, text = "hello"] = process.argv.slice(2);
if (peerId === undefined || service === undefined) {
  throw new Error("usage: a2a-call.js <peer-id> <service> [text]");
}

const mesh = await AgentMesh.enroll({
  controlPlaneUrl: process.env.AGENTMESH_CONTROL_PLANE_URL ?? "https://mesh.example.com",
  bootstrapTokenPath: process.env.AGENTMESH_BOOTSTRAP_TOKEN_PATH,
  jwtPath: process.env.AGENTMESH_JWT_PATH,
  stateDir: process.env.AGENTMESH_STATE_DIR ?? `${homedir()}/.config/agentmesh/a2a-caller`,
  // A plaintext http:// control plane is otherwise accepted only on loopback.
  allowInsecure: process.env.AGENTMESH_INSECURE_CONTROL_PLANE === "true",
});
const session = await mesh.join();
console.log(`on the mesh as ${session.peerId}`);

// The agent's URL on the mesh, and a fetch that carries requests to it.
const agentURL = MeshSession.meshURL(peerId, service);
const fetchImpl = session.fetch();
const factory = new ClientFactory({
  transports: [new JsonRpcTransportFactory({ fetchImpl })],
  cardResolver: new DefaultAgentCardResolver({ fetchImpl }),
});
// The card lives under the agent's URL; the trailing slash keeps the last segment when the resolver appends the well-known path.
const client = await factory.createFromUrl(agentURL + "/");
const card = await client.getAgentCard();
console.log(`agent: ${card.name}, ${card.description}`);

const request: SendMessageRequest = {
  tenant: "",
  message: Message.fromJSON({ messageId: randomUUID(), role: Role[Role.ROLE_USER], parts: [{ text }] }),
  configuration: undefined,
  metadata: undefined,
};
const answer = await client.sendMessage(request);
const parts = "parts" in answer ? answer.parts : (answer.status?.message?.parts ?? []);
console.log(parts.map((p) => (p.content?.$case === "text" ? p.content.value : "")).join(""));

await session.close();
```
<!-- /embed -->

Python, `a2a_call.py`:

<!-- embed: sdk/python/examples/a2a_call.py -->
```python
"""Talks to an agent on the mesh with the A2A SDK's client. The mesh SDK is an
httpx transport; the A2A client fetches the agent card and sends messages as
it would to any A2A server, and every request travels to the peer through a
router with this member's credential.

    python a2a_call.py 12D3KooW... a2a://agent "hello"

The second argument names the service the agent is published under on that
peer.

AGENTMESH_CONTROL_PLANE_URL names the mesh. The first run enrolls with the file
AGENTMESH_BOOTSTRAP_TOKEN_PATH (a token the mesh operator gave you) or AGENTMESH_JWT_PATH
(a workload identity token your platform issues, such as a Kubernetes
projected service account token), and keeps the identity and credential in
AGENTMESH_STATE_DIR; later runs resume from there without it.
"""

import os
import sys

import httpx
import trio
from a2a.client import A2ACardResolver, ClientConfig, create_client
from a2a.helpers import get_message_text, new_text_message
from a2a.types import Role, SendMessageRequest
from agent_mesh import AgentMesh, MeshSession, MeshTransport

if len(sys.argv) < 3:
    raise SystemExit("usage: a2a_call.py <peer-id> <service> [text]")
peer_id = sys.argv[1]
service = sys.argv[2]
text = sys.argv[3] if len(sys.argv) > 3 else "hello"

mesh = AgentMesh.enroll(
    os.environ.get("AGENTMESH_CONTROL_PLANE_URL", "https://mesh.example.com"),
    bootstrap_token_path=os.environ.get("AGENTMESH_BOOTSTRAP_TOKEN_PATH"),
    jwt_path=os.environ.get("AGENTMESH_JWT_PATH"),
    state_dir=os.environ.get("AGENTMESH_STATE_DIR", "~/.config/agentmesh/a2a-caller"),
    # A plaintext http:// control plane is otherwise accepted only on loopback.
    allow_insecure=os.environ.get("AGENTMESH_INSECURE_CONTROL_PLANE") == "true",
)


async def main() -> None:
    async with mesh.join() as session:
        print(f"on the mesh as {session.peer_id}")

        # The agent's URL on the mesh, and an httpx client that carries requests to it.
        agent_url = MeshSession.mesh_url(peer_id, service)
        async with httpx.AsyncClient(transport=MeshTransport(session), timeout=60) as http:
            card = await A2ACardResolver(http, agent_url).get_agent_card()
            print(f"agent: {card.name}, {card.description}")

            client = await create_client(card, ClientConfig(httpx_client=http, streaming=False))
            request = SendMessageRequest(message=new_text_message(text, role=Role.ROLE_USER))
            async for response in client.send_message(request):
                if response.HasField("message"):
                    print(get_message_text(response.message))
                elif response.HasField("task") and response.task.status.HasField("message"):
                    print(get_message_text(response.task.status.message))
            await client.close()


trio.run(main)
```
<!-- /embed -->

Call an agent that a `agentmesh-node` serves as `a2a://agent`, by the node's
peer ID. With an agent behind the node that answers every message with what
was said and who said it, read from the `X-Peer-Id` header the node sets to
the caller it verified:

```bash
python a2a_call.py 12D3KooWQmB5… a2a://agent "hello from python"
```

```text
on the mesh as 12D3KooWHZ2M…
agent: Echo agent, answers every message with what it said and who sent it
12D3KooWHZ2M… said: hello from python
```

The A2A client did what it does against any A2A server; the mesh carried
each request to the node through a router, with the caller's credential,
and the node handed it to the agent's server with the caller already
verified, in the `X-Peer-Id` header. `message/stream` works the same way:
response bodies stream through both SDKs.

Treat what another agent sends as input from outside your control. The
mesh verifies the peer's identity and credential; it does not inspect the
content the peer sends. An agent card's `description` or a skill's text
pasted into a prompt is a prompt injection path like any other.

## What happened

`enroll` sent the token and the program's public key to the control plane
and received a credential: a signed token that names the member, its role
and the routers it may use. The identity key and the credential live in the
state directory, so the next run resumes without a token, and the SDK
renews the credential before it expires. Delete the directory to enroll
afresh, for instance with other labels. The directory has the same layout
in both SDKs and in `agentmesh-node`: a program in one language resumes a
directory written by the other, and `agentmesh-node state import` runs the same
identity as a node (see the [agentmesh-node reference](../../reference/agentmesh-node/#state)).

`join` connected to the routers named in the credential, proved the
program's identity to each and verified the router's own credential. The
program opens no port of its own and holds no relay reservation: it reaches
other members, and none reaches it. While the session is open,
the SDK follows the control plane: keys, bans and router addresses on
`agentmesh-node`'s schedule, and sooner when the control plane announces a change
over the mesh.

`discover` looked a service up by name in a table the routers host. Given
a peer ID instead, `connect` dials the path through every router that
admitted the caller, and the router opens a circuit because the provider
holds a reservation on it. Either way the SDK verifies the
peer's credential before sending anything, and `requiredLabels`
(`required_labels` in Python) refuses a peer whose control-plane-attested
labels do not carry every pair you ask for, as `X-Mesh-Required-Labels` does
on a `agentmesh-node`. A floor uses the same rule for the whole session:
`join({ egressRequireLabels })` (`join(egress_require_labels=)`) names
labels every peer the session calls must attest, as `egress.require_labels`
does for a `agentmesh-node`. It is stated once at `join` and held for the
session, on every call and however the peer was named; a call
cannot waive or widen it. The floor belongs to the program that calls
`join`; no configuration outside the process sets it.

The provider authorizes every request. The caller must present a
credential signed by a trusted control plane key, bound to the connection's
peer and unexpired, and its role must be granted the service by the policy.
A caller the policy does not admit receives `403`. The connection is
encrypted end to end between the two peers; the router forwards ciphertext.

Under the open development policy of `agentmesh-one`, every member holds the
`node` role and that role may call and serve any service. On a shared mesh
the policy grants a role the services it may call (`allowed_services:
["a2a://agent"]` or a pattern) and the members it may reach, and grants the
provider's role the service it serves (`allowed_publish: ["a2a://agent"]`):
a caller verifies that grant on the provider's credential before sending a
request, and refuses a provider that lacks it; see
[Mesh policy](../../reference/policy/).

## Beyond the examples

- **Naming a peer.** `callTool`, `listTools`, `request`, `authenticate` and
  `connect` accept a provider from `discover`, a peer id, or a multiaddr.
  With a peer id alone the SDK goes through the routers.
- **Every service of a type.** `discover("mcp")` lists every MCP provider
  on the mesh; `discover("mcp://everything")` those of one service.
- **A member's own catalog.** `listTools(peer, "")` returns a `agentmesh-node`'s
  `list_local_services` tool.
- **Reading the policy.** `session.policyRules` (`session.policy_rules`)
  holds the Datalog the session checks a provider's grant against, for
  logging or tests.

## In a browser

The JS SDK is the same package in a page. `AgentMesh.enroll`, `join`,
`fetch()` and the rest work as above; what differs is how
the page reaches the mesh and where it keeps its state:

- The page connects to a router over WebSocket or WebTransport and secures
  the connection with Noise. Routers and nodes offer TLS first and accept
  Noise, so a `agentmesh-node` reached through a relay meets the page on
  Noise, end to end. `agentmesh-one` listens on WebSocket by default;
  behind `--tunnel` or any TLS-terminating proxy it advertises the router as
  `wss`, which a page served over `https` needs. A router started with
  `--listen /ip4/0.0.0.0/udp/<port>/quic-v1/webtransport` beside its QUIC
  listener is reached by IP address: the page checks the router's
  self-signed certificate against the `certhash` in the address the router
  advertises. A page with a Content Security Policy allows `https:` in
  `connect-src` for it.
- The control plane answers the page's requests from any origin. Enrollment
  and refresh authenticate by the token or biscuit the request carries, so a
  page on another origin sends nothing a program could not send already.
- `stateDir` names an IndexedDB database instead of a directory; a reload
  resumes the saved enrollment without a token. `bootstrapTokenPath` and
  `jwtPath` are refused, a browser has no files: pass `bootstrapToken` or
  `jwt`.

The example `sdk/js/examples/browser` is the A2A caller above in a page.
Bundle it with the page's own bundler, or with the script the repository
uses:

```bash
cd sdk/js && npm run build
node scripts/bundle-browser.mjs examples/browser/app.js build/browser-example
```

and serve `build/browser-example`. The `browser` field of `package.json`
tells a bundler which files to swap for the browser; `@biscuit-auth/biscuit-wasm`
imports its `.wasm` as a module, which webpack (`asyncWebAssembly`), Vite
(`vite-plugin-wasm`) and the script above resolve. `tests/ui/browser-sdk.spec.js`
runs the page in Chromium against `agentmesh-one`, once directly and once behind
a TLS-terminating edge.

## What the SDKs do not do

- They do not publish services or accept calls. An MCP server, a model or
  an agent that others call runs behind a `agentmesh-node`, which publishes it
  to the discovery table, authorizes its callers and reports it to the
  console.
- They do not run a local HTTP/gRPC gateway or credential broker. A workload
  that needs `ext_authz`, `ext_proc`, RFC 8693 `/oauth/token`, or cloud egress
  credential brokering runs beside a `agentmesh-node`.
- They do not serve the discovery table. A member is a client of it; the
  routers hold the records.
- The Python SDK does not run in a browser; the JS SDK does, see
  [In a browser](#in-a-browser).

The wire contract and the interoperability facts the tests pin are in
[`sdk/README.md`](https://github.com/google/agentmesh/blob/main/sdk/README.md).
