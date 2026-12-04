# agentmesh-p2p (Python)

Native Python SDK for joining an Agent Mesh from inside the agent
process. It replaces the `agentmesh-node` sidecar for agents written in Python:
the agent enrolls with the control plane, joins the mesh through a router,
finds services and calls them, and follows the control plane's keys, bans
and policy while it runs. It is a client: it publishes nothing, and a tool,
a model or an agent others call runs behind an `agentmesh-node`. Import it
as `agent_mesh`.

Guide: [google.github.io/agentmesh/docs/guides/native-sdks](https://google.github.io/agentmesh/docs/guides/native-sdks/),
from an empty machine to two programs on a mesh.
Source: [github.com/google/agentmesh/tree/main/sdk/python](https://github.com/google/agentmesh/tree/main/sdk/python).

## Install

```bash
pip install agentmesh-p2p
```

Python 3.11 or later. The SDK runs on trio (py-libp2p is trio-based); under
asyncio, use it through `anyio` with the trio backend. One dependency,
`fastecdsa`, builds from source against GMP (`libgmp-dev` on Debian).

## Use

The program below is in
[`examples/`](https://github.com/google/agentmesh/tree/main/sdk/python/examples)
and runs against a real mesh in the repository's tests. It reads the mesh
from `AGENTMESH_CONTROL_PLANE_URL` and the enrollment token from
`AGENTMESH_BOOTSTRAP_TOKEN_PATH`; the guide shows how to get both from `agentmesh-one`
or from the operator of an existing mesh.

Find a service and call it:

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

`enroll` reuses the identity and credential saved in `state_dir` when they
are still valid for that control plane, and needs exactly one of
`bootstrap_token_path`, `bootstrap_token`, `jwt_path` or `jwt` (a token string
or a `Callable[[], str]` invoked at enrollment and on every refresh)
otherwise. Read tokens from a file, a callback or the environment; do not put
them on a command line. `labels` are attested at enrollment;
`join(egress_require_labels=)` is the floor every peer the session calls must
attest, all of it, held for the session.

A plaintext `http://` control plane is accepted only on loopback. Pass
`allow_insecure=True` for a network you trust.

## License

Apache-2.0. Issues and contributions at
[github.com/google/agentmesh](https://github.com/google/agentmesh).
