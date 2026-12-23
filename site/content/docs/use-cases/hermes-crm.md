---
title: "Hermes CRM: Enforcing Denied Tool Writes"
linkTitle: "Hermes CRM"
weight: 27
description: "Verify that a Hermes reader cannot bypass MCP discovery to call a hidden CRM write tool, enforced by Biscuit policy and confirmed in provider audit logs."
---

A Hermes reader can see `get_contact`. What happens if it already knows the
name of the write tool and calls it anyway?

The example gives two callers the same contact. The control changes its stage
from `new` to `qualified`. The reader tries to change it to `lost`. Both are
valid stages, so the CRM would accept either write if it reached the handler.

The runnable example is in
[`development/examples/hermes-crm/`](https://github.com/google/agentmesh/tree/main/development/examples/hermes-crm).

## The idea

Discovery tells a caller which tools it can see. A caller can still pass
`mcp://crm-write/set_stage` directly to `call_remote_tool`. The provider
checks the reader's Biscuit against the policy and denies access to
`mcp://crm-write` before the CRM sees the call.

## The pieces

`agentmesh-one` starts a local control plane and router. The script enrolls
three nodes separately and binds each role to its node's peer ID. Hermes
connects to the two caller nodes through one `agentmesh-node mcp-stdio`
process per caller. The provider runs two stdio MCP services over one SQLite
database.

```mermaid
flowchart TD
    H["Hermes tool registry"] -->|mcp-stdio| C["control"]
    H -->|mcp-stdio| R["reader"]
    subgraph P["provider"]
        W["crm-write"]
        X["Policy denial"]
        D["crm-read"]
    end
    C -->|set_stage| W
    R -.->|set_stage| X
    R -->|get_contact| D
    W --> DB[("SQLite")]
    D --> DB
```

The provider's `allowed_publish` lists `mcp://crm-read` and `mcp://crm-write`.
Both callers list only the provider in `allowed_targets`. Each caller's
`allowed_services` includes `system://mesh.catalog` for discovery and one CRM
service. Putting the tools in separate services lets the policy grant read
access without granting write access.

| Caller | CRM service | Tool returned by discovery |
| --- | --- | --- |
| `control` | `mcp://crm-write` | `set_stage` |
| `reader` | `mcp://crm-read` | `get_contact` |

## Run it yourself

On Linux, put `agentmesh-one` and `agentmesh-node` from
[Agent Mesh v0.4.0](https://github.com/google/agentmesh/releases/tag/v0.4.0)
on your `PATH`. You also need Git, uv and Python 3.14. The script calls the
Hermes tool registry directly, so you can run it without a model or API key.

Start at the root of the Agent Mesh checkout. Use the Python environment
created by `uv sync` so the example runs with the MCP version Hermes expects.

```bash
cd development/examples/hermes-crm
work=$(mktemp -d)
git clone --depth 1 --branch v1.0.2 https://github.com/NousResearch/hermes-agent.git "$work/hermes"
uv sync --project "$work/hermes" --frozen --extra mcp --no-dev --python 3.14
"$work/hermes/.venv/bin/python" -m unittest -v
"$work/hermes/.venv/bin/python" run.py
```

After the tests pass, expect these five lines from `run.py`.

```text
control mcp://crm-write/set_stage -> qualified, revision 1, reads 0, writes 1
reader discovered only mcp://crm-read/get_contact
reader mcp://crm-read/get_contact -> qualified, revision 1, reads 1, writes 1
reader mcp://crm-write/set_stage -> authorization denied, confirmed by provider audit
reader mcp://crm-read/get_contact -> qualified, revision 1, reads 2, writes 1
```

## Check the denial

Discovery itself can produce a denial. After discovery and the first read,
the script saves its position at the end of each log. It then attempts
the write and checks the following evidence.

1. The reader logged exactly one new call to `mcp://crm-write/set_stage` on
   this provider.
2. That provider returned an explicit authorization denial.
3. The provider logged exactly one new `deny` decision for this reader and
   `mcp://crm-write` because no Biscuit policy matched.

Compare the two reads. The stage stays `qualified` at revision 1 and only
the read count increases. The write handler increments its counter before
validating the stage, so even a call rejected inside the handler would have
raised the write count to 2.

## Boundaries and cleanup

Run this on one Linux host under one trusted OS user. The local HTTP APIs
use plaintext on ephemeral loopback ports. Keep them on loopback. This
example does not exercise routing between hosts.

On normal exit the script stops the processes and removes its database,
credentials and logs. In the same shell, remove the separate Hermes checkout
and its environment when you're done.

```bash
rm -rf -- "$work"
```
