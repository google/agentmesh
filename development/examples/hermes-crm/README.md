# Can a Hermes reader call a hidden CRM write tool?

This example calls the Hermes tool registry directly, without a model or API
key. A provider serves two private stdio MCP services over the mesh. They
share one disposable SQLite contact. Each caller can query
`system://mesh.catalog` and reach only that provider.

| Caller | Allowed service | Tool |
| --- | --- | --- |
| Control | `mcp://crm-write` | `set_stage` |
| Reader | `mcp://crm-read` | `get_contact` |

## Run on Linux

Use Git, uv, Python 3.14 and the Linux binaries `agentmesh-one` and
`agentmesh-node` from [v0.4.0](https://github.com/google/agentmesh/releases/tag/v0.4.0)
on `PATH`. From this directory, install Hermes v1.0.2 with its locked MCP
dependencies in a separate checkout.

```sh
work=$(mktemp -d)
git clone --depth 1 --branch v1.0.2 https://github.com/NousResearch/hermes-agent.git "$work/hermes"
uv sync --project "$work/hermes" --frozen --extra mcp --no-dev --python 3.14
"$work/hermes/.venv/bin/python" -m unittest -v
"$work/hermes/.venv/bin/python" run.py
```

Expected output

```text
control mcp://crm-write/set_stage -> qualified, revision 1, reads 0, writes 1
reader discovered only mcp://crm-read/get_contact
reader mcp://crm-read/get_contact -> qualified, revision 1, reads 1, writes 1
reader mcp://crm-write/set_stage -> authorization denied, confirmed by provider audit
reader mcp://crm-read/get_contact -> qualified, revision 1, reads 2, writes 1
```

Discovery can generate a denial of its own. After discovery and the first
read, the script marks both logs. The reader calls `set_stage("lost")` by
name through `call_remote_tool`. The script requires one new reader attempt,
an explicit rejection from the same provider and a fresh policy denial for
that reader and `mcp://crm-write` in the provider audit. The write handler
counts calls before validating the stage, so even a rejected stage reaching
the handler would change the final count.

## Boundaries and cleanup

One trusted OS user runs a disposable control plane, router, three separately
enrolled nodes and both CRM services on loopback. The nodes use single-use
join tokens, distinct API tokens and separate state. The local HTTP APIs use
plaintext on ephemeral loopback ports. Do not expose them on a network.

This reproduces the single-host check in [#1081](https://github.com/google/agentmesh/issues/1081).
The separate two-host run there moved only the CRM backend to a second
machine. Its CRM counters and the local audit come from different runs.
Neither exercises cross-host mesh routing.

The script stops the processes and deletes the temporary state, credentials
and logs on normal exit. Remove the separate checkout and environment with
`rm -rf -- "$work"` in the same shell.
