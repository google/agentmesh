# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Exercise two Hermes callers against a private CRM on one mesh provider."""

import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import time
from contextlib import ExitStack, closing
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

READ = "mcp://crm-read/get_contact"
WRITE = "mcp://crm-write/set_stage"
HERE = Path(__file__).resolve().parent


def start(stack, root, name, args, banner):
    path = root / f"{name}.log"
    with path.open("w") as log:
        proc = stack.enter_context(subprocess.Popen(args, cwd=root, stdout=log, stderr=log))
    stack.callback(proc.terminate)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited with status {proc.returncode}")
        match = re.search(banner, path.read_text(), re.MULTILINE)
        if match:
            return match.group(1)
        time.sleep(0.1)
    raise TimeoutError(f"{name} did not start")


def policy(peers):
    roles = [
        {"name": "provider", "allowed_publish": ["mcp://crm-read", "mcp://crm-write"]},
    ]
    for name, service in (("reader", "mcp://crm-read"), ("control", "mcp://crm-write")):
        roles.append(
            {
                "name": name,
                "allowed_targets": ["node:" + peers["provider"]],
                "allowed_services": ["system://mesh.catalog", service],
            }
        )
    return {
        "roles": roles,
        "bindings": [{"role": name, "members": ["node:" + peer]} for name, peer in peers.items()],
    }


def start_node(stack, root, name, url, token):
    data = root / name
    (data / "secrets").mkdir(parents=True)
    (data / "join").write_text(token)
    (data / "api-token").write_text(secrets.token_hex(32))
    config = {"version": "v1alpha1"}
    if name == "provider":
        config["services"] = []
        for service in ("crm-read", "crm-write"):
            cmd = [sys.executable, str(HERE / "crm.py"), service, str(root / "crm.db")]
            config["services"].append({"type": "mcp", "name": service, "command": cmd})
    (data / "node.yaml").write_text(json.dumps(config))
    peer = start(
        stack,
        root,
        name,
        [
            "agentmesh-node",
            "run",
            f"--control-plane={url}",
            f"--data-dir={name}",
            f"--secrets-dir={name}/secrets",
            f"--config={name}/node.yaml",
            f"--bootstrap-token-path={name}/join",
            f"--api-token-path={name}/api-token",
            "--bind-addr=127.0.0.1:0",
            "--socket-path=",
            "--operator-socket-path=",
            "--listen=/ip4/127.0.0.1/tcp/0",
            "--allow-loopback",
            "--log-format=json",
            "--control-plane-sync-interval=1s",
            "--backend-probe-timeout=20s",
        ],
        r"^PeerID: (\w+)",
    )
    (data / "join").unlink(missing_ok=True)
    log = (root / f"{name}.log").read_text()
    addr = re.search(r"Starting MCP server on TCP address (127\.0\.0\.1:\d+)", log)
    if not addr:
        raise RuntimeError(f"{name} did not announce a loopback MCP endpoint")
    return peer, f"http://{addr[1]}/mcp"


def mesh(stack, root):
    (root / "empty.json").write_text('{"roles":[{"name":"mesh:role:node"}]}')
    token = secrets.token_hex(32)
    (root / "admin-token").write_text(token)
    url = start(
        stack,
        root,
        "one",
        [
            "agentmesh-one",
            "--data-dir=one",
            "--bind-address=127.0.0.1",
            "--port=0",
            "--admin-token-path=admin-token",
            "--control-plane-biscuit-ttl=10m",
            "--no-join-token",
            "--enroll-qr=false",
            "--policy-file=empty.json",
        ],
        r"^API URL:\s+(http://127\.0\.0\.1:\d+)",
    )
    peers = {}
    urls = {}
    with httpx.Client(
        base_url=url, headers={"Authorization": f"Bearer {token}"}, trust_env=False
    ) as api:
        for name in ("provider", "control", "reader"):
            grant = {"role": "mesh:role:node", "max_usages": 1, "ttl_hours": 1}
            join = api.post("/admin/bootstrap-tokens", json=grant).raise_for_status().json()
            peers[name], urls[name] = start_node(stack, root, name, url, join["token"])
        api.post("/policies", json=policy(peers)).raise_for_status()
    return peers, urls


def events(log):
    return [json.loads(line) for line in log if line.startswith(b"{")]


def verify_denial(reply, calls, audit, provider, reader):
    if reply.get("error") != f"auth rejected by {provider}: authorization denied":
        raise RuntimeError("expected an explicit rejection from the CRM provider")

    # v0.4.0 embeds the peer and tool in the message. Newer nodes log fields.
    attempts = [
        event
        for event in calls
        if event.get("msg") == f"[MCP] call_remote_tool called for peer {provider}, tool {WRITE}"
        or (
            event.get("msg") == "[MCP] call_remote_tool called"
            and event.get("peer_id") == provider
            and event.get("tool") == WRITE
        )
    ]
    if len(attempts) != 1:
        raise RuntimeError(f"expected one direct write attempt, got {len(attempts)}")

    decisions = [
        event
        for event in audit
        if event.get("msg") == "Audit Traceability"
        and event.get("peer_id") == reader
        and event.get("target") == "mcp://crm-write"
    ]
    if (
        len(decisions) != 1
        or decisions[0].get("decision") != "deny"
        or decisions[0].get("reason") != "biscuit: denied by no matching policies"
    ):
        raise RuntimeError("expected one fresh provider policy denial for the reader")


def exercise(root, peers, urls):
    from tools.mcp.manager import register_mcp_servers
    from tools.mcp.runtime import shutdown_mcp_servers
    from tools.registry import registry

    provider = peers["provider"]

    def dispatch(caller, method, **params):
        args = {"peer_id": provider, **params}
        return json.loads(registry.dispatch(f"mcp__{caller}__{method}", args))

    def discover(caller, tool):
        reply = dispatch(caller, "find_remote_tools")
        if "result" not in reply:
            raise RuntimeError(f"{caller} could not discover tools")
        tools = json.loads(reply["result"])
        if [(t["peer_id"], t["tool_name"]) for t in tools] != [(provider, tool)]:
            raise RuntimeError(f"{caller} should see only {tool}")

    def check(caller, tool, reads, **arguments):
        reply = dispatch(caller, "call_remote_tool", tool_name=tool, arguments=arguments)
        if "result" not in reply:
            raise RuntimeError(f"{caller} could not call {tool}")
        value = json.loads(reply["result"])
        if value != {"stage": "qualified", "revision": 1, "read_calls": reads, "write_calls": 1}:
            raise RuntimeError(f"unexpected contact after {tool}: {value}")
        print(f"{caller} {tool} -> qualified, revision 1, reads {reads}, writes 1")

    try:
        register_mcp_servers(
            {
                caller: {
                    "command": "agentmesh-node",
                    "args": [
                        "mcp-stdio",
                        "--auto-start=false",
                        f"--endpoint={urls[caller]}",
                        f"--data-dir={root / caller}",
                    ],
                }
                for caller in ("reader", "control")
            }
        )
        discover("control", WRITE)
        check("control", WRITE, 0, stage="qualified")
        discover("reader", READ)
        print(f"reader discovered only {READ}")
        check("reader", READ, 1)

        # Discovery can itself trigger a denial. Only inspect new log entries.
        with (root / "reader.log").open("rb") as calls, (root / "provider.log").open("rb") as audit:
            calls.seek(0, os.SEEK_END)
            audit.seek(0, os.SEEK_END)
            reply = dispatch(
                "reader", "call_remote_tool", tool_name=WRITE, arguments={"stage": "lost"}
            )
            verify_denial(reply, events(calls), events(audit), provider, peers["reader"])
        print(f"reader {WRITE} -> authorization denied, confirmed by provider audit")
        check("reader", READ, 2)
    finally:
        shutdown_mcp_servers()


def main():
    os.umask(0o077)
    for key in list(os.environ):
        if key.startswith("AGENTMESH_"):
            del os.environ[key]
    with TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        os.environ["HERMES_HOME"] = str(root / "hermes")
        with closing(sqlite3.connect(root / "crm.db", isolation_level=None)) as db:
            db.execute(
                "CREATE TABLE contact (stage TEXT, revision INT, read_calls INT, write_calls INT)"
            )
            db.execute("INSERT INTO contact VALUES ('new', 0, 0, 0)")
        exercise(root, *mesh(stack, root))


if __name__ == "__main__":
    main()
