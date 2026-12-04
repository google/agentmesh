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

"""Mesh member driven by tests/integration/sdk_mesh_test.go: enrolls, joins
the mesh through a real router, prints one JSON line describing the session,
then takes JSON commands on stdin, one per line, until stdin closes:

  {"cmd": "auth", "addr": "<multiaddr>"}  connect (through a relay when the
                                           address says /p2p-circuit) and run
                                           the auth handshake
  {"cmd": "discover", "type": "mcp", "name": "calc"}
                                           DHT lookup for a service's providers
  {"cmd": "tools", "addr": "<multiaddr>", "service": "mcp://calc",
   "required_labels": {"region": "eu"}}   list a provider's tools; the labels,
                                           if given, must be on its credential
  {"cmd": "call", "addr": "<multiaddr>", "service": "mcp://calc",
   "tool": "add", "args": {...}, "required_labels": {...}}
                                           call one tool
  {"cmd": "http", "addr": "<multiaddr>", "service": "a2a://agent",
   "path": "/.well-known/agent-card.json", "method": "GET", "body": "...",
   "task_rules": [{...}], "seal": true}  call an HTTP service over the mesh,
                                           from the session attenuated with each
                                           TaskAuthorizationRule (protojson) in
                                           order, then sealed if seal is true
  {"cmd": "sync"}                           pull keys, bans and routers from
                                           the control plane now
  {"cmd": "banned"}                         peers banned by the control plane
  {"cmd": "quit"}                           leave the mesh and exit

Each command gets one JSON line back. Same environment as conformance.py; the
JavaScript SDK ships the same runner (dist/conformance-join.js).
"""

import base64
import json
import logging
import os
import sys
import traceback

import trio
from google.protobuf import json_format

from ._proto import agentmesh_pb2 as pb
from .mesh import AgentMesh
from .session import MeshSession


def _require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"{name} is required")
    return value


def _emit(obj: dict) -> None:
    print(json.dumps(obj), flush=True)


def _labels_from_env(name: str) -> dict[str, str]:
    """Labels from an environment variable written "k=v,k2=v2"; a pair without
    "=" is refused (parseRequiredLabels), so a typo never switches a floor off."""
    out: dict[str, str] = {}
    for pair in os.environ.get(name, "").split(","):
        if not pair.strip():
            continue
        key, sep, value = pair.partition("=")
        if not sep:
            raise SystemExit(f"{name}: invalid label {pair.strip()!r}: expected key=value")
        out[key.strip()] = value.strip()
    return out


def _root_cause(err: BaseException) -> BaseException:
    # trio wraps a failure in one ExceptionGroup per nursery it crossed.
    while isinstance(err, BaseExceptionGroup) and len(err.exceptions) == 1:
        err = err.exceptions[0]
    return err


async def _handle(session: MeshSession, command: dict) -> dict:
    cmd = command.get("cmd")
    try:
        if cmd == "auth":
            timeout_s = float(command["timeout_ms"]) / 1000.0 if "timeout_ms" in command else 15.0
            with trio.fail_after(timeout_s):
                verified = await session.authenticate(command["addr"])
            return {
                "cmd": cmd,
                "ok": True,
                "peer_id": verified.peer_id,
                "roles": verified.roles,
                "labels": verified.labels,
                "expiration": int(verified.expiration.timestamp()),
            }
        if cmd == "discover":
            providers = await session.discover(command.get("type", "mcp"), command.get("name"))
            return {"cmd": cmd, "ok": True, "providers": [{"peer_id": p.peer_id, "addrs": p.addrs} for p in providers]}
        if cmd == "tools":
            with trio.fail_after(15):
                tools = await session.list_tools(command["addr"], command.get("service", ""), required_labels=command.get("required_labels"))
            return {"cmd": cmd, "ok": True, "tools": [t.name for t in tools]}
        if cmd == "call":
            with trio.fail_after(15):
                result = await session.call_tool(
                    command["addr"], command.get("service", ""), command["tool"], command.get("args") or {}, required_labels=command.get("required_labels")
                )
            return {"cmd": cmd, "ok": True, "is_error": result.is_error, "text": result.text}
        if cmd == "routers":
            return {
                "cmd": cmd,
                "ok": True,
                "routers": [r.peer_id for r in session.routers],
                "go_away_received": dict(session.go_away_received),
            }
        if cmd == "sync":
            result = await session.sync()
            return {
                "cmd": cmd,
                "ok": not result.errors,
                "error": "; ".join(result.errors),
                "keys_changed": result.keys_changed,
                "refreshed": result.refreshed,
                "trusted_keys": [k.hex() for k in session.mesh.credential.control_plane_keys],
                "biscuit": base64.b64encode(session.mesh.credential.biscuit).decode(),
                "banned": session.banned.peers(),
                "router_addresses": list(session.mesh.credential.router_addresses),
            }
        if cmd == "banned":
            return {"cmd": cmd, "ok": True, "banned": session.banned.peers()}
        if cmd == "http":
            caller = session
            for rule in command.get("task_rules") or []:
                caller = caller.attenuate(json_format.ParseDict(rule, pb.TaskAuthorizationRule()))
            if command.get("seal"):
                caller = caller.seal()
            with trio.fail_after(15):
                res = await caller.request(
                    command["addr"],
                    command.get("service", ""),
                    command.get("path", "/"),
                    method=command.get("method", "GET"),
                    headers=command.get("headers"),
                    body=command.get("body"),
                )
            return {"cmd": cmd, "ok": True, "status": res.status, "headers": res.headers, "body": res.text}
        return {"cmd": cmd, "ok": False, "error": f"unknown command {cmd!r}"}
    except BaseException as err:  # noqa: BLE001 - the driver wants the failure, not a dead runner
        if isinstance(err, (KeyboardInterrupt, SystemExit, trio.Cancelled)):
            raise
        cause = _root_cause(err)
        traceback.print_exception(err, file=sys.stderr)
        return {"cmd": cmd, "ok": False, "error": f"{type(cause).__name__}: {cause}"}


async def main() -> None:
    # stdout carries the protocol lines only; every log goes to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING, force=True)
    control_plane_url = _require_env("AGENTMESH_CONTROL_PLANE_URL")
    # Enrollment is with a bootstrap token or a platform JWT, as the examples
    # offer; a JWT file is read again at every refresh.
    bootstrap_token_path = os.environ.get("AGENTMESH_BOOTSTRAP_TOKEN_PATH")
    jwt_path = os.environ.get("AGENTMESH_JWT_PATH")
    if (bootstrap_token_path is None) == (jwt_path is None):
        raise RuntimeError("exactly one of AGENTMESH_BOOTSTRAP_TOKEN_PATH or AGENTMESH_JWT_PATH is required")
    state_dir = _require_env("AGENTMESH_SDK_STATE_DIR")
    allow_insecure = os.environ.get("AGENTMESH_INSECURE_CONTROL_PLANE") == "1"
    # Labels this member declares at enrollment; the policy's allowed_labels
    # decide whether the control plane attests them. AGENTMESH_SDK_EGRESS_REQUIRE_LABELS
    # is the floor every provider this member calls must attest.
    labels = _labels_from_env("AGENTMESH_SDK_LABELS")
    egress_require_labels = _labels_from_env("AGENTMESH_SDK_EGRESS_REQUIRE_LABELS")
    router_selector = _labels_from_env("AGENTMESH_SDK_ROUTER_SELECTOR")
    router_prefer = _labels_from_env("AGENTMESH_SDK_ROUTER_PREFER")
    router_count_raw = os.environ.get("AGENTMESH_SDK_ROUTER_COUNT")
    redial_backoff_raw = os.environ.get("AGENTMESH_SDK_REDIAL_BACKOFF_SECONDS")
    # AGENTMESH_SDK_ROUTER_CHECK_SECONDS shortens how often the held routers are
    # checked and how soon a failed refresh is retried, so a test that moves
    # a router sees the member follow it within its budget.
    router_check = os.environ.get("AGENTMESH_SDK_ROUTER_CHECK_SECONDS")
    router_options: dict[str, object] = (
        {"router_check_interval": float(router_check), "refresh_retry": float(router_check)} if router_check else {}
    )
    if router_count_raw:
        router_options["routers"] = int(router_count_raw)
    if redial_backoff_raw:
        router_options["router_redial_backoffs"] = [float(s.strip()) for s in redial_backoff_raw.split(",") if s.strip()]

    mesh = AgentMesh.enroll(
        control_plane_url,
        bootstrap_token_path=bootstrap_token_path,
        jwt_path=jwt_path,
        state_dir=state_dir,
        allow_insecure=allow_insecure,
        labels=labels or None,
        poll_interval=0.2,
    )
    # The test drives every pull itself; only gossip events bring one forward.
    # AGENTMESH_SDK_ROUTERS, peer IDs, joins through those routers only, so the test
    # can put two members on different routers.
    only = {p for p in os.environ.get("AGENTMESH_SDK_ROUTERS", "").split(",") if p}
    router_addresses = [a for a in mesh.credential.router_addresses if any(a.endswith(f"/p2p/{p}") for p in only)] if only else None
    async with mesh.join(
        router_addresses=router_addresses,
        router_selector=router_selector or None,
        router_prefer=router_prefer or None,
        control_plane_sync_interval=0,
        control_plane_sync_jitter=0,
        egress_require_labels=egress_require_labels or None,
        **router_options,
    ) as session:
        _emit(
            {
                "sdk": "python",
                "peer_id": session.peer_id,
                "routers": [{"peer_id": r.peer_id, "addr": str(r.addr), "roles": r.credential.roles} for r in session.routers],
                "biscuit": base64.b64encode(mesh.credential.biscuit).decode(),
                "trusted_keys": [k.hex() for k in mesh.credential.control_plane_keys],
            }
        )
        while True:
            line = await trio.to_thread.run_sync(sys.stdin.readline)
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                command = json.loads(line)
            except json.JSONDecodeError as err:
                _emit({"ok": False, "error": f"not JSON: {err}"})
                continue
            if command.get("cmd") == "quit":
                _emit({"cmd": "quit", "ok": True})
                break
            _emit(await _handle(session, command))


if __name__ == "__main__":
    trio.run(main)
