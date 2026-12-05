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

from datetime import datetime, timedelta, timezone

import pytest
from mcp import types as mcp_types

from agent_mesh._proto import agentmesh_pb2 as pb
from agent_mesh.biscuit import VerifiedBiscuit
from agent_mesh.mcp_provider import pass_through_verdict


def caller(allowed_tools):
    task_rules = (
        []
        if allowed_tools is None
        else [
            pb.TaskAuthorizationRule(
                name="tasks/add-only",
                rules=[pb.TaskRule(allowed_services=["mcp://calc"], operation=pb.TaskOperation(allowed_tools=allowed_tools))],
            )
        ]
    )
    return VerifiedBiscuit(
        peer_id="12D3KooWcaller", expiration=datetime.now(timezone.utc) + timedelta(minutes=1), verifying_key=bytes(32), task_rules=task_rules
    )


def outcome(verdict):
    """The verdict's error code, or the verdict itself when it is not an error."""
    return verdict if isinstance(verdict, str) else verdict.error.code


def request(method, params=None):
    return mcp_types.JSONRPCRequest(jsonrpc="2.0", id=1, method=method, params=params)


def notification(method, params=None):
    return mcp_types.JSONRPCNotification(jsonrpc="2.0", method=method, params=params)


@pytest.mark.parametrize(
    "message,allowed_tools,want",
    [
        pytest.param(request("server/discover"), None, mcp_types.METHOD_NOT_FOUND, id="server/discover without task rules"),
        pytest.param(request("server/discover"), ["add"], mcp_types.METHOD_NOT_FOUND, id="server/discover under task rules"),
        pytest.param(request("tools/call", {"name": "sub"}), None, "forward", id="any call without task rules"),
        pytest.param(request("tools/call", {"name": "add"}), ["add"], "forward", id="an allowed tool"),
        pytest.param(request("tools/call", {"name": "sub"}), ["add"], 1001, id="a tool the task does not allow"),
        pytest.param(notification("tools/call", {"name": "sub"}), ["add"], "drop", id="a tools/call with no id"),
        pytest.param(notification("notifications/cancelled", {"requestId": 1}), ["add"], "forward", id="a notification"),
        pytest.param(request("tools/call", {}), ["add"], mcp_types.INVALID_PARAMS, id="a tools/call with no name"),
        pytest.param(request("tools/call", {"name": 7}), ["add"], mcp_types.INVALID_PARAMS, id="a tools/call whose name is not a string"),
        pytest.param(request("tools/call", {"name": "add", "Name": "sub"}), ["add"], mcp_types.INVALID_PARAMS, id="a tools/call with a Name member"),
    ],
)
def test_the_pass_through_answers_drops_or_forwards_each_caller_message_as_agentmesh_node(message, allowed_tools, want):
    assert outcome(pass_through_verdict(message, caller(allowed_tools), "calc")) == want
