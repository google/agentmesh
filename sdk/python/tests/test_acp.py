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

"""Unit tests verifying first-class ACP service type support in the Python SDK."""

import pytest

from agent_mesh._proto import agentmesh_pb2 as pb
from agent_mesh.discovery import parse_service_target, service_key
from agent_mesh.libp2p_http import mesh_http_target
from agent_mesh.tar import validate_service_pattern, validate_task_authorization_rule, validate_task_rule


def test_acp_service_type_discovery_and_http_target():
    assert parse_service_target("acp://devbox") == ("acp", "devbox")
    assert service_key("acp", "devbox") != service_key("mcp", "devbox")
    assert mesh_http_target("acp://devbox", "/acp/v1/info") == "/acp/devbox/acp/v1/info"
    with pytest.raises(ValueError):
        parse_service_target("acp://")


def test_acp_tar_validation():
    validate_service_pattern("acp://devbox")
    validate_service_pattern("acp://*")
    with pytest.raises(ValueError):
        validate_service_pattern("acp://")

    ok_rule = pb.TaskRule(allowed_services=["acp://devbox", "acp://*"])
    validate_task_rule(ok_rule)

    tar = pb.TaskAuthorizationRule(name="tasks/acp-steer", rules=[ok_rule])
    validate_task_authorization_rule(tar)

    bad_rule = pb.TaskRule(allowed_services=["acp://"])
    with pytest.raises(ValueError):
        validate_task_rule(bad_rule)


def test_acp_proto_roundtrip():
    frame = pb.ACPStreamClientFrame(
        request_id="req-1",
        get_info=pb.ACPGetInfoRequest(),
    )
    decoded = pb.ACPStreamClientFrame.FromString(frame.SerializeToString())
    assert decoded.request_id == "req-1"
    assert decoded.WhichOneof("payload") == "get_info"
    assert pb.SERVICE_TYPE_ACP == 5
