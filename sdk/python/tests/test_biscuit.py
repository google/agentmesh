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

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import biscuit_auth as ba
import pytest

from agent_mesh.biscuit import (
    ROLE_ROUTER,
    BiscuitVerificationError,
    NotABiscuitError,
    attenuate_biscuit,
    require_role,
    seal_biscuit_for_wire,
    verify_peer_biscuit,
)
from agent_mesh.controlplane import ROLE_NODE

FIXTURE = json.loads((Path(__file__).resolve().parents[2] / "testdata" / "biscuit_vectors.json").read_text())
# The vectors expire in 2035; pin "now" so they stay valid for the test's lifetime.
NOW = datetime(2026, 9, 23, tzinfo=timezone.utc)


@pytest.mark.parametrize("v", FIXTURE["vectors"], ids=[v["name"] for v in FIXTURE["vectors"]])
def test_go_minted_biscuit(v):
    trusted = [bytes.fromhex(k) for k in v["trusted_keys"]]
    token = base64.b64decode(v["biscuit"])
    if not v["valid"]:
        with pytest.raises(BiscuitVerificationError):
            verify_peer_biscuit(token, v["peer_id"], trusted, NOW)
        return
    verified = verify_peer_biscuit(token, v["peer_id"], trusted, NOW)
    assert verified.peer_id == v["peer_id"]
    assert verified.expiration == datetime.fromtimestamp(v["expiration"], tz=timezone.utc)
    assert verified.roles == v["roles"]
    assert verified.verifying_key.hex() == FIXTURE["control_plane_key"]
    if v["has_router_role"]:
        require_role(verified, ROLE_ROUTER)
        with pytest.raises(BiscuitVerificationError):
            require_role(verified, ROLE_NODE)
    else:
        require_role(verified, ROLE_NODE)
        with pytest.raises(BiscuitVerificationError):
            require_role(verified, ROLE_ROUTER)
        assert verified.labels == FIXTURE["node_token_labels"]


def test_valid_token_is_refused_past_its_expiration():
    v = next(x for x in FIXTURE["vectors"] if x["valid"])
    after = datetime.fromtimestamp(v["expiration"], tz=timezone.utc) + timedelta(seconds=1)
    with pytest.raises(BiscuitVerificationError, match="expired"):
        verify_peer_biscuit(base64.b64decode(v["biscuit"]), v["peer_id"], [bytes.fromhex(k) for k in v["trusted_keys"]], after)


def test_no_trusted_keys_means_nothing_verifies():
    v = next(x for x in FIXTURE["vectors"] if x["valid"])
    with pytest.raises(BiscuitVerificationError, match="no trusted control plane key"):
        verify_peer_biscuit(base64.b64decode(v["biscuit"]), v["peer_id"], [], NOW)


def test_tokens_minted_here_verify_and_report_their_facts():
    kp = ba.KeyPair()
    token = ba.BiscuitBuilder(
        'node("12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB");'
        "expiration(2035-01-01T00:00:00Z); expiration(2034-06-01T00:00:00Z);"
        'role("mesh:role:node"); label("team", "plat\\"form");'
    ).build(kp.private_key)
    verified = verify_peer_biscuit(token.to_bytes(), "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB", [kp.public_key.to_bytes()], NOW)
    # The earliest expiration binds.
    assert verified.expiration == datetime(2034, 6, 1, tzinfo=timezone.utc)
    assert verified.labels == {"team": 'plat"form'}
    assert verified.roles == ["mesh:role:node"]


# Go-generated tokens (hack/gen-sdk-datalog): each appended block is built
# below attenuate_biscuit, which refuses to write most of them.
_TAR = json.loads((Path(__file__).resolve().parents[2] / "testdata" / "tar_conformance.json").read_text())
_TAR_VECTORS = {v["name"]: v for v in _TAR["vectors"]}


def _verify_tar_vector(name: str):
    return verify_peer_biscuit(
        base64.b64decode(_TAR_VECTORS[name]["biscuit_b64"]),
        _TAR["caller_peer_id"],
        [base64.b64decode(_TAR["public_key_b64"])],
        datetime.fromisoformat(_TAR["evaluation_time"]),
    )


@pytest.mark.parametrize(
    ("name", "error"),
    [
        ("block_with_rule_rejected", "block 1: non-authority block does not match single tar_block"),
        ("block_with_check_rejected", "block 1: non-authority block does not match single tar_block"),
        ("block_with_two_facts_rejected", "block 1: non-authority block does not match single tar_block"),
        ("block_with_wrong_predicate_rejected", "block 1: non-authority block does not match single tar_block"),
        ("block_with_bytes_term_rejected", "block 1: non-authority block does not match single tar_block"),
        ("block_with_unknown_proto_field_rejected", "block 1: TaskAuthorizationRule in tar_block contains unknown protobuf wire fields"),
        ("empty_allowed_services_in_rule_rejected", "block 1: TaskAuthorizationRule.rules\\[0\\]: TaskRule.allowed_services must not be empty"),
        ("nine_blocks_rejected", "biscuit carries 9 appended blocks; maximum is 8"),
        ("expired_tar_block_rejected", "effective expiration 2020-01-01T00:00:00"),
    ],
)
def test_a_peer_biscuit_whose_appended_blocks_are_not_a_valid_tar_chain_is_refused(name, error):
    with pytest.raises(BiscuitVerificationError, match=error):
        _verify_tar_vector(name)


def test_a_peer_biscuit_with_a_tar_chain_lapses_at_its_earliest_tar_block():
    verified = _verify_tar_vector("two_hop_intersection_mcp_allowed")
    assert [r.name for r in verified.task_rules] == ["orchestrator-hop", "subagent-hop"]
    assert verified.expiration == datetime(2034, 3, 1, tzinfo=timezone.utc)


def test_tar_expire_datetime_handles_max_valid_protobuf_timestamp():
    from google.protobuf.timestamp_pb2 import Timestamp
    from agent_mesh._proto import agentmesh_pb2
    from agent_mesh.tar import _tar_expire_datetime

    rule = agentmesh_pb2.TaskAuthorizationRule(
        name="max-ts",
        expire_time=Timestamp(seconds=253402300799, nanos=999999999),
    )
    got = _tar_expire_datetime(rule)
    assert got == datetime(9999, 12, 31, 23, 59, 59, 999999, tzinfo=timezone.utc)


def test_seal_biscuit_for_wire_is_idempotent_and_rejects_further_attenuation():
    from agent_mesh._proto import agentmesh_pb2

    kp = ba.KeyPair()
    peer_id = "12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB"
    pub = kp.public_key.to_bytes()
    raw = ba.BiscuitBuilder(
        'node("12D3KooWA4Xop1JaT3MHxwYMkCepYsv4iPVopMXwCz5iHYdBfeSB");'
        'expiration(2035-01-01T00:00:00Z); role("mesh:role:node");'
    ).build(kp.private_key).to_bytes()

    rule = agentmesh_pb2.TaskAuthorizationRule(
        name="tasks/hop",
        rules=[agentmesh_pb2.TaskRule(allowed_services=["mcp://calc"])],
    )

    sealed = seal_biscuit_for_wire(raw)
    assert sealed != raw
    assert verify_peer_biscuit(sealed, peer_id, [pub], NOW).peer_id == peer_id
    with pytest.raises(BiscuitVerificationError):
        attenuate_biscuit(sealed, rule, [pub])
    # Idempotent on an already-sealed token.
    assert seal_biscuit_for_wire(sealed) == sealed

    # Preserves appended tar_block rules and seals attenuated tokens idempotently.
    att = attenuate_biscuit(raw, rule, [pub])
    sealed_att = seal_biscuit_for_wire(att)
    verified_att = verify_peer_biscuit(sealed_att, peer_id, [pub], NOW)
    assert [r.name for r in verified_att.task_rules] == ["tasks/hop"]
    assert seal_biscuit_for_wire(sealed_att) == sealed_att
    with pytest.raises(BiscuitVerificationError):
        attenuate_biscuit(sealed_att, rule, [pub])

    # Non-biscuit inputs fail with NotABiscuitError.
    for invalid in (b"", b"not-a-biscuit"):
        with pytest.raises(NotABiscuitError):
            seal_biscuit_for_wire(invalid)


def test_tar_validation_rejects_trailing_newlines():
    from agent_mesh._proto import agentmesh_pb2
    from agent_mesh.tar import parse_tar_block_source, validate_service_pattern, validate_task_rule

    validate_service_pattern("mcp://foo")
    with pytest.raises(ValueError):
        validate_service_pattern("mcp://foo\n")

    valid_rule = agentmesh_pb2.TaskRule(
        allowed_services=["mcp://calc"],
        operation=agentmesh_pb2.TaskOperation(allowed_methods=["GET"]),
    )
    validate_task_rule(valid_rule)

    bad_method_rule = agentmesh_pb2.TaskRule(
        allowed_services=["mcp://calc"],
        operation=agentmesh_pb2.TaskOperation(allowed_methods=["GET\n"]),
    )
    with pytest.raises(ValueError, match="invalid HTTP method"):
        validate_task_rule(bad_method_rule)

    with pytest.raises(ValueError, match="single tar_block"):
        parse_tar_block_source('tar_block("abc")\nextra')
