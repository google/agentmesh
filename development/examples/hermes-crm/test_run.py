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

"""Regression checks for the evidence used by the example."""

import sqlite3
import unittest
from contextlib import closing

from crm import set_stage, snapshot
from run import WRITE, verify_denial

REJECTION = {"error": "auth rejected by provider: authorization denied"}
CALL = {"msg": "[MCP] call_remote_tool called", "peer_id": "provider", "tool": WRITE}
DENIAL = {
    "msg": "Audit Traceability",
    "peer_id": "reader",
    "target": "mcp://crm-write",
    "decision": "deny",
    "reason": "biscuit: denied by no matching policies",
}


class EvidenceTest(unittest.TestCase):
    def test_direct_call(self):
        old = {"msg": f"[MCP] call_remote_tool called for peer provider, tool {WRITE}"}
        for call in (old, CALL):
            verify_denial(REJECTION, [call], [DENIAL], "provider", "reader")

    def test_unrelated_log_entries(self):
        calls = [{}, {"msg": CALL["msg"], "peer_id": "other"}, CALL]
        audit = [{"msg": "Audit Traceability"}, DENIAL]
        verify_denial(REJECTION, calls, audit, "provider", "reader")

    def test_missing_or_unrelated_evidence(self):
        for reply, calls, audit in (
            ({"error": "timeout"}, [CALL], [DENIAL]),
            (REJECTION, [], [DENIAL]),
            (REJECTION, [CALL, CALL], [DENIAL]),
            (REJECTION, [{"msg": CALL["msg"], "peer_id": "provider"}], [DENIAL]),
            (REJECTION, [CALL], [{"msg": DENIAL["msg"], "peer_id": "reader"}]),
            (REJECTION, [CALL], [{k: v for k, v in DENIAL.items() if k != "decision"}]),
            (REJECTION, [CALL], [DENIAL, DENIAL]),
            (REJECTION, [CALL | {"peer_id": "other"}], [DENIAL]),
            (REJECTION, [CALL | {"tool": "mcp://crm-read/get_contact"}], [DENIAL]),
            (REJECTION, [CALL], []),
            (REJECTION, [CALL], [DENIAL | {"peer_id": "control"}]),
            (REJECTION, [CALL], [DENIAL | {"target": "mcp://crm-read"}]),
            (REJECTION, [CALL], [DENIAL | {"reason": "biscuit is revoked"}]),
            (REJECTION, [CALL], [DENIAL | {"decision": "allow"}]),
        ):
            with (
                self.subTest(reply=reply, calls=calls, audit=audit),
                self.assertRaises(RuntimeError),
            ):
                verify_denial(reply, calls, audit, "provider", "reader")

    def test_missing_contact(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("CREATE TABLE contact (stage, revision, read_calls, write_calls)")
            with self.assertRaisesRegex(RuntimeError, "missing CRM contact"):
                snapshot(db)

    def test_invalid_stage_still_counts_as_a_write_attempt(self):
        with closing(sqlite3.connect(":memory:", isolation_level=None)) as db:
            db.execute("CREATE TABLE contact (stage, revision, read_calls, write_calls)")
            db.execute("INSERT INTO contact VALUES ('qualified', 1, 1, 1)")
            with self.assertRaises(ValueError):
                set_stage(db, "invalid")
            self.assertEqual(
                snapshot(db),
                {"stage": "qualified", "revision": 1, "read_calls": 1, "write_calls": 2},
            )
