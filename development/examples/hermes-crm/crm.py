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

"""Two stdio MCP services share one disposable contact."""

import sqlite3
import sys
from contextlib import closing

from mcp.server import MCPServer


def snapshot(db):
    row = db.execute("SELECT stage, revision, read_calls, write_calls FROM contact").fetchone()
    if row is None:
        raise RuntimeError("missing CRM contact")
    return dict(zip(("stage", "revision", "read_calls", "write_calls"), row))


def get_contact(db):
    db.execute("UPDATE contact SET read_calls = read_calls + 1")
    return snapshot(db)


def set_stage(db, stage):
    # Commit the attempt even if validation fails.
    db.execute("UPDATE contact SET write_calls = write_calls + 1")
    if stage not in ("qualified", "lost"):
        raise ValueError("unknown stage")
    db.execute("UPDATE contact SET stage = ?, revision = revision + 1", (stage,))
    return snapshot(db)


if __name__ == "__main__":
    service, path = sys.argv[1:]
    server = MCPServer(service)
    with closing(sqlite3.connect(path, isolation_level=None, check_same_thread=False)) as db:
        if service == "crm-read":

            @server.tool(name="get_contact")
            def read() -> dict:
                """Read the demo contact."""
                return get_contact(db)

        elif service == "crm-write":

            @server.tool(name="set_stage")
            def write(stage: str) -> dict:
                """Set the demo contact stage."""
                return set_stage(db, stage)

        else:
            raise ValueError(service)
        server.run()
