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

"""Reads the model server's agentmesh-node log on stdin and prints the lines a
viewer needs: that the node is online, the model it publishes, and one line per
chat request it authorizes or refuses.

    agentmesh-node run ... 2>&1 | AUDIT_RAW=<file> python3 audit.py

Model listings (GET /v1/models) and system://mesh.catalog lookups are routine
and not shown. AUDIT_RAW keeps the unfiltered log in a file as well.
"""

import json
import os
import re
import sys
from contextlib import nullcontext

AUDIT = re.compile(r"Audit Traceability\s+(\{.*\})\s*$")
REGISTERED = re.compile(r"Registered and announced SERVICE_TYPE_INFERENCE/(\S+)")
COLOR = {
    "ALLOW": "\033[1;38;2;74;222;128m",   # green
    "DENY": "\033[1;38;2;248;113;113m",   # red
    "INFO": "\033[1;38;2;34;211;238m",    # cyan
}
RESET = "\033[0m"
TTY = sys.stdout.isatty()


def tag(kind):
    word = f"{kind:<7}"
    return f"{COLOR[kind]}{word}{RESET}" if TTY and kind in COLOR else word


def verdict(line):
    m = AUDIT.search(line)
    if m:
        try:
            d = json.loads(m.group(1))
        except json.JSONDecodeError:
            return None
        target = d.get("target", "")
        if target.startswith("system://") or d.get("method") == "GET":
            return None
        decision = d.get("decision", "?").upper()
        peer = d.get("peer_id", "")
        name = target.split("://", 1)[-1]
        return f"{tag(decision)}{d.get('method', '')} {d.get('path', '')} → {name}  from {peer[:12]}…"
    m = REGISTERED.search(line)
    if m:
        return f"{tag('INFO')}publishes inference://{m.group(1)} (Llama 3.2 3B)"
    if "Agent Mesh Node Online" in line:
        return f"{tag('INFO')}Agent Mesh node online"
    if line.startswith("PeerID:"):
        return f"{tag('INFO')}{line}"
    return None


raw_path = os.environ.get("AUDIT_RAW")
try:
    with (open(raw_path, "a", encoding="utf-8") if raw_path else nullcontext()) as raw:
        for raw_line in sys.stdin:
            if raw:
                raw.write(raw_line)
                raw.flush()
            out = verdict(raw_line.rstrip("\n"))
            if out:
                print(out, flush=True)
except KeyboardInterrupt:
    pass
