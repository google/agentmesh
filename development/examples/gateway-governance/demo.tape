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

# The gateway-governance recording, for VHS (https://github.com/charmbracelet/vhs).
# record.sh runs it from the work directory it prepares. layout.sh starts the
# mesh off camera; pane focus and caption changes are off camera too, through
# ctl.sh. Every command after that is typed on camera as shown. The only cut
# is the wait for the model's answer, and caption 5 says so on screen.

Output "out/raw.mp4"

Require tmux
Require jq
Require python3
Require agentmesh-one
Require agentmesh-node

Set Shell "bash"
Set Width 1920
Set Height 1080
Set FontFamily "DejaVu Sans Mono"
Set FontSize 18
Set Padding 14
Set Framerate 30
Set TypingSpeed 40ms
Set Theme "Dracula"
Set CursorBlink false

# --- setup, off camera ----------------------------------------------------------------
Hide
Type "bash kit/layout.sh"
Enter
Wait+Screen@240s /publishes inference:\/\/company-llm/
Sleep 1s

# --- hook: typed while hidden, so the very first frame already shows it in full ------
Ctrl+B
Type ":"
Type@1ms `run-shell "bash #{@ctl} cap 1"`
Enter
Wait+Screen@20s /decides where they go\./
Sleep 500ms
Show
Sleep 5s

# --- step 1: the admin locks the mode -------------------------------------------------------
Hide
Ctrl+B
Type ":"
Type@1ms `run-shell "bash #{@ctl} go admin; bash #{@ctl} cap 2"`
Enter
Show
Sleep 2s
Type "jq .gateway_policy policy-locked.json"
Enter
Sleep 3s
Type@30ms `curl -sS $URL/policies -H "Authorization: Bearer $(cat data/admin-token)" -H "Content-Type: application/json" --data-binary @policy-locked.json; echo`
Enter
Wait+Screen@20s /"success":\s*true/
Sleep 4s

# --- step 2: the laptop applied it -----------------------------------------------------------
Hide
Ctrl+B
Type ":"
Type@1ms `run-shell "bash #{@ctl} go dev; bash #{@ctl} cap 3"`
Enter
Show
Sleep 2s
Type "agentmesh-node mode"
Enter
Wait+Screen@20s /ORG LOCKED/
Sleep 6s

# --- step 3: three attempts to get around it -------------------------------------------------
Hide
Ctrl+B
Type ":"
Type@1ms `run-shell "bash #{@ctl} cap 4"`
Enter
Show
Sleep 1500ms
Type "clear"
Enter
Type "agentmesh-node mode public"
Enter
Sleep 2s
Type "agentmesh-node detach"
Enter
Sleep 2s
Type "agentmesh-node wrap -p -- agy"
Enter
Wait+Screen@20s /(?s)forbidden.*forbidden.*forbidden/
Sleep 5s

# --- step 4: Antigravity, through the company's model ----------------------------------------
Type "clear"
Enter
Type@30ms `agentmesh-node wrap -m -- agy -p "Answer directly in one short sentence, without calling any tool: why should source code stay inside the company?"`
Enter
Wait+Screen@30s /ORG-LOCKED/
Sleep 1500ms
Hide
Ctrl+B
Type ":"
Type@1ms `run-shell "bash #{@ctl} cap 5"`
Enter
Show
Sleep 5s
Hide
Wait+Screen@180s /Public spend/
Sleep 1s
Ctrl+B
Type ":"
Type@1ms `run-shell "bash #{@ctl} cap 6; bash #{@ctl} snap"`
Enter
Sleep 4s
Show
Sleep 6s
Screenshot "out/thumbnail.png"
Sleep 3s

# --- close -----------------------------------------------------------------------------------
Hide
Ctrl+B
Type ":"
Type@1ms `run-shell "bash #{@ctl} cap 7"`
Enter
Show
Sleep 12s
