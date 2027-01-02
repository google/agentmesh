# Lock coding agents to the company's models

A one-minute recording on one machine. The admin pushes a `gateway_policy`
that locks every enrolled laptop's LLM gateway to the `mesh` trust zone. The
developer's laptop applies it at once: public providers are blocked, and
switching to `public`, detaching from the mesh or starting an agent in public
mode is refused. Antigravity CLI still works, through `agentmesh-node wrap`:
its prompt goes to the company's model on another node, with no public spend.

`record.sh` produces it with [VHS](https://github.com/charmbracelet/vhs). The
scenes below are what it types; the captions are in `captions.txt`.

## Before recording

```bash
make build                          # ./bin/agentmesh-one and ./bin/agentmesh-node
ollama pull llama3.2:3b             # Ollama listening on 127.0.0.1:11434
```

`record.sh` creates `llama3.2-3b-24k` from `Modelfile` (Llama 3.2 3B with a
24k context, because Antigravity sends about 19k tokens with every request)
and loads it before the first take. Any model that supports tools works; set
`MODEL`, and `OLLAMA_URL` for an Ollama on another address. On a GPU with
4 GB, start Ollama with `OLLAMA_NUM_PARALLEL=1 OLLAMA_FLASH_ATTENTION=1
OLLAMA_KV_CACHE_TYPE=q8_0` so the model and its context fit.

Tools: `vhs`, `ttyd`, `ffmpeg`, `tmux`, `jq`, `python3`, `curl`, `ollama`,
and the DejaVu Sans Mono font.

Scene 4 runs the Antigravity CLI, `agy`. It must be on `PATH`, or in the
directory named by `AGY_DIR`. When `agy` is a Windows binary called from
WSL, `AGY_DIR` can hold a small `agy` script that names the gateway
variables `wrap` sets (`AGY_*`, `AGENTMESH_*`) in `WSLENV` before it runs the
Windows binary.

Antigravity sends the definitions of its tools with every prompt, and a small
model follows them readily, so the prompt in scene 4 asks for a direct answer
without a tool call. Even so, it sometimes prints a JSON tool call, or echoes
part of the agent's prompt, instead of a sentence. `record.sh` checks each take and records it again, up to
`MAX_TAKES` (4) times.

## Scenes

The panes: the admin (top left), the company's model server (bottom left)
and the developer's laptop (right). The control plane and the laptop's
gateway daemon run off camera; the model server is started in its pane with
the full command, and its log goes through `audit.py`, which prints one line
per chat request it authorizes (`ALLOW`) or refuses (`DENY`).

### Before the first frame

`agentmesh-one` starts with `policy.json`: every node may call
`system://mesh.catalog` and `inference://*`, and publish `inference://*`.
The model server publishes Ollama as `inference://company-llm`
(`model-server.yaml`). The laptop runs the gateway attached to the mesh:

```bash
agentmesh-node run --gateway --mode mesh --control-plane $URL \
  --bootstrap-token-path data/laptop.token --bind-addr 127.0.0.1:18080 \
  --allow-loopback --listen /ip4/127.0.0.1/tcp/0 --control-plane-sync-interval 5s
```

The demo pulls the policy every 5 seconds (15 minutes by default); a policy
event brings the pull forward.

### 1. The admin locks the mode

```bash
jq .gateway_policy policy-locked.json
curl -sS $URL/policies -H "Authorization: Bearer $(cat data/admin-token)" \
  -H "Content-Type: application/json" --data-binary @policy-locked.json; echo
```

`policy-locked.json` is `policy.json` plus:

```json
"gateway_policy": { "locked_mode": "GATEWAY_MODE_MESH", "forbid_mesh_detach": true }
```

### 2. The laptop applied it

```bash
agentmesh-node mode
```

`Mode: MESH (ORG LOCKED)`; every public provider, and the local Ollama
provider, is `blocked (mode)`.

### 3. Three attempts to get around it

```bash
agentmesh-node mode public
agentmesh-node detach
agentmesh-node wrap -p -- agy
```

Each one is refused: `forbidden by mesh policy`.

### 4. Antigravity, through the company's model

```bash
agentmesh-node wrap -m -- agy -p "Answer directly in one short sentence, without calling any tool: why should source code stay inside the company?"
```

The banner reads `ORG-LOCKED`. The answer comes from `company-llm` on the
model server, which logs `ALLOW` for each request, and the session receipt
shows no public spend. The wait for the answer is cut, and the caption says
so.
