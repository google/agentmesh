---
title: "Lock Coding Agents to the Company's Models"
linkTitle: "Lock Coding Agents"
weight: 7
---

The admin decides where coding agents send their prompts. One
`gateway_policy` locks the LLM gateway on every enrolled laptop to the
`mesh` trust zone: public providers are blocked, and the developer can
neither switch to `public` nor leave the mesh. Antigravity CLI keeps
working; its prompts go to the company's own model, served by another node.
The recording runs the control plane, the model server and the laptop on
one machine.

<video autoplay loop muted playsinline controls style="width: 100%; border-radius: 8px;">
  <source src="../../../demo-gateway-governance.mp4" type="video/mp4">
</video>

Source: [`development/examples/gateway-governance/`](https://github.com/google/agentmesh/tree/main/development/examples/gateway-governance).
The scenes, the captions and the recording recipe are in its
[`SCRIPT.md`](https://github.com/google/agentmesh/blob/main/development/examples/gateway-governance/SCRIPT.md).

## The idea

A coding agent sends its prompt, and often the code it is working on, to
whichever provider it is configured for. A
[local LLM gateway](../../guides/llm-gateway/) on the laptop routes those
calls, and the mesh policy sets its ceiling. Locking the mode to `mesh` is
one policy update, and every laptop applies it on its next sync.

## The pieces

**The lock** ([`policy-locked.json`](https://github.com/google/agentmesh/blob/main/development/examples/gateway-governance/policy-locked.json)).
The mesh policy plus a
[`gateway_policy`](../../reference/policy/#gateway-policy-gateway_policy):
`locked_mode: GATEWAY_MODE_MESH` and `forbid_mesh_detach: true`.

**The model server** ([`model-server.yaml`](https://github.com/google/agentmesh/blob/main/development/examples/gateway-governance/model-server.yaml))
publishes Ollama, on its own loopback, as `inference://company-llm`.

**The laptop** runs `agentmesh-node run --gateway --mode mesh`, attached to
the mesh, and starts Antigravity through `agentmesh-node wrap`.

**[`audit.py`](https://github.com/google/agentmesh/blob/main/development/examples/gateway-governance/audit.py)**
filters the model server's log to one line per chat request it authorizes
or refuses.

## What happens

1. The admin posts the policy with the lock (`POST /policies`).
2. The laptop applies it within seconds: `agentmesh-node mode` shows
   `MESH (ORG LOCKED)`, and every public provider is `blocked (mode)`.
3. `agentmesh-node mode public`, `agentmesh-node detach` and
   `agentmesh-node wrap -p` are refused: `forbidden by mesh policy`.
4. `agentmesh-node wrap -m -- agy` runs Antigravity. Its requests reach
   `company-llm` on the model server, which logs `ALLOW`, and the session
   receipt shows no public spend.

The same ceilings can also come from an OS-managed policy file deployed by
MDM; the two are merged, and the strictest wins. See
[Managed OS and control-plane governance](../../guides/llm-gateway/#managed-os-and-control-plane-governance).
