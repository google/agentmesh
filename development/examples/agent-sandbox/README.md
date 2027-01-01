# Kubernetes Agent Sandbox

Two [Agent Sandbox](https://agent-sandbox.sigs.k8s.io) pods, each with its own
service account, call `mcp://calculator` through a shared `agentmesh-node`. The
mesh policy allows `agent-a` and not `agent-b`. Nobody hands a secret to a
sandbox or a node: each one uses the token Kubernetes gives it.

The guide is [`site/content/docs/guides/agent-sandbox.md`](../../../site/content/docs/guides/agent-sandbox.md).

```sh
./run.sh        # create a kind cluster and run every case
./run.sh down   # delete the cluster and .run/
```

Needs kind v0.24 or later, kubectl, helm, docker and bash (Linux, macOS, or Git
Bash on Windows). The agentmesh images are pinned to the release the example
was tested with. `AGENTMESH_TAG` selects another published commit or release,
and `AGENTMESH_REGISTRY` another registry. The Helm charts come from this
checkout.

```
== Each sandbox calls mcp://calculator with its own token
  PASS  agent-a (calc-user) adds 2 and 3                                   5.0
  PASS  agent-b (no role)                                                  refused
  PASS  agent-a without its token                                          401

== The network policy keeps a sandbox from going around the mesh
  PASS  the calculator itself, from a pod without the policy               reached
  PASS  the calculator itself, from agent-a                                blocked

== agent-a is deleted and recreated
  PASS  a token of the old agent-a, after its pod is gone                  5.0
  PASS  the new agent-a, with nothing handed to it                         5.0
```

For local testing only: plain http inside the cluster, and no TLS verification
for the cluster's issuer.
