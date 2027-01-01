# Kubernetes Agent Sandbox

Two [Agent Sandbox](https://agent-sandbox.sigs.k8s.io) pods, each with its own service account, call `mcp://calculator` through a shared `agentmesh-node`. The mesh policy allows `agent-a` and not `agent-b`. Sandboxes and nodes use the tokens that Kubernetes issues, so there are no shared secrets.

The [guide](../../../site/content/docs/guides/agent-sandbox.md) explains how it works.

```sh
./run.sh        # create a kind cluster and run every case
./run.sh down   # delete the cluster and .run/
```

Needs kind v0.24 or later, kubectl, Helm, Docker and bash (Linux, macOS, or Git Bash on Windows). `AGENTMESH_TAG` and `AGENTMESH_REGISTRY` select other images than the tested release. The Helm charts come from this checkout.

```text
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

For local testing only: it uses plain HTTP inside the cluster and does not verify the TLS certificate of the cluster's issuer.
