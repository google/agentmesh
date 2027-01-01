---
title: "Kubernetes Agent Sandbox"
linkTitle: "Agent Sandbox"
weight: 5
---

[Agent Sandbox](https://agent-sandbox.sigs.k8s.io) runs each agent in a pod of
its own, described by a `Sandbox` resource. This guide gives every sandbox its
own mesh identity, using the service account token that Kubernetes already
issues. One sandbox may call `mcp://calculator`, the other may not, and a
network policy keeps both from going around the mesh.

The example is in
[`development/examples/agent-sandbox/`](https://github.com/google/agentmesh/tree/main/development/examples/agent-sandbox).
Its `run.sh` creates a kind cluster and checks the cases below:

```sh
cd development/examples/agent-sandbox
./run.sh
```

For sandboxes that OpenShell manages, see
[OpenShell and Substrate](../openshell-and-substrate/).

## How the pieces fit

```mermaid
flowchart LR
  subgraph sandboxes["namespace sandboxes"]
    A["agent-a"]
    B["agent-b"]
  end
  subgraph agentmesh["namespace agentmesh"]
    E["edge agentmesh-node"]
    CP["control plane"]
    R["router"]
  end
  subgraph remote["namespace remote"]
    P["agentmesh-node<br/>mcp://calculator"]
  end
  A -- "service account token" --> E
  B -- "service account token" --> E
  E -- "POST /token/exchange" --> CP
  E --> R --> P
```

- Kubernetes runs the sandbox and issues its token.
- The network policy limits a sandbox to the edge node and cluster DNS.
- The mesh decides which services each sandbox may call.

How strongly a sandbox is isolated from its node is up to the pod's
`runtimeClassName`, for example gVisor or Kata Containers. The example uses the
default runtime.

## The sandbox

Each `Sandbox` names its own service account and mounts a token for the mesh:

```yaml
apiVersion: agents.x-k8s.io/v1beta1
kind: Sandbox
metadata:
  name: agent-a
  namespace: sandboxes
spec:
  podTemplate:
    spec:
      serviceAccountName: agent-a
      automountServiceAccountToken: false
      # ...
      volumes:
        - name: mesh-token
          projected:
            sources:
              - serviceAccountToken:
                  path: token
                  audience: agentmesh-audience
                  expirationSeconds: 600
```

The token is only good for the mesh, because the Kubernetes API expects another
audience. `automountServiceAccountToken: false` keeps the usual API token out of
the pod. The agent sends the token in `X-Mesh-Authentication`. Kubernetes
replaces the file before the token expires, so read it again for every request.

## The policy

```json
"bindings": [
  { "role": "mesh:role:node", "members": ["user:system:serviceaccount:agentmesh:edge-agentmesh-node", "user:system:serviceaccount:remote:calc-agentmesh-node"] },
  { "role": "calc-user", "members": ["user:system:serviceaccount:sandboxes:agent-a"] }
]
```

The two nodes enroll with their own service account tokens in the same way. The
edge node's own identity has no role that can call a service. `agent-b` is a
valid identity without a role, so the edge node accepts its token and the
provider refuses its call.

## The network policy

Sandboxes may connect to the edge node and to cluster DNS. Nothing may connect
to a sandbox. The script checks the first part by calling the calculator pod
directly: it answers a pod without the policy and not `agent-a`.

A `NetworkPolicy` only works if the cluster's network plugin enforces it. The
one in kind does since v0.24.

## Deleting and recreating a sandbox

| Case | Result |
|---|---|
| A token of the old `agent-a`, after its pod is gone | still works |
| A new `agent-a` with the same service account | works, with no new secret |

The control plane checks the token's signature and expiry. It does not ask
Kubernetes whether the pod still exists, so access ends when the token expires
and not when the sandbox is deleted. That is why the example uses 600 seconds,
the shortest lifetime Kubernetes allows. The script does not wait that long.

Access belongs to the service account, not to one run of the sandbox. To keep a
later sandbox from inheriting it, remove the binding or use a new service
account. A removed binding takes effect once the provider's node has fetched the
new policy, which can take a few minutes. A token that the edge node has already
exchanged keeps its access until it expires.

## Logs

The control plane logs each exchange as `Border Crossing`, with the sandbox and
its roles. `agent-b` is known, but has none:

```text
"endpoint": "/token/exchange", "decision": "allow", "subject": "system:serviceaccount:sandboxes:agent-a", "roles": ["calc-user"]
"endpoint": "/token/exchange", "decision": "allow", "subject": "system:serviceaccount:sandboxes:agent-b", "roles": []
```

The provider logs each call as `Audit Traceability`. An allowed line names the
sandbox in `user`. A denied line only names the edge node, so look up the
sandbox in the control plane's line from the same moment.

## For a real deployment

- Use TLS for the control plane, and turn off
  `controlPlane.insecureSkipTlsVerify` when the cluster's issuer has a public
  certificate.
- The example lets anonymous clients read the cluster's issuer metadata and
  public signing keys. Managed clusters often publish them already.
- Set a `runtimeClassName` on the sandbox.
- DNS queries can carry data out of the cluster. Restrict which names sandboxes
  can resolve if that matters to you.
- Limit who may create pods in the `sandboxes` namespace. They can use its
  service accounts.
- Only let the sandboxes reach the edge node's port. This also limits who can
  use a copied token.

To clean up, run `./run.sh down`.
