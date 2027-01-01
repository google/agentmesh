---
title: "Kubernetes Agent Sandbox"
linkTitle: "Agent Sandbox"
weight: 5
---

[Agent Sandbox](https://agent-sandbox.sigs.k8s.io) runs each agent in a pod of its own, described by a `Sandbox` resource. This guide gives each sandbox its own mesh identity, using the service account token that Kubernetes issues. `agent-a` may call `mcp://calculator`, `agent-b` may not, and a network policy keeps both from going around the mesh.

The example is in [`development/examples/agent-sandbox/`](https://github.com/google/agentmesh/tree/main/development/examples/agent-sandbox). Its `run.sh` creates a kind cluster and checks the cases below:

```sh
cd development/examples/agent-sandbox
./run.sh
```

For sandboxes that OpenShell manages, see [OpenShell and Substrate](../openshell-and-substrate/).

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

The Kubernetes API does not accept this token, because it expects another audience. `automountServiceAccountToken: false` keeps the usual API token out of the pod.

The agent sends the token in `X-Mesh-Authentication`. Kubernetes replaces the file before the token expires, so read it again for every request.

## The policy

```json
"bindings": [
  { "role": "mesh:role:node", "members": ["user:system:serviceaccount:agentmesh:edge-agentmesh-node", "user:system:serviceaccount:remote:calc-agentmesh-node"] },
  { "role": "calc-user", "members": ["user:system:serviceaccount:sandboxes:agent-a"] }
]
```

The two nodes enroll with their own service account tokens. The edge node's own identity has no role that can call a service. `agent-b` is a valid identity without a role, so the edge node accepts its token and the provider refuses its call.

## The network policy

Sandboxes may connect only to the edge node and to cluster DNS, and nothing may connect to a sandbox. The script calls the calculator pod directly to check the first part: a pod without the policy reaches it, and `agent-a` does not.

A `NetworkPolicy` only works if the cluster's network plugin enforces it. The one in kind does since v0.24.

## Deleting and recreating a sandbox

Access ends when the token expires, not when the sandbox is deleted. The control plane checks the token's signature and expiry, and does not ask Kubernetes whether the pod still exists. The example therefore uses 600 seconds, the shortest lifetime Kubernetes allows. The script shows that the old token still works after the pod is gone, but does not wait for it to expire.

A new `agent-a` works without a new secret, because access belongs to the service account. To keep a later sandbox from inheriting it, remove the binding or use a new service account. A node applies a removed binding at its next policy sync, every 15 minutes by default, or sooner if it receives the update event. A token that the edge node has already exchanged keeps its access until it expires.

## Logs

The control plane logs each exchange as `Border Crossing`, with the sandbox and its roles:

```text
"endpoint": "/token/exchange", "decision": "allow", "subject": "system:serviceaccount:sandboxes:agent-a", "roles": ["calc-user"]
"endpoint": "/token/exchange", "decision": "allow", "subject": "system:serviceaccount:sandboxes:agent-b", "roles": []
```

The provider logs each call as `Audit Traceability`. An allowed line names the sandbox in `user`. A denied line only names the edge node, so look up the sandbox in the control plane's line from the same moment.

## For a real deployment

- Use TLS for the control plane, and turn off `controlPlane.insecureSkipTlsVerify` when the cluster's issuer has a public certificate.
- The example lets anonymous clients read the cluster's issuer metadata and public signing keys. Managed clusters often publish them already.
- Set a `runtimeClassName`, such as gVisor or Kata Containers, to isolate the sandbox from its node. The example uses the default runtime.
- DNS queries can carry data out of the cluster. Restrict which names sandboxes can resolve if that matters to you.
- Limit who may create pods in the `sandboxes` namespace. They can use its service accounts.
- Only let the sandboxes reach the edge node's port. This also limits who can use a copied token.
