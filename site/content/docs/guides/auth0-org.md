---
title: "Switching organizations with Auth0"
linkTitle: "Auth0 Organizations"
weight: 4
---

Sam is an analyst at North and South. Both use the same agent through
the same node. North pays for a calculator service and South doesn't.
Checking for `analyst` alone gives Sam the calculator in both accounts.

## Run the example

From the repository root with Go 1.27 and the module dependencies available, run

```sh
go test -count=1 -v ./development/examples/auth0-org
```

The test in the [example](https://github.com/google/agentmesh/tree/main/development/examples/auth0-org)
starts after OpenID Connect token verification. It uses fictional claims,
an ephemeral signing key and the Agent Mesh authorizer in process.
You don't need an Auth0 tenant or a running mesh. No login or network
request to an MCP server takes place. `run.sh`,
[below](#remove-a-role-while-a-token-is-still-valid), does both on a local
mesh.

| Sam's session | mcp://status | mcp://calc |
| --- | --- | --- |
| Analyst at North | Allow | Allow |
| Analyst at South | Allow | Deny |
| Same roles without an organization ID | Allow | Deny |
| New North login after removing the analyst role | Allow | Deny |
| North login without a roles claim | Allow | Deny |

The status check matters. If switching accounts broke Sam's session,
both calls could fail and the example would look like it worked.

## Connect the claims to the policy

For a first-party Auth0 application, [sign in with the organization ID](https://auth0.com/docs/manage-users/organizations/using-tokens).
Auth0 supplies `org_id`. A [Post Login Action](https://support.auth0.com/center/s/article/add-roles-and-permissions-to-the-id-token-using-actions)
can put the current organization's roles in a namespaced ID token claim.
Use your own application ID and a namespace you control.

```js
exports.onExecutePostLogin = async (event, api) => {
  if (event.client.client_id !== "example-client" || !event.organization) return;
  const roles = event.authorization?.roles;
  if (Array.isArray(roles)) {
    api.idToken.setCustomClaim("https://tools.example.com/roles", roles);
  }
};
```

In [policy.json](https://github.com/google/agentmesh/blob/main/development/examples/auth0-org/policy.json)
the calculator binding checks three things together. The issuer must match
`https://login.example.com/`, the organization ID must be `org_North` and the
roles array must contain `analyst`. The status binding checks the issuer
and Sam's subject independently. The [mesh policy](../../reference/policy/)
extracts namespaced claims directly, so the Action doesn't have to turn
Auth0 roles into mesh roles.

For a real deployment, start the control plane with the issuer of the
application's ID tokens and the application's client ID, for example
`--issuer https://<tenant>.us.auth0.com/ --allowed-audiences <client-id>`.
Copy the issuer from `/.well-known/openid-configuration` on the domain the
application logs in through, which may be a custom domain. It ends in a slash,
and discovery fails without it. Validate the selected organization in the app.
Replace the sample values and narrow the example's wildcard targets to the
intended providers. The `mesh:role:node` entry only lets a node publish the
two services. See the [Keycloak walkthrough](../keycloak/) for enrolling a
node with a user's token.

## Remove a role while a token is still valid

[`run.sh`](https://github.com/google/agentmesh/blob/main/development/examples/auth0-org/run.sh)
runs the same policy on a local mesh, with a local OpenID Connect issuer in
place of `https://login.example.com/`. Its ID tokens carry the `org_id` that
Auth0 supplies and the roles claim that the Action above adds. Sam and Alex
share one node and another node publishes both services. You need bash, curl
and Go 1.27.

```sh
./development/examples/auth0-org/run.sh
```

The shared node sends each ID token to the control plane
(`POST /token/exchange`), which verifies it and returns a mesh credential for
that user. The control plane refuses a token for another application or from
another tenant with `401` and logs the reason. The node answers that caller
with `403`. The node also answers `403` when the credential doesn't grant the
service, including to a caller that presents the node's own API token, and
logs that refusal itself. The script prints the logged reason under each
refused call. It then removes `analyst` from Sam at North and follows a token
issued before the removal.

| Sam at North calls mcp://calc | Result |
| --- | --- |
| New login | Denied at once |
| Earlier token | Allowed. The node reuses the credential until 10 seconds before it expires. |
| Earlier token after the credential expires | Allowed. The node exchanges the token again and the token still lists `analyst`. |
| Earlier token after its own expiry | Denied |

Through a shared node, a removed role works until the last ID token that lists
it expires. The credential lasts an hour at most, but an Auth0 ID token lasts
[10 hours by default](https://auth0.com/docs/secure/tokens/id-tokens/update-id-token-lifetime).
Set **ID Token Expiration** on the application to the longest delay you can
accept. A binding removed from the mesh policy ends within the hour, because
the next exchange uses the
[current bindings](../../concepts/authorization/#from-policy-to-facts).

A node that Sam enrolled with an ID token keeps the claims of that login for
longer: until the node presents a new token or its
[session](../../concepts/identity/#lifetime-and-refresh) ends, after 90 days
by default.

The script shortens mesh credentials to 30 seconds and ID tokens to 60, runs
the issuer and the control plane over plain HTTP on 127.0.0.1, and stops
everything on exit. It doesn't log in to Auth0 or run the Action.
