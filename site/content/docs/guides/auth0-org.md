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

The [example](https://github.com/google/agentmesh/tree/main/development/examples/auth0-org)
starts after OpenID Connect token verification. It uses fictional claims,
an ephemeral signing key and the Agent Mesh authorizer in process.
You don't need an Auth0 tenant or a running mesh. No login or network
request to an MCP server takes place.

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

For a real deployment, configure the trusted issuer and allowed audience
for the mesh application and validate the selected organization in the app.
Replace the sample values and narrow the example's wildcard targets to
the intended providers. The file illustrates service access only. See the
[Keycloak walkthrough](../keycloak/) for enrollment and token exchange.

The last two checks use new credentials. Removing a role in Auth0 doesn't
rewrite a credential already issued to the node. See
[authorization](../../concepts/authorization/) for how existing grants
behave until refresh or expiry.
