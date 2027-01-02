# Auth0 organizations

The policy of the guide at
[`site/content/docs/guides/auth0-org.md`](../../../site/content/docs/guides/auth0-org.md),
checked two ways:

- `org_test.go` evaluates `policy.json` in process for each of Sam's sessions.
- `run.sh` runs the policy on a local mesh: `agentmesh-one`, a node that
  publishes both services and a node that Sam and Alex share. A local OpenID
  Connect issuer stands in for Auth0. The script checks the grants, the
  tokens the control plane refuses to exchange, and how long a token issued
  before a role removal keeps working.

## Run

Requires bash, curl and Go 1.27. Neither needs Docker or an Auth0 tenant.

```sh
go test -count=1 -v .
./run.sh
```

`run.sh` takes a little over a minute once Go's build cache is warm and exits
non-zero on a mismatch. It listens on 127.0.0.1 only. Its fixed ports are
18980 to 18984; `IDP_PORT`, `OTHER_IDP_PORT`, `CP_PORT`, `PROVIDER_PORT` and
`SHARED_PORT` select others. On exit it stops what it started and removes
what it wrote, unless `KEEP_WORK_DIR=1` keeps its work directory: logs,
binaries, keys and tokens.
