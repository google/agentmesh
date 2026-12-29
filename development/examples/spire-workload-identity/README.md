# SPIFFE/SPIRE Workload Identity

Two workloads in trust domain `mesh.example` (`calc-client` and `rogue`)
authenticate to Agent Mesh using SPIRE JWT-SVIDs verified through SPIRE's OIDC
Discovery Provider, without distributing mesh bootstrap secrets.

The guide at [`site/content/docs/guides/spire.md`](../../../site/content/docs/guides/spire.md)
explains the architecture, OIDC discovery vs. native SPIFFE bundle-endpoint
trust, and production requirements.

## Run

Requires Docker with Compose v2 and bash (Linux, macOS, or Git Bash on Windows).

```sh
./run.sh
```

`run.sh` starts SPIRE server, SPIRE OIDC Discovery Provider, the Agent Mesh
control plane, router, `calc` MCP server, provider node, and shared gateway
node, then verifies:

1. Direct node enrollment with `--jwt-path`: `calc-client` admitted, `rogue`
   refused (`403`), wrong audience refused (`401`).
2. Token exchange through the shared gateway node to `mcp://calc`:
   `calc-client` allowed (`200`), `rogue` refused (`403`), wrong audience
   refused (`403`), shared node's own API token refused (`403`).
3. JWT-SVID expiry and renewal: a 20-second JWT-SVID succeeds before `exp`, is
   refused after `exp`, and succeeds again once rotated.

## Clean up

```sh
./run.sh down
```
