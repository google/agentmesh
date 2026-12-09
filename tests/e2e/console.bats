#!/usr/bin/env bats

load "lib/container_mesh.bash"

setup() {
  mesh_setup_env
}

teardown() {
  mesh_cleanup_env
}

@test "agentmesh-console starts and proxies to control plane" {
  run mesh_start_mock_oidc
  [[ "$status" -eq 0 ]]

  run mesh_start_router
  [[ "$status" -eq 0 ]]

  local console_name="${MESH_PREFIX}-console"
  
  # Admin token used by control plane test setup is "super-secret-admin-token"
  docker run -d \
    --name "${console_name}" \
    --network "${MESH_NETWORK}" \
    $(mesh_get_add_hosts) \
    -e AGENTMESH_ADMIN_TOKEN="super-secret-admin-token" \
    "agentmesh-console:local" \
    --control-plane "http://agentmesh-control-plane:8080" \
    --insecure-control-plane \
    --bind-addr ":8081"
    
  MESH_CONTAINERS+=("${console_name}")

  # Wait for console to be ready
  mesh_wait_for_http "http://${console_name}:8081/"

  # Test static index.html is served
  run docker run --rm --network "${MESH_NETWORK}" "${MESH_RUNTIME_IMAGE}" curl -s "http://${console_name}:8081/"
  [[ "$status" -eq 0 ]]
  [[ "$output" == *"<title>Agent Mesh Console</title>"* ]]

  # Test proxy to control plane /admin/status (mapped under /api/)
  run docker run --rm --network "${MESH_NETWORK}" "${MESH_RUNTIME_IMAGE}" curl -s -f -H "Authorization: Bearer super-secret-admin-token" "http://${console_name}:8081/api/admin/status"
  [[ "$status" -eq 0 ]]
  [[ "$output" == *"active_routers"* ]]
}
