// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package node

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/llmgateway"
	"github.com/google/agentmesh/internal/usage"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/encoding/protojson"
)

const gatewayMCPInstructions = `This MCP server exposes read-only Agent Mesh Gateway observability tools (get_gateway_status, list_inference_providers, get_usage_stats) and, when attached to an Agent Mesh in enterprise or both mode, remote mesh discovery and tool execution.

Routing mode and provider switching are strictly operator-controlled (never mutated by agents). If the user asks to switch providers or change between enterprise, public, both, or offline mode, show them the CLI command to run:
  agentmesh-node mode enterprise|public|both|offline
  agentmesh-node use <provider>[:<model>] | auto
or suggest switching via /model <provider>:<model> (or /model mesh:<model>).`

// newGatewayMCPHandler builds a dynamic Streamable HTTP MCP handler that:
//  1. Always exposes read-only, trust-zone-scoped gateway tools (get_gateway_status,
//     list_inference_providers, get_usage_stats).
//  2. Exposes remote mesh tools ONLY when a meshSession is attached AND the
//     caller's session mode permits enterprise traffic (blocking confused-deputy
//     enterprise MCP access from public-only sessions).
func newGatewayMCPHandler(rt *GatewayRuntime) http.Handler {
	streamable := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		meta := llmgateway.RequestMetaFromContext(r.Context())
		effMode := rt.gateway.Mode()
		if meta.SessionMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
			effMode = meta.SessionMode
		}
		allowMesh := api.ModeAllowsTrustZone(effMode, api.TrustZoneEnterprise)

		var activeNode *AgentMeshNode
		if allowMesh {
			if ms := rt.acquireMesh(); ms != nil {
				if ms.node != nil && ms.node.IsConnected() {
					activeNode = ms.node
				}
				rt.releaseMesh(ms)
			}
		}
		return buildGatewayMCPServer(rt, activeNode, effMode, meta.SessionID)
	}, streamableOptions)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		streamable.ServeHTTP(w, r)
	})
}

func buildGatewayMCPServer(rt *GatewayRuntime, activeNode *AgentMeshNode, effMode api.GatewayMode, sessionID string) *mcp.Server {
	instr := gatewayMCPInstructions
	if activeNode != nil {
		instr = meshInstructions + "\n\n" + gatewayMCPInstructions
	}
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "agentmesh-gateway-mcp",
		Version: "0.2.0",
	}, &mcp.ServerOptions{Instructions: instr})

	// Read-only gateway visibility tools (filtered strictly to caller's trust zone).
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "get_gateway_status",
		Description: "Read-only status of the local Agent Mesh gateway: active trust-zone mode (enterprise, public, both, offline), active provider override, and last served backend.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		st := rt.Status(ctx)
		// Privacy/topology filter: hide enterprise peer IDs and control-plane URL from public/offline sessions.
		if !api.ModeAllowsTrustZone(effMode, api.TrustZoneEnterprise) {
			st.PeerId = ""
			st.ControlPlaneUrl = ""
			st.MeshModelCount = 0
			st.EffectivePolicy = nil
			st.Sessions = nil
		}
		filteredProvs := make([]*api.GatewayProviderStatus, 0, len(st.Providers))
		for _, p := range st.Providers {
			if api.ModeAllowsTrustZone(effMode, p.TrustZone) {
				filteredProvs = append(filteredProvs, p)
			}
		}
		st.Providers = filteredProvs
		st.Mode = effMode

		b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(st)
		if err != nil {
			return nil, nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}, nil, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_inference_providers",
		Description: "Read-only list of inference providers and model IDs reachable in the current session's trust zone.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		models := rt.gateway.ListVisibleModels(ctx, effMode)
		b, err := json.Marshal(map[string]any{
			"mode":   api.GatewayModeString(effMode),
			"models": models,
		})
		if err != nil {
			return nil, nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}, nil, nil
	})

	type statsParams struct {
		Since   string `json:"since,omitempty"`
		GroupBy string `json:"group_by,omitempty"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "get_usage_stats",
		Description: "Read-only token, latency, and estimated USD cost/savings summary for the current session or recent time window (e.g. since='1h' or '24h', group_by='provider'|'model'|'zone'|'daily'|'blocks').",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, params statsParams) (*mcp.CallToolResult, any, error) {
		window := 24 * time.Hour
		if params.Since != "" {
			if d, err := time.ParseDuration(params.Since); err == nil && d > 0 {
				window = d
			}
		}
		now := time.Now().UTC()
		filter := usage.QueryFilter{
			Start:     now.Add(-window),
			End:       now,
			SessionID: sessionID,
			GroupBy:   params.GroupBy,
		}
		switch effMode {
		case api.GatewayMode_GATEWAY_MODE_PUBLIC:
			filter.TrustZone = api.TrustZonePublic
		case api.GatewayMode_GATEWAY_MODE_ENTERPRISE:
			filter.TrustZone = api.TrustZoneEnterprise
		case api.GatewayMode_GATEWAY_MODE_OFFLINE:
			filter.TrustZone = api.TrustZoneOnDevice
		}
		stats, err := rt.ledger.QueryStats(ctx, filter)
		if err != nil {
			return nil, nil, fmt.Errorf("querying usage stats: %w", err)
		}
		b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(stats)
		if err != nil {
			return nil, nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}, nil, nil
	})

	// Mount mesh tools ONLY when mesh is connected AND session mode permits enterprise access.
	if activeNode != nil {
		mcp.AddTool(srv, &mcp.Tool{
			Name:        "list_local_services",
			Description: "List services registered on the local node. Optionally filter by type.",
		}, activeNode.handleListLocalServices)
		mcp.AddTool(srv, &mcp.Tool{
			Name:        "discover_remote_services",
			Description: "Discover remote services in the mesh by type (mcp, inference, a2a) and optional name.",
		}, activeNode.handleDiscoverRemoteServices)
		mcp.AddTool(srv, &mcp.Tool{
			Name:        "get_mesh_info",
			Description: "Get information about the mesh network.",
		}, activeNode.handleGetMeshInfo)
		mcp.AddTool(srv, &mcp.Tool{
			Name:        "call_remote_tool",
			Description: "Call an MCP tool on a remote agent.",
		}, activeNode.handleCallRemoteTool)
		mcp.AddTool(srv, &mcp.Tool{
			Name:        "find_remote_tools",
			Description: "Discover MCP tools available on hosted services across the mesh.",
		}, activeNode.handleFindRemoteTools)
		mcp.AddTool(srv, &mcp.Tool{
			Name:        "describe_remote_tool",
			Description: "Return the description and input/output schema for a specific remote MCP tool.",
		}, activeNode.handleDescribeRemoteTool)
	}

	return srv
}
