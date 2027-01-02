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
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sync/errgroup"
)

const (
	// maxCatalogPages caps MCP tools/list pagination so a malicious or broken
	// remote peer cannot trap discovery in an infinite cursor loop.
	maxCatalogPages = 256
	// maxCatalogTools caps total tools accumulated from one MCP backend.
	maxCatalogTools = 4096
	// defaultPeerDiscoveryTimeout bounds single-peer remote discovery/describe calls
	// when the caller did not supply a deadline.
	defaultPeerDiscoveryTimeout = 15 * time.Second
)

type mcpToolLister interface {
	ListTools(ctx context.Context, params *mcp.ListToolsParams) (*mcp.ListToolsResult, error)
}

func listToolsBounded(ctx context.Context, lister mcpToolLister, onTool func(*mcp.Tool) (stop bool)) error {
	var cursor string
	seenCursors := make(map[string]struct{})
	totalTools := 0
	for page := 0; page < maxCatalogPages; page++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		var params *mcp.ListToolsParams
		if cursor != "" {
			params = &mcp.ListToolsParams{Cursor: cursor}
		}
		res, err := lister.ListTools(ctx, params)
		if err != nil {
			return err
		}
		if res == nil {
			return nil
		}
		for _, tool := range res.Tools {
			if tool == nil {
				continue
			}
			totalTools++
			if totalTools > maxCatalogTools {
				return fmt.Errorf("MCP tool listing exceeded maximum of %d tools", maxCatalogTools)
			}
			if onTool(tool) {
				return nil
			}
		}
		if res.NextCursor == "" {
			return nil
		}
		if _, dup := seenCursors[res.NextCursor]; dup {
			return fmt.Errorf("MCP tool listing cursor cycle detected (%q)", truncateForLog(res.NextCursor))
		}
		seenCursors[res.NextCursor] = struct{}{}
		cursor = res.NextCursor
	}
	return fmt.Errorf("MCP tool listing exceeded maximum of %d pages", maxCatalogPages)
}

// ListLocalServicesParams defines the parameters for the list_local_services tool.
type ListLocalServicesParams struct {
	Type string `json:"type,omitempty" jsonschema:"Optional service type filter (mcp, inference, a2a). Empty means all types."`
}

// handleListLocalServices implements the list_local_services tool.
func (n *AgentMeshNode) handleListLocalServices(ctx context.Context, req *mcp.CallToolRequest, params ListLocalServicesParams) (*mcp.CallToolResult, any, error) {
	typeFilter := api.ServiceType_SERVICE_TYPE_UNSPECIFIED
	if params.Type != "" {
		parsed, err := api.ParseServiceType(params.Type)
		if err != nil {
			return nil, nil, err
		}
		typeFilter = parsed
	}
	services := n.ListLocalServices(typeFilter)
	logger.Infow("[ListLocalServices] Returning services", "filter", typeFilter, "services", len(services))
	respData, err := json.Marshal(services)
	if err != nil {
		return nil, nil, err
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: string(respData)},
		},
	}, nil, nil
}

// inferenceInvocationHint tells the calling agent how to call an inference://
// service's local_proxy_url directly over HTTP. Inference services are plain
// OpenAI-compatible endpoints, never invoked via call_remote_tool.
const inferenceInvocationHint = `To call an inference service, send a normal HTTP request (e.g. POST <local_proxy_url>/chat/completions) directly to its "local_proxy_url" — do NOT use call_remote_tool. Required headers:
  - "X-Mesh-Authentication: Bearer <your local node API token>" authenticates you to this node; it is never forwarded off-node.
  - "Authorization: Bearer <upstream-credential>" is OPTIONAL and only needed if the destination service itself requires its own credential (e.g. a provider API key); it passes straight through untouched and plays no part in authenticating to this node.`

// DiscoverRemoteServicesParams defines the parameters for the discover_remote_services tool.
type DiscoverRemoteServicesParams struct {
	Type   string `json:"type" jsonschema:"Required. One of: mcp, inference, a2a."`
	Name   string `json:"name,omitempty" jsonschema:"Optional service name. Omit to list all services of the given type."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Optional limit for pagination. Defaults to 20."`
	Offset int    `json:"offset,omitempty" jsonschema:"Optional offset for pagination. Defaults to 0."`
}

// handleDiscoverRemoteServices implements the discover_remote_services tool.
func (n *AgentMeshNode) handleDiscoverRemoteServices(ctx context.Context, req *mcp.CallToolRequest, params DiscoverRemoteServicesParams) (*mcp.CallToolResult, any, error) {
	return n.handleDiscoverRemoteServicesWithLabels(ctx, req, params, nil)
}

func (n *AgentMeshNode) handleDiscoverRemoteServicesWithLabels(ctx context.Context, req *mcp.CallToolRequest, params DiscoverRemoteServicesParams, requiredLabels map[string]string) (*mcp.CallToolResult, any, error) {
	serviceType, err := api.ParseServiceType(params.Type)
	if err != nil || serviceType == api.ServiceType_SERVICE_TYPE_UNSPECIFIED {
		return nil, nil, fmt.Errorf("invalid or unspecified service type: %s", params.Type)
	}
	floor, err := n.effectiveEgressFloor()
	if err != nil {
		return nil, nil, err
	}
	if _, err := api.MergeLabelRequirements(requiredLabels, floor); err != nil {
		return nil, nil, err
	}
	providers, err := n.DiscoverRemoteServices(ctx, serviceType, params.Name)
	if err != nil {
		return nil, nil, err
	}
	if len(requiredLabels) > 0 || len(floor) > 0 {
		providers = n.filterDiscoveredProvidersByLabels(ctx, providers, requiredLabels)
	}

	limit := params.Limit
	if limit <= 0 {
		limit = 20
	}
	offset := params.Offset
	if offset < 0 {
		offset = 0
	}

	if offset >= len(providers) {
		providers = []*api.DiscoveredProvider{}
	} else {
		end := offset + limit
		if end > len(providers) || end < offset {
			end = len(providers)
		}
		providers = providers[offset:end]
	}

	respData, err := json.Marshal(providers)
	if err != nil {
		return nil, nil, err
	}
	content := []mcp.Content{&mcp.TextContent{Text: string(respData)}}
	if serviceType == api.ServiceType_SERVICE_TYPE_INFERENCE && len(providers) > 0 {
		content = append(content, &mcp.TextContent{Text: inferenceInvocationHint})
	}
	return &mcp.CallToolResult{
		Content: content,
	}, nil, nil
}

// filterDiscoveredProvidersByLabels verifies each discovered peer's attested
// labels concurrently (bounded concurrency) while preserving the input order
// so offset/limit pagination remains deterministic.
func (n *AgentMeshNode) filterDiscoveredProvidersByLabels(ctx context.Context, providers []*api.DiscoveredProvider, requiredLabels map[string]string) []*api.DiscoveredProvider {
	if len(providers) == 0 {
		return providers
	}
	const maxConcurrent = 8

	// Deduplicate peer IDs so a peer hosting multiple services is verified once.
	uniquePeers := make([]peer.ID, 0, len(providers))
	seen := make(map[peer.ID]struct{}, len(providers))
	decoded := make([]peer.ID, len(providers))
	for i, p := range providers {
		if p == nil {
			continue
		}
		pid, err := peer.Decode(p.GetPeerId())
		if err != nil {
			logger.Debugw("[Discovery] Hiding provider with invalid peer ID from discover_remote_services", "peer_id", p.GetPeerId(), "error", err)
			continue
		}
		p.PeerId = pid.String()
		decoded[i] = pid
		if _, ok := seen[pid]; !ok {
			seen[pid] = struct{}{}
			uniquePeers = append(uniquePeers, pid)
		}
	}

	var (
		mu      sync.Mutex
		allowed = make(map[peer.ID]bool, len(uniquePeers))
		eg      errgroup.Group
	)
	eg.SetLimit(maxConcurrent)
	for _, pid := range uniquePeers {
		if ctx.Err() != nil {
			logger.Debugw("[Discovery] Hiding provider from discover_remote_services", "peer_id", pid, "error", ctx.Err())
			continue
		}
		eg.Go(func() error {
			if ctx.Err() != nil {
				logger.Debugw("[Discovery] Hiding provider from discover_remote_services", "peer_id", pid, "error", ctx.Err())
				return nil
			}
			peerCtx := ctx
			if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				var cancel context.CancelFunc
				peerCtx, cancel = context.WithTimeout(ctx, labelGateDialTimeout)
				defer cancel()
			}
			if vErr := n.VerifyPeerLabels(peerCtx, pid, requiredLabels); vErr != nil {
				logger.Debugw("[Discovery] Hiding provider from discover_remote_services", "peer_id", pid, "error", vErr)
				return nil
			}
			mu.Lock()
			allowed[pid] = true
			mu.Unlock()
			return nil
		})
	}
	_ = eg.Wait()

	filtered := make([]*api.DiscoveredProvider, 0, len(providers))
	for i, p := range providers {
		if p != nil && decoded[i] != "" && allowed[decoded[i]] {
			filtered = append(filtered, p)
		}
	}
	return filtered
}

// GetMeshInfoParams defines the parameters for the get_mesh_info tool.
type GetMeshInfoParams struct{}

// handleGetMeshInfo implements the get_mesh_info tool.
func (n *AgentMeshNode) handleGetMeshInfo(ctx context.Context, req *mcp.CallToolRequest, params GetMeshInfoParams) (*mcp.CallToolResult, any, error) {
	resData, err := n.meshInfo()
	if err != nil {
		return nil, nil, err
	}
	responseBytes, err := json.Marshal(resData)
	if err != nil {
		return nil, nil, err
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: string(responseBytes)},
		},
	}, nil, nil
}

// handleGetMeshInfoRemote is get_mesh_info as served to other peers over the
// catalog stream: the local socket path, the router and the connected-peer
// list are this node's business, not a remote caller's.
func (n *AgentMeshNode) handleGetMeshInfoRemote(ctx context.Context, req *mcp.CallToolRequest, params GetMeshInfoParams) (*mcp.CallToolResult, any, error) {
	full, err := n.meshInfo()
	if err != nil {
		return nil, nil, err
	}
	responseBytes, err := json.Marshal(struct {
		PeerID string `json:"peer_id"`
	}{PeerID: full.PeerID})
	if err != nil {
		return nil, nil, err
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(responseBytes)}},
	}, nil, nil
}

// CallRemoteToolParams defines the parameters for the call_remote_tool tool.
//
// Arguments is a JSON object whose shape matches the target server's
// input_schema (use describe_remote_tool to fetch it). Earlier revisions
// took a stringified JSON blob here; that footgun is gone.
type CallRemoteToolParams struct {
	PeerID         string         `json:"peer_id" jsonschema:"The Peer ID of the target agent"`
	ToolName       string         `json:"tool_name" jsonschema:"The name of the server to call"`
	Arguments      map[string]any `json:"arguments,omitempty" jsonschema:"Server arguments as a JSON object whose keys match the target server's input_schema. Call describe_remote_tool first to learn the schema."`
	RequiredLabels string         `json:"required_labels,omitempty" jsonschema:"Comma-separated key=value pairs (e.g. 'region=us-east-1,team=platform'). Fails closed: the call is rejected unless the peer attests every one of them. Empty means no requirement."`
}

// handleCallRemoteTool implements the call_remote_tool tool.
func (n *AgentMeshNode) handleCallRemoteTool(ctx context.Context, req *mcp.CallToolRequest, params CallRemoteToolParams) (*mcp.CallToolResult, any, error) {
	return n.handleCallRemoteToolWithLabels(ctx, req, params, nil)
}

func (n *AgentMeshNode) handleCallRemoteToolWithLabels(ctx context.Context, req *mcp.CallToolRequest, params CallRemoteToolParams, extraRequiredLabels map[string]string) (*mcp.CallToolResult, any, error) {
	logger.Infow("[MCP] call_remote_tool called", "peer_id", params.PeerID, "tool", params.ToolName)
	targetPeer, err := peer.Decode(params.PeerID)
	if err != nil {
		return nil, nil, err
	}
	paramLabels, err := parseRequiredLabels(params.RequiredLabels)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid required_labels: %w", err)
	}
	requiredLabels, err := api.MergeLabelRequirements(extraRequiredLabels, paramLabels)
	if err != nil {
		return nil, nil, fmt.Errorf("required_labels conflict: %w", err)
	}
	res, err := n.CallMCPTool(ctx, targetPeer, params.ToolName, params.Arguments, requiredLabels)
	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}

// FindRemoteToolsParams defines the parameters for the
// find_remote_tools tool.
type FindRemoteToolsParams struct {
	Intent      string `json:"intent,omitempty" jsonschema:"Rank tools by matching words in their names and descriptions. Nonmatching tools remain in the results. Ignored when tool_name is set."`
	PeerID      string `json:"peer_id,omitempty" jsonschema:"Restrict the search to a single peer. Empty means search the whole mesh."`
	ServiceName string `json:"service_name,omitempty" jsonschema:"Restrict results to tools whose name starts with this service prefix (e.g. 'code-reviewer'). Empty means no service filter."`
	ToolName    string `json:"tool_name,omitempty" jsonschema:"Exact (non-namespaced) tool name to locate across the mesh, e.g. 'review_pr'. Empty means list all tools."`
}

// remoteToolRow is one entry in the find_remote_tools response.
type remoteToolRow struct {
	PeerID      string `json:"peer_id"`
	ToolName    string `json:"tool_name,omitempty"`
	Description string `json:"description,omitempty"`
	// Labels are the provider's operator-declared labels, when known from
	// gossip (e.g. "region"). A routing hint, not an enforced attribute.
	Labels map[string]string `json:"labels,omitempty"`
	Error  string            `json:"error,omitempty"`
}

// handleFindRemoteTools implements the find_remote_tools tool.
//
// Scope:
//   - If params.PeerID is set, only that peer is queried.
//   - Otherwise the candidate list is obtained via DiscoverRemoteServices.
//
// Filtering:
//   - If params.ServiceName is set, only tools from that service are returned.
//     Bare ("everything") and namespaced ("mcp://everything") forms are equivalent.
//   - params.ToolName selects an exact tool name, taking precedence over intent.
//   - Otherwise params.Intent ranks the authorized results by word overlap in
//     names and descriptions, retaining nonmatching tools and error rows.
func (n *AgentMeshNode) handleFindRemoteTools(ctx context.Context, req *mcp.CallToolRequest, params FindRemoteToolsParams) (*mcp.CallToolResult, any, error) {
	return n.handleFindRemoteToolsWithLabels(ctx, req, params, nil)
}

func (n *AgentMeshNode) handleFindRemoteToolsWithLabels(ctx context.Context, req *mcp.CallToolRequest, params FindRemoteToolsParams, requiredLabels map[string]string) (*mcp.CallToolResult, any, error) {
	serviceFilter, err := normalizeServiceFilter(params.ServiceName)
	if err != nil {
		return nil, nil, err
	}

	var rows []remoteToolRow

	if params.PeerID != "" {
		pid, err := peer.Decode(params.PeerID)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid peer_id %q: %w", params.PeerID, err)
		}
		if pid == n.Host.ID() {
			return nil, nil, fmt.Errorf("peer_id %q is this node; cross-mesh discovery cannot target self", params.PeerID)
		}
		peerCtx := ctx
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			var cancel context.CancelFunc
			peerCtx, cancel = context.WithTimeout(ctx, defaultPeerDiscoveryTimeout)
			defer cancel()
		}
		peerRows, err := n.fetchRemoteToolCatalogueWithLabels(peerCtx, pid, serviceFilter, requiredLabels)
		if err != nil {
			return nil, nil, err
		}
		rows = peerRows
	} else {
		providers, err := n.DiscoverRemoteServices(ctx, api.ServiceType_SERVICE_TYPE_MCP, "")
		if err != nil {
			return nil, nil, fmt.Errorf("discover providers: %w", err)
		}
		seen := map[peer.ID]bool{}
		var peerIDs []peer.ID
		for _, p := range providers {
			pid, err := peer.Decode(p.PeerId)
			if err != nil {
				continue
			}
			if pid == n.Host.ID() || seen[pid] {
				continue
			}
			seen[pid] = true
			peerIDs = append(peerIDs, pid)
		}

		rows = n.fanOutFetchWithLabels(ctx, peerIDs, serviceFilter, requiredLabels)
	}

	if params.ToolName != "" {
		rows = filterRowsByToolName(rows, params.ToolName)
	} else if params.Intent != "" {
		rows = rankRowsByIntent(rows, params.Intent)
		logger.Debugw("[find_remote_tools] Ranked rows by intent", "rows", len(rows))
	}
	return marshalToolRows(rows)
}

// marshalToolRows renders the find_remote_tools response.
func marshalToolRows(rows []remoteToolRow) (*mcp.CallToolResult, any, error) {
	if rows == nil {
		rows = []remoteToolRow{}
	}
	respData, err := json.Marshal(rows)
	if err != nil {
		return nil, nil, err
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(respData)}},
	}, nil, nil
}

// normalizeServiceFilter canonicalises the service_name filter.
//
// This tool only ever searches MCP services, so the scheme is redundant and a
// bare "everything" is accepted alongside "mcp://everything". Any other scheme
// is an error rather than a filter that matches nothing: an empty result is
// already the honest answer for a service the mesh does not have, so it cannot
// also mean the caller misspelled one.
func normalizeServiceFilter(name string) (string, error) {
	switch {
	case name == "":
		return "", nil
	case !strings.Contains(name, "://"):
		return api.MCPServicePrefix + name, nil
	case strings.HasPrefix(name, api.MCPServicePrefix):
		return name, nil
	default:
		return "", fmt.Errorf("service_name %q: find_remote_tools searches MCP services only; pass a bare name such as \"everything\" or an %s name", name, api.MCPServicePrefix)
	}
}

// filterRowsByToolName matches the complete tool name after the service
// prefix. Error rows are omitted from targeted lookups.
func filterRowsByToolName(rows []remoteToolRow, toolName string) []remoteToolRow {
	var out []remoteToolRow
	for _, row := range rows {
		if row.Error != "" {
			continue
		}
		_, name, err := api.SplitToolName(row.ToolName)
		if err == nil && name == toolName {
			out = append(out, row)
		}
	}
	return out
}

// rankRowsByIntent orders an already authorized catalogue by distinct query
// word coverage, then by matches in the service/tool name. This is lexical
// ranking, not semantic search: it neither infers synonyms nor drops results.
func rankRowsByIntent(rows []remoteToolRow, intent string) []remoteToolRow {
	query := toolSearchTerms(intent)
	if len(query) == 0 {
		return rows
	}
	type rankedRow struct {
		row                   remoteToolRow
		coverage, nameMatches int
	}
	ranked := make([]rankedRow, len(rows))
	for i, row := range rows {
		ranked[i].row = row
		if row.Error != "" {
			// Preserve diagnostics, after all actual tools.
			ranked[i].coverage = -1
			continue
		}
		names := toolSearchTerms(strings.TrimPrefix(row.ToolName, api.MCPServicePrefix))
		description := toolSearchTerms(row.Description)
		for term := range query {
			_, inName := names[term]
			_, inDescription := description[term]
			if inName || inDescription {
				ranked[i].coverage++
			}
			if inName {
				ranked[i].nameMatches++
			}
		}
	}
	slices.SortFunc(ranked, func(a, b rankedRow) int {
		if c := cmp.Compare(b.coverage, a.coverage); c != 0 {
			return c
		}
		if c := cmp.Compare(b.nameMatches, a.nameMatches); c != 0 {
			return c
		}
		if c := strings.Compare(a.row.ToolName, b.row.ToolName); c != 0 {
			return c
		}
		return strings.Compare(a.row.PeerID, b.row.PeerID)
	})
	for i, entry := range ranked {
		rows[i] = entry.row
	}
	return rows
}

// toolSearchTerms splits case-insensitive Unicode words at punctuation (including
// snake_case and hyphenated names), ignoring common English function words.
func toolSearchTerms(text string) map[string]struct{} {
	words := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r)
	})
	terms := make(map[string]struct{}, len(words))
	for _, word := range words {
		switch word {
		case "a", "an", "and", "as", "at", "be", "by", "for", "from", "in", "is", "it", "of", "on", "or", "that", "the", "this", "to", "with":
			continue
		}
		terms[word] = struct{}{}
	}
	return terms
}

// fetchRemoteToolCatalogue gets the remote node's service catalogue,
// then opens a separate libp2p stream to each MCP service that can match the
// requested filter.
// serviceNameFilter must already be canonical; see normalizeServiceFilter.
func (n *AgentMeshNode) fetchRemoteToolCatalogue(ctx context.Context, targetPeer peer.ID, serviceNameFilter string) ([]remoteToolRow, error) {
	return n.fetchRemoteToolCatalogueWithLabels(ctx, targetPeer, serviceNameFilter, nil)
}

func (n *AgentMeshNode) fetchRemoteToolCatalogueWithLabels(ctx context.Context, targetPeer peer.ID, serviceNameFilter string, requiredLabels map[string]string) ([]remoteToolRow, error) {
	services, err := n.fetchRemoteServiceCatalogWithLabels(ctx, targetPeer, "MCP", requiredLabels)
	if err != nil {
		return nil, fmt.Errorf("fetch remote service catalog: %w", err)
	}

	var rows []remoteToolRow

	for _, svc := range services {
		if svc == nil || svc.Type != api.ServiceType_SERVICE_TYPE_MCP {
			continue
		}

		targetService := svc.Name
		connectService := targetService
		if !strings.Contains(connectService, "://") && !strings.Contains(connectService, ":") {
			connectService = api.MCPServicePrefix + connectService
		}
		if serviceNameFilter != "" && connectService != serviceNameFilter &&
			!strings.HasPrefix(connectService, serviceNameFilter+"/") &&
			!strings.HasPrefix(serviceNameFilter, connectService+"/") {
			continue
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}

		rows = append(rows, n.fetchToolsForRemoteServiceWithLabels(ctx, targetPeer, connectService, targetService, serviceNameFilter, requiredLabels)...)
	}

	return rows, nil
}

// fetchToolsForRemoteServiceWithLabels opens one MCP session to a single remote
// service, lists its tools, and returns the matching rows. Per-service failures
// are encoded as error rows (or omitted for AuthRejected); the session is
// always closed when the function returns.
func (n *AgentMeshNode) fetchToolsForRemoteServiceWithLabels(
	ctx context.Context,
	targetPeer peer.ID,
	connectService, targetService, serviceNameFilter string,
	requiredLabels map[string]string,
) []remoteToolRow {
	n.preparePeerAddrs(ctx, targetPeer)
	session, cleanup, err := n.ConnectMCPSession(ctx, targetPeer, connectService, requiredLabels)
	if err != nil {
		if errors.Is(err, ErrAuthRejected) {
			// Not authorized for this service: omit it entirely rather than
			// leaking its existence ("what you see is what you can do", #176).
			logger.Debugw("Hiding unauthorized service from discovery", "peer_id", targetPeer, "service", targetService, "error", err)
			return nil
		}
		logger.Debugw("Failed to connect MCP session for service", "peer_id", targetPeer, "service", targetService, "error", err)
		if serviceNameFilter == "" || connectService == serviceNameFilter {
			return []remoteToolRow{{
				PeerID:   targetPeer.String(),
				ToolName: connectService,
				Error:    fmt.Sprintf("failed to connect: %v", err),
			}}
		}
		return nil
	}
	defer cleanup()

	var rows []remoteToolRow
	if err := listToolsBounded(ctx, session, func(t *mcp.Tool) bool {
		t.Name = connectService + "/" + t.Name
		if serviceNameFilter != "" && !strings.HasPrefix(t.Name, serviceNameFilter+"/") {
			return false
		}
		rows = append(rows, remoteToolRow{
			PeerID:      targetPeer.String(),
			ToolName:    t.Name,
			Description: t.Description,
		})
		return false
	}); err != nil {
		logger.Debugw("Failed to list tools for service", "peer_id", targetPeer, "service", targetService, "error", err)
		if serviceNameFilter == "" || connectService == serviceNameFilter {
			return []remoteToolRow{{
				PeerID:   targetPeer.String(),
				ToolName: targetService,
				Error:    fmt.Sprintf("failed to list tools: %v", err),
			}}
		}
		return nil
	}
	return rows
}

// fanOutFetch queries each peer's tool catalogue concurrently with a
// small cap and returns the filtered rows. Per-peer failures are
// logged at debug level and skipped — best-effort mesh-wide fetch.
func (n *AgentMeshNode) fanOutFetch(ctx context.Context, peers []peer.ID, serviceName string) []remoteToolRow {
	return n.fanOutFetchWithLabels(ctx, peers, serviceName, nil)
}

func (n *AgentMeshNode) fanOutFetchWithLabels(ctx context.Context, peers []peer.ID, serviceName string, requiredLabels map[string]string) []remoteToolRow {
	const maxConcurrent = 8

	var (
		mu   sync.Mutex
		rows []remoteToolRow
		eg   errgroup.Group
	)
	eg.SetLimit(maxConcurrent)

	for _, pid := range peers {
		eg.Go(func() error {
			peerCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()

			peerRows, err := n.fetchRemoteToolCatalogueWithLabels(peerCtx, pid, serviceName, requiredLabels)
			if err != nil {
				logger.Debugw("[find_remote_tools] Peer skipped", "peer_id", pid, "error", err)
				mu.Lock()
				rows = append(rows, remoteToolRow{
					PeerID: pid.String(),
					Error:  fmt.Sprintf("failed to fetch tool catalogue: %v", err),
				})
				mu.Unlock()
				return nil
			}

			mu.Lock()
			rows = append(rows, peerRows...)
			mu.Unlock()
			return nil
		})
	}
	_ = eg.Wait()

	return rows
}

// remoteToolDescription is the JSON payload describe_local_tool emits on the
// peer side and describe_remote_tool re-emits on the caller side. The
// caller-side handler fills PeerID; the peer-side handler leaves it empty.
//
// InputSchema and OutputSchema mirror mcp.Tool's typing (`any`): the SDK
// surfaces them as map[string]any on the client side, and we re-marshal
// them verbatim without imposing a typed-schema constraint.
type remoteToolDescription struct {
	PeerID       string `json:"peer_id,omitempty"`
	ToolName     string `json:"tool_name"`
	Description  string `json:"description"`
	InputSchema  any    `json:"input_schema,omitempty"`
	OutputSchema any    `json:"output_schema,omitempty"`
}

// DescribeRemoteToolParams defines parameters for the describe_remote_tool
// sidecar tool.
type DescribeRemoteToolParams struct {
	PeerID   string `json:"peer_id" jsonschema:"Peer ID of the node hosting the server. Required."`
	ToolName string `json:"tool_name" jsonschema:"Namespaced server name as returned by find_remote_tools (e.g. 'mcp://code-reviewer/review_pr'). Required."`
}

func (n *AgentMeshNode) fetchRemoteToolDescriptionWithLabels(ctx context.Context, pid peer.ID, toolName string, requiredLabels map[string]string) (*remoteToolDescription, error) {
	serviceName, actualToolName, err := api.SplitToolName(toolName)
	if err != nil {
		return nil, err
	}
	if serviceName == "system://"+api.CatalogTarget {
		return nil, fmt.Errorf("cannot describe system catalog tools via describe_remote_tool")
	}
	n.preparePeerAddrs(ctx, pid)

	session, cleanup, err := n.ConnectMCPSession(ctx, pid, serviceName, requiredLabels)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	var found *remoteToolDescription
	if err := listToolsBounded(ctx, session, func(tool *mcp.Tool) bool {
		if tool.Name == actualToolName {
			found = &remoteToolDescription{
				PeerID:       pid.String(),
				ToolName:     toolName,
				Description:  tool.Description,
				InputSchema:  tool.InputSchema,
				OutputSchema: tool.OutputSchema,
			}
			return true
		}
		return false
	}); err != nil {
		return nil, err
	}
	if found != nil {
		return found, nil
	}

	return nil, fmt.Errorf("tool not found on peer")
}

// handleDescribeRemoteTool implements the describe_remote_tool client-facing tool.
func (n *AgentMeshNode) handleDescribeRemoteTool(ctx context.Context, req *mcp.CallToolRequest, params DescribeRemoteToolParams) (*mcp.CallToolResult, any, error) {
	return n.handleDescribeRemoteToolWithLabels(ctx, req, params, nil)
}

func (n *AgentMeshNode) handleDescribeRemoteToolWithLabels(ctx context.Context, req *mcp.CallToolRequest, params DescribeRemoteToolParams, requiredLabels map[string]string) (*mcp.CallToolResult, any, error) {
	if params.PeerID == "" {
		return nil, nil, fmt.Errorf("peer_id is required")
	}
	if params.ToolName == "" {
		return nil, nil, fmt.Errorf("tool_name is required")
	}

	pid, err := peer.Decode(params.PeerID)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid peer_id: %w", err)
	}

	peerCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		peerCtx, cancel = context.WithTimeout(ctx, defaultPeerDiscoveryTimeout)
		defer cancel()
	}

	payload, err := n.fetchRemoteToolDescriptionWithLabels(peerCtx, pid, params.ToolName, requiredLabels)
	if err != nil {
		return nil, nil, err
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, err
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(data)}},
	}, nil, nil
}
