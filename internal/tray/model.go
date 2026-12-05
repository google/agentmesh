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

package tray

import (
	"fmt"
	"sort"
	"strings"

	"github.com/google/agentmesh/api"
)

// MaxModelSlots bounds the number of concrete model/provider menu entries
// shown in the tray submenu to keep OS tray menus responsive and readable.
const MaxModelSlots = 16

// ModeOption describes one trust-zone mode toggle in the tray menu.
type ModeOption struct {
	Mode    api.GatewayMode
	Label   string
	Tooltip string
	Checked bool
	Enabled bool
}

// ModelOption describes one selectable model/provider pin entry in the tray submenu.
type ModelOption struct {
	Provider string // empty means Auto (clear override)
	Model    string
	Label    string
	Tooltip  string
	Checked  bool
}

// Snapshot is the complete, UI-framework-agnostic state rendered by the tray.
type Snapshot struct {
	Connected          bool
	Visual             VisualState
	MenuTitle          string
	Tooltip            string
	StatusLine         string
	MeshLine           string
	SpendLine          string
	OrgLocked          bool
	ForbidMeshDetach   bool
	ActiveMode         api.GatewayMode
	ModeOptions        []ModeOption
	AutoModelChecked   bool
	ModelOptions       []ModelOption
	CanDetachMesh      bool
	CanReconnectMesh   bool
	DashboardAvailable bool
}

// BuildSnapshot transforms raw gateway proto responses and model list into a
// deterministic tray menu Snapshot.
func BuildSnapshot(st *api.GatewayStatusResponse, stats *api.GatewayStatsResponse, models []ModelEntry, reachErr error) Snapshot {
	if reachErr != nil || st == nil {
		return Snapshot{
			Connected:  false,
			Visual:     StateStopped,
			MenuTitle:  "STOP",
			Tooltip:    "Agent Mesh Gateway — Offline",
			StatusLine: "Gateway: Stopped (click Start / Restart Service)",
			MeshLine:   "Private Mesh: Unavailable",
			SpendLine:  "5h Usage: —",
			ModeOptions: []ModeOption{
				{Mode: api.GatewayMode_GATEWAY_MODE_MESH, Label: "Mesh (Private)", Tooltip: "Route strictly to private Agent Mesh models and MCP tools"},
				{Mode: api.GatewayMode_GATEWAY_MODE_BOTH, Label: "Both (Hybrid)", Tooltip: "Combine private Agent Mesh with public/local providers"},
				{Mode: api.GatewayMode_GATEWAY_MODE_PUBLIC, Label: "Public (Cloud + Local)", Tooltip: "Public cloud providers and local on-device models"},
				{Mode: api.GatewayMode_GATEWAY_MODE_OFFLINE, Label: "Offline (On-Device)", Tooltip: "Local on-device models only (air-gapped)"},
			},
			AutoModelChecked: true,
		}
	}

	mode := st.GetMode()
	visual, shortTag := visualForMode(mode)
	lockedMode := api.GatewayMode_GATEWAY_MODE_UNSPECIFIED
	forbidDetach := false
	if pol := st.GetEffectivePolicy(); pol != nil {
		lockedMode = pol.GetLockedMode()
		forbidDetach = pol.GetForbidMeshDetach()
	}

	lockSuffix := ""
	if st.GetOrgLocked() {
		lockSuffix = " [ORG LOCKED]"
	}

	activeTarget := "auto"
	if st.GetActiveProvider() != "" {
		activeTarget = st.GetActiveProvider()
		if st.GetActiveModel() != "" {
			activeTarget += ":" + st.GetActiveModel()
		}
	} else if st.GetLastServedBackend() != "" {
		activeTarget = st.GetLastServedBackend()
		if st.GetLastServedModel() != "" {
			activeTarget += "/" + st.GetLastServedModel()
		}
	}

	statusLine := fmt.Sprintf("Gateway: %s · %s%s", shortTag, activeTarget, lockSuffix)
	meshLine := buildMeshLine(st)
	spendLine := buildSpendLine(stats)
	tooltip := fmt.Sprintf("Agent Mesh Gateway (%s) — %s", shortTag, spendLine)

	modeDefs := []struct {
		mode    api.GatewayMode
		label   string
		tooltip string
	}{
		{api.GatewayMode_GATEWAY_MODE_MESH, "Mesh (Private — mesh models & MCP)", "Private Agent Mesh models and remote MCP tools only"},
		{api.GatewayMode_GATEWAY_MODE_BOTH, "Both (Hybrid — mesh + public)", "Combine private Agent Mesh with public cloud and local models"},
		{api.GatewayMode_GATEWAY_MODE_PUBLIC, "Public (Cloud + on-device)", "Public cloud providers and local on-device models"},
		{api.GatewayMode_GATEWAY_MODE_OFFLINE, "Offline (On-device only)", "On-device local models only (no outbound network)"},
	}
	modeOpts := make([]ModeOption, 0, len(modeDefs))
	for _, d := range modeDefs {
		allowed := api.ModeAllowedByLock(d.mode, lockedMode)
		modeOpts = append(modeOpts, ModeOption{
			Mode:    d.mode,
			Label:   d.label,
			Tooltip: d.tooltip,
			Checked: mode == d.mode,
			Enabled: allowed,
		})
	}

	modelOpts := buildModelOptions(st, models)
	autoChecked := st.GetActiveProvider() == "" && st.GetActiveModel() == ""

	return Snapshot{
		Connected:          true,
		Visual:             visual,
		MenuTitle:          shortTag,
		Tooltip:            tooltip,
		StatusLine:         statusLine,
		MeshLine:           meshLine,
		SpendLine:          spendLine,
		OrgLocked:          st.GetOrgLocked(),
		ForbidMeshDetach:   forbidDetach,
		ActiveMode:         mode,
		ModeOptions:        modeOpts,
		AutoModelChecked:   autoChecked,
		ModelOptions:       modelOpts,
		CanDetachMesh:      st.GetMeshAttached() && !forbidDetach,
		CanReconnectMesh:   !st.GetMeshAttached() && st.GetControlPlaneUrl() != "",
		DashboardAvailable: st.GetUiUrl() != "",
	}
}

func visualForMode(m api.GatewayMode) (VisualState, string) {
	switch m {
	case api.GatewayMode_GATEWAY_MODE_MESH:
		return StateMesh, "MESH"
	case api.GatewayMode_GATEWAY_MODE_BOTH:
		return StateBoth, "BOTH"
	case api.GatewayMode_GATEWAY_MODE_PUBLIC:
		return StatePublic, "PUB"
	case api.GatewayMode_GATEWAY_MODE_OFFLINE:
		return StateOffline, "OFF"
	default:
		return StateStopped, "GW"
	}
}

func buildMeshLine(st *api.GatewayStatusResponse) string {
	if !st.GetMeshAttached() {
		return "Private Mesh: Detached (local gateway)"
	}
	if !st.GetMeshConnected() {
		return "Private Mesh: Reconnecting..."
	}
	mcpNote := "MCP blocked in mode"
	if api.ModeAllowsTrustZone(st.GetMode(), api.TrustZonePrivate) {
		mcpNote = "MCP active"
	}
	return fmt.Sprintf("Private Mesh: Connected (%d models · %s)", st.GetMeshModelCount(), mcpNote)
}

func buildSpendLine(stats *api.GatewayStatsResponse) string {
	if stats == nil || stats.GetTotals() == nil {
		return "5h: $0.00 pub"
	}
	tot := stats.GetTotals()
	pubCost := tot.GetEstimatedCostUsd()
	saved := tot.GetEstimatedSavedUsd()
	var privTok int64
	if byZone := stats.GetByTrustZone(); byZone != nil {
		if priv, ok := byZone[api.TrustZonePrivate]; ok {
			privTok += priv.GetInputTokens() + priv.GetOutputTokens()
		}
		if dev, ok := byZone[api.TrustZoneOnDevice]; ok {
			privTok += dev.GetInputTokens() + dev.GetOutputTokens()
		}
	}
	if privTok > 0 || saved > 0 {
		return fmt.Sprintf("5h: $%.2f pub · %s private/local (~$%.2f saved)", pubCost, formatCompactTokens(privTok), saved)
	}
	return fmt.Sprintf("5h: $%.2f pub (%d reqs)", pubCost, tot.GetRequests())
}

func formatCompactTokens(n int64) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.2fM", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1_000)
	default:
		return fmt.Sprintf("%d", n)
	}
}

func buildModelOptions(st *api.GatewayStatusResponse, models []ModelEntry) []ModelOption {
	activeProv := st.GetActiveProvider()
	activeModel := st.GetActiveModel()

	seen := map[string]bool{}
	var meshOpts, localOpts, cloudOpts []ModelOption

	addOpt := func(bucket *[]ModelOption, provider, model, label, tooltip string) {
		key := provider + "\x00" + model
		if seen[key] {
			return
		}
		seen[key] = true
		checked := activeProv == provider && activeModel == model
		*bucket = append(*bucket, ModelOption{
			Provider: provider,
			Model:    model,
			Label:    label,
			Tooltip:  tooltip,
			Checked:  checked,
		})
	}

	knownProviders := make(map[string]string, len(st.GetProviders()))
	for _, p := range st.GetProviders() {
		knownProviders[p.GetName()] = api.NormalizeTrustZone(p.GetTrustZone())
	}
	providerHasConcrete := map[string]bool{}

	// 1. Concrete discovered models from /v1/models (includes mesh:* and local Ollama).
	sortedModels := append([]ModelEntry(nil), models...)
	sort.Slice(sortedModels, func(i, j int) bool {
		return sortedModels[i].ID < sortedModels[j].ID
	})
	for _, m := range sortedModels {
		id := strings.TrimSpace(m.ID)
		if id == "" {
			continue
		}
		if strings.HasPrefix(id, "mesh:") {
			name := strings.TrimPrefix(id, "mesh:")
			addOpt(&meshOpts, "mesh", name, "[Mesh] "+name, "Pin private Agent Mesh model "+id)
			continue
		}
		if prov, name, ok := strings.Cut(id, ":"); ok && prov != "" && name != "" {
			zone, known := knownProviders[prov]
			if !known {
				// Ignore bare model tags containing ':' (e.g. Ollama "gemma3:1b")
				// when the prefix is not a configured provider name.
				continue
			}
			providerHasConcrete[prov] = true
			switch zone {
			case api.TrustZonePrivate:
				addOpt(&meshOpts, prov, name, fmt.Sprintf("[Private] %s:%s", prov, name), "Pin private model "+id)
			case api.TrustZoneOnDevice:
				addOpt(&localOpts, prov, name, fmt.Sprintf("[Local] %s:%s", prov, name), "Pin local on-device model "+id)
			default:
				addOpt(&cloudOpts, prov, name, fmt.Sprintf("[Cloud] %s:%s", prov, name), "Pin cloud model "+id)
			}
		}
	}

	// 2. Ready providers from /gateway/status (ensures providers are pinnable even
	// if /v1/models didn't enumerate specific prefixed IDs).
	for _, p := range st.GetProviders() {
		if !p.GetHealthy() || !api.ModeAllowsTrustZone(st.GetMode(), p.GetTrustZone()) {
			continue
		}
		name := p.GetName()
		if providerHasConcrete[name] {
			continue
		}
		zone := api.NormalizeTrustZone(p.GetTrustZone())
		switch zone {
		case api.TrustZonePrivate:
			addOpt(&meshOpts, name, "", fmt.Sprintf("[Private] %s", name), "Pin private provider "+name)
		case api.TrustZoneOnDevice:
			if len(p.GetModels()) > 0 {
				for _, m := range p.GetModels() {
					addOpt(&localOpts, name, m, fmt.Sprintf("[Local] %s:%s", name, m), "Pin on-device model")
				}
			} else {
				addOpt(&localOpts, name, "", fmt.Sprintf("[Local] %s", name), "Pin on-device provider "+name)
			}
		default:
			addOpt(&cloudOpts, name, "", fmt.Sprintf("[Cloud] %s", name), "Pin cloud provider "+name)
		}
	}

	// Order: Private Mesh -> Local On-Device -> Cloud Providers, bounded to MaxModelSlots.
	all := make([]ModelOption, 0, len(meshOpts)+len(localOpts)+len(cloudOpts))
	all = append(all, meshOpts...)
	all = append(all, localOpts...)
	all = append(all, cloudOpts...)
	if len(all) > MaxModelSlots {
		all = all[:MaxModelSlots]
	}
	return all
}
