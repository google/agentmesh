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

// Command agentmesh-tray provides a lightweight cross-platform desktop menu bar
// and system tray switcher for a local Agent Mesh Gateway (agentmesh-node).
// It communicates strictly over the local operator.sock protojson API and never
// links internal node state.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"fyne.io/systray"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/node"
	"github.com/google/agentmesh/internal/service"
	"github.com/google/agentmesh/internal/tray"
	"github.com/google/agentmesh/internal/version"
)

type modelSlot struct {
	item *systray.MenuItem
	mu   sync.Mutex
	opt  tray.ModelOption
}

func main() {
	var dataDirFlag string
	var opSockFlag string
	var pollInterval time.Duration
	var showVersion bool

	flag.StringVar(&dataDirFlag, "data-dir", "", "Override agentmesh-node data directory (defaults to OS user config dir)")
	flag.StringVar(&opSockFlag, "operator-socket-path", "", "Override operator.sock path")
	flag.DurationVar(&pollInterval, "poll-interval", 2*time.Second, "Polling interval for gateway status and 5h spend updates")
	flag.BoolVar(&showVersion, "version", false, "Print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Printf("agentmesh-tray %s\n", version.Version)
		return
	}

	dataDir := resolveDataDir(dataDirFlag)
	client := tray.DefaultClient(dataDir)
	if opSockFlag != "" {
		client = tray.NewClient(
			opSockFlag,
			filepath.Join(dataDir, node.DefaultSocketName),
			filepath.Join(dataDir, "api-token"),
			"http://127.0.0.1:8080",
		)
	}

	if pollInterval < 500*time.Millisecond {
		pollInterval = 500 * time.Millisecond
	}

	app := &trayApp{
		dataDir:      dataDir,
		client:       client,
		pollInterval: pollInterval,
		stopCh:       make(chan struct{}),
		refreshCh:    make(chan struct{}, 1),
	}

	systray.Run(app.onReady, app.onExit)
}

type trayApp struct {
	dataDir      string
	client       *tray.Client
	pollInterval time.Duration
	stopCh       chan struct{}
	stopOnce     sync.Once
	refreshCh    chan struct{}

	lastVisual tray.VisualState
	visualInit bool

	statusItem *systray.MenuItem
	meshItem   *systray.MenuItem
	spendItem  *systray.MenuItem

	modeItems map[api.GatewayMode]*systray.MenuItem

	modelsParent *systray.MenuItem
	autoModel    *systray.MenuItem
	modelSlots   []*modelSlot

	uiItem        *systray.MenuItem
	detachItem    *systray.MenuItem
	reconnectItem *systray.MenuItem
	serviceItem   *systray.MenuItem
	quitItem      *systray.MenuItem
}

func (a *trayApp) onReady() {
	systray.SetIcon(tray.IconBytes(tray.StateStopped, runtime.GOOS))
	if runtime.GOOS == "darwin" {
		systray.SetTitle("GW")
	}
	systray.SetTooltip("Agent Mesh Gateway")

	a.statusItem = systray.AddMenuItem("Gateway: Connecting...", "Active routing mode and backend")
	a.statusItem.Disable()
	a.meshItem = systray.AddMenuItem("Private Mesh: Checking...", "Private Agent Mesh connection and MCP status")
	a.meshItem.Disable()
	a.spendItem = systray.AddMenuItem("5h Usage: —", "Rolling 5-hour public spend and private/local avoided spend")
	a.spendItem.Disable()

	systray.AddSeparator()

	a.modeItems = map[api.GatewayMode]*systray.MenuItem{
		api.GatewayMode_GATEWAY_MODE_MESH:    systray.AddMenuItemCheckbox("Mesh (Private — mesh models & MCP)", "Private Agent Mesh models and remote MCP tools only", false),
		api.GatewayMode_GATEWAY_MODE_BOTH:    systray.AddMenuItemCheckbox("Both (Hybrid — mesh + public)", "Combine private Agent Mesh with public cloud and local models", false),
		api.GatewayMode_GATEWAY_MODE_PUBLIC:  systray.AddMenuItemCheckbox("Public (Cloud + on-device)", "Public cloud providers and local on-device models", false),
		api.GatewayMode_GATEWAY_MODE_OFFLINE: systray.AddMenuItemCheckbox("Offline (On-device only)", "On-device local models only (no outbound network)", false),
	}

	systray.AddSeparator()

	a.modelsParent = systray.AddMenuItem("Active Model / Provider", "Pin a specific mesh, local, or cloud model/provider")
	a.autoModel = a.modelsParent.AddSubMenuItemCheckbox("Auto (Route by mode)", "Use automatic trust-zone routing", true)
	a.modelsParent.AddSeparator()
	a.modelSlots = make([]*modelSlot, tray.MaxModelSlots)
	for i := range a.modelSlots {
		sub := a.modelsParent.AddSubMenuItemCheckbox("", "", false)
		sub.Hide()
		slot := &modelSlot{item: sub}
		a.modelSlots[i] = slot
		go a.watchModelSlot(slot)
	}

	systray.AddSeparator()

	a.uiItem = systray.AddMenuItem("Open Web Dashboard (/ui)", "Mint an authenticated operator session and open the local dashboard")
	a.detachItem = systray.AddMenuItem("Detach Private Mesh", "Disconnect from the private mesh while keeping local gateway running")
	a.detachItem.Hide()
	a.reconnectItem = systray.AddMenuItem("Reconnect Private Mesh", "Re-attach this gateway to its enrolled Agent Mesh")
	a.reconnectItem.Hide()
	a.serviceItem = systray.AddMenuItem("Start / Restart Gateway Service", "Start or restart the background agentmesh-node daemon")

	systray.AddSeparator()
	a.quitItem = systray.AddMenuItem("Quit Tray", "Close this menu bar indicator (keeps gateway running)")

	for mode, item := range a.modeItems {
		go a.watchModeItem(mode, item)
	}
	go a.watchActions()
	go a.pollLoop()
}

func (a *trayApp) onExit() {
	a.stopOnce.Do(func() {
		close(a.stopCh)
	})
}

func (a *trayApp) triggerRefresh() {
	select {
	case a.refreshCh <- struct{}{}:
	default:
	}
}

func (a *trayApp) watchModeItem(mode api.GatewayMode, item *systray.MenuItem) {
	for {
		select {
		case <-a.stopCh:
			return
		case <-item.ClickedCh:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if _, err := a.client.SetMode(ctx, mode); err != nil {
				log.Printf("agentmesh-tray: mode switch to %s failed: %v", api.GatewayModeString(mode), err)
			}
			cancel()
			a.triggerRefresh()
		}
	}
}

func (a *trayApp) watchModelSlot(slot *modelSlot) {
	for {
		select {
		case <-a.stopCh:
			return
		case <-slot.item.ClickedCh:
			slot.mu.Lock()
			opt := slot.opt
			slot.mu.Unlock()
			if opt.Provider == "" {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if _, err := a.client.PinModel(ctx, opt.Provider, opt.Model); err != nil {
				log.Printf("agentmesh-tray: pin %s:%s failed: %v", opt.Provider, opt.Model, err)
			}
			cancel()
			a.triggerRefresh()
		}
	}
}

func (a *trayApp) watchActions() {
	for {
		select {
		case <-a.stopCh:
			return
		case <-a.autoModel.ClickedCh:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if _, err := a.client.PinModel(ctx, "", ""); err != nil {
				log.Printf("agentmesh-tray: reset to auto failed: %v", err)
			}
			cancel()
			a.triggerRefresh()
		case <-a.uiItem.ClickedCh:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			resp, err := a.client.MintUISession(ctx)
			cancel()
			if err != nil {
				log.Printf("agentmesh-tray: minting UI session failed: %v", err)
				continue
			}
			if resp.GetUrl() != "" {
				if err := openBrowserURL(resp.GetUrl()); err != nil {
					log.Printf("agentmesh-tray: opening browser failed: %v", err)
				}
			}
		case <-a.detachItem.ClickedCh:
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if _, err := a.client.DetachMesh(ctx); err != nil {
				log.Printf("agentmesh-tray: detach mesh failed: %v", err)
			}
			cancel()
			a.triggerRefresh()
		case <-a.reconnectItem.ClickedCh:
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			if _, err := a.client.AttachStoredMesh(ctx, api.GatewayMode_GATEWAY_MODE_MESH); err != nil {
				log.Printf("agentmesh-tray: reconnect mesh failed: %v", err)
			}
			cancel()
			a.triggerRefresh()
		case <-a.serviceItem.ClickedCh:
			a.restartOrStartGateway()
			a.triggerRefresh()
		case <-a.quitItem.ClickedCh:
			systray.Quit()
			return
		}
	}
}

func (a *trayApp) pollLoop() {
	a.refreshOnce()
	ticker := time.NewTicker(a.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-a.stopCh:
			return
		case <-a.refreshCh:
			a.refreshOnce()
		case <-ticker.C:
			a.refreshOnce()
		}
	}
}

func (a *trayApp) refreshOnce() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	st, err := a.client.Status(ctx)
	var stats *api.GatewayStatsResponse
	var models []tray.ModelEntry
	if err == nil {
		stats, _ = a.client.Stats(ctx, "5h")
		models, _ = a.client.ListModels(ctx)
	}
	snap := tray.BuildSnapshot(st, stats, models, err)
	a.applySnapshot(snap)
}

func (a *trayApp) applySnapshot(snap tray.Snapshot) {
	if !a.visualInit || a.lastVisual != snap.Visual {
		systray.SetIcon(tray.IconBytes(snap.Visual, runtime.GOOS))
		if runtime.GOOS == "darwin" {
			systray.SetTitle(snap.MenuTitle)
		}
		a.lastVisual = snap.Visual
		a.visualInit = true
	}
	systray.SetTooltip(snap.Tooltip)
	a.statusItem.SetTitle(snap.StatusLine)
	a.meshItem.SetTitle(snap.MeshLine)
	a.spendItem.SetTitle(snap.SpendLine)

	for _, opt := range snap.ModeOptions {
		item, ok := a.modeItems[opt.Mode]
		if !ok {
			continue
		}
		item.SetTitle(opt.Label)
		if opt.Checked {
			item.Check()
		} else {
			item.Uncheck()
		}
		if snap.Connected && opt.Enabled {
			item.Enable()
		} else {
			item.Disable()
		}
	}

	if snap.AutoModelChecked {
		a.autoModel.Check()
	} else {
		a.autoModel.Uncheck()
	}
	if snap.Connected {
		a.autoModel.Enable()
	} else {
		a.autoModel.Disable()
	}

	for i, slot := range a.modelSlots {
		if i < len(snap.ModelOptions) {
			opt := snap.ModelOptions[i]
			slot.mu.Lock()
			slot.opt = opt
			slot.mu.Unlock()
			slot.item.SetTitle(opt.Label)
			slot.item.SetTooltip(opt.Tooltip)
			if opt.Checked {
				slot.item.Check()
			} else {
				slot.item.Uncheck()
			}
			slot.item.Show()
		} else {
			slot.item.Hide()
		}
	}

	if snap.DashboardAvailable {
		a.uiItem.Enable()
	} else {
		a.uiItem.Disable()
	}

	if snap.CanDetachMesh {
		a.detachItem.Show()
	} else {
		a.detachItem.Hide()
	}

	if snap.CanReconnectMesh {
		a.reconnectItem.Show()
	} else {
		a.reconnectItem.Hide()
	}
}

func (a *trayApp) restartOrStartGateway() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	mgr := service.NewManager()
	svcCfg := service.Config{DataDir: a.dataDir}
	if st, err := mgr.Status(ctx, svcCfg); err == nil && st.Installed {
		if st.Running {
			_ = mgr.Stop(ctx, svcCfg)
		}
		if err := mgr.Start(ctx, svcCfg); err == nil {
			return
		}
	}

	// Fallback when no OS service is installed: launch daemonized gateway.
	nodeBin := findAgentMeshNodeBinary()
	cmd := exec.CommandContext(ctx, nodeBin, "run", "--gateway", "--daemonize", "--data-dir", a.dataDir) // #nosec G204 -- invokes sibling agentmesh-node binary
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Printf("agentmesh-tray: starting agentmesh-node failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
}

func findAgentMeshNodeBinary() string {
	name := "agentmesh-node"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), name)
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return name
}

func resolveDataDir(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return explicit
	}
	if envDir := strings.TrimSpace(os.Getenv("AGENTMESH_DATA_DIR")); envDir != "" {
		return envDir
	}
	if d, err := node.GetDefaultDataDir(); err == nil {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "agentmesh")
}

func openBrowserURL(target string) error {
	cleanURL, err := tray.ValidateLoopbackBrowserURL(target)
	if err != nil {
		return err
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", cleanURL) // #nosec G204 -- validated loopback dashboard URL
	case "linux":
		cmd = exec.Command("xdg-open", cleanURL) // #nosec G204 -- validated loopback dashboard URL
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", cleanURL) // #nosec G204 -- validated loopback dashboard URL
	default:
		return nil
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
