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
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestIconBytesPNGAndICO(t *testing.T) {
	states := []VisualState{StateStopped, StateMesh, StateBoth, StatePublic, StateOffline}
	for _, st := range states {
		pngBytes := IconBytes(st, "linux")
		img, err := png.Decode(bytes.NewReader(pngBytes))
		if err != nil {
			t.Fatalf("state %d PNG decode failed: %v", st, err)
		}
		if img.Bounds().Dx() != 32 || img.Bounds().Dy() != 32 {
			t.Fatalf("state %d expected 32x32 PNG, got %v", st, img.Bounds())
		}

		icoBytes := IconBytes(st, "windows")
		if len(icoBytes) <= 22 {
			t.Fatalf("state %d ICO too short: %d", st, len(icoBytes))
		}
		if binary.LittleEndian.Uint16(icoBytes[2:4]) != 1 || binary.LittleEndian.Uint16(icoBytes[4:6]) != 1 {
			t.Fatalf("state %d invalid ICO header", st)
		}
		if _, err := png.Decode(bytes.NewReader(icoBytes[22:])); err != nil {
			t.Fatalf("state %d embedded PNG inside ICO failed decode: %v", st, err)
		}
	}
}

func TestBuildSnapshotModesModelsAndOrgLock(t *testing.T) {
	// Stopped / unreachable snapshot.
	stopped := BuildSnapshot(nil, nil, nil, errors.New("dial unix: no such file"))
	if stopped.Connected || stopped.Visual != StateStopped || stopped.MenuTitle != "STOP" {
		t.Fatalf("unexpected stopped snapshot: %+v", stopped)
	}

	// Connected mesh + org-locked snapshot.
	st := &api.GatewayStatusResponse{
		Mode:           api.GatewayMode_GATEWAY_MODE_MESH,
		MeshAttached:   true,
		MeshConnected:  true,
		MeshModelCount: 2,
		ActiveProvider: "mesh",
		ActiveModel:    "qwen3-coder",
		OrgLocked:      true,
		UiUrl:          "http://127.0.0.1:8080/ui",
		EffectivePolicy: &api.GatewayPolicy{
			LockedMode:       api.GatewayMode_GATEWAY_MODE_MESH,
			ForbidMeshDetach: true,
		},
		Providers: []*api.GatewayProviderStatus{
			{Name: "ollama", TrustZone: api.TrustZoneOnDevice, Healthy: true, Models: []string{"llama3.2"}},
			{Name: "gemini", TrustZone: api.TrustZonePublic, Healthy: true},
		},
	}
	stats := &api.GatewayStatsResponse{
		Totals: &api.GatewayUsageBucket{
			Requests:          12,
			EstimatedCostUsd:  0.05,
			EstimatedSavedUsd: 1.40,
		},
		ByTrustZone: map[string]*api.GatewayUsageBucket{
			api.TrustZonePrivate: {InputTokens: 10000, OutputTokens: 2500},
		},
	}
	models := []ModelEntry{
		{ID: "mesh:qwen3-coder", OwnedBy: "agentmesh"},
		{ID: "mesh:deepseek-r1", OwnedBy: "agentmesh"},
		{ID: "ollama:llama3.2", OwnedBy: "ollama"},
		{ID: "gemma3:1b", OwnedBy: "ollama"}, // bare Ollama tag must NOT become provider "gemma3"
	}

	snap := BuildSnapshot(st, stats, models, nil)
	for _, m := range snap.ModelOptions {
		if m.Provider == "gemma3" {
			t.Errorf("bare Ollama tag gemma3:1b was misclassified as a provider: %+v", m)
		}
	}
	if !snap.Connected || snap.Visual != StateMesh || snap.MenuTitle != "MESH" {
		t.Fatalf("unexpected connected snapshot: %+v", snap)
	}
	if snap.CanDetachMesh {
		t.Errorf("expected CanDetachMesh=false when ForbidMeshDetach=true")
	}
	if !snap.DashboardAvailable {
		t.Errorf("expected DashboardAvailable=true")
	}
	if !strings.Contains(snap.SpendLine, "12.5k") || !strings.Contains(snap.SpendLine, "$1.40 saved") {
		t.Errorf("unexpected SpendLine: %q", snap.SpendLine)
	}

	// Verify org lock disables PUBLIC and BOTH while leaving MESH and OFFLINE enabled.
	for _, opt := range snap.ModeOptions {
		switch opt.Mode {
		case api.GatewayMode_GATEWAY_MODE_MESH:
			if !opt.Checked || !opt.Enabled {
				t.Errorf("MESH option should be checked and enabled: %+v", opt)
			}
		case api.GatewayMode_GATEWAY_MODE_OFFLINE:
			if opt.Checked || !opt.Enabled {
				t.Errorf("OFFLINE option should be unchecked and enabled: %+v", opt)
			}
		case api.GatewayMode_GATEWAY_MODE_PUBLIC, api.GatewayMode_GATEWAY_MODE_BOTH:
			if opt.Enabled {
				t.Errorf("mode %v should be disabled under MESH org lock", opt.Mode)
			}
		}
	}

	if snap.AutoModelChecked {
		t.Errorf("AutoModelChecked should be false when mesh:qwen3-coder is pinned")
	}
	foundPinned := false
	for _, m := range snap.ModelOptions {
		if m.Provider == "mesh" && m.Model == "qwen3-coder" && m.Checked {
			foundPinned = true
		}
	}
	if !foundPinned {
		t.Errorf("expected mesh:qwen3-coder to be marked Checked in ModelOptions: %+v", snap.ModelOptions)
	}
}

func TestClientOverUnixSockets(t *testing.T) {
	dir, err := os.MkdirTemp("", "amtray-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	opSock := filepath.Join(dir, "op.sock")
	agentSock := filepath.Join(dir, "agent.sock")

	opLn, err := net.Listen("unix", opSock)
	if err != nil {
		t.Fatalf("listen op unix: %v", err)
	}
	t.Cleanup(func() { _ = opLn.Close() })

	agentLn, err := net.Listen("unix", agentSock)
	if err != nil {
		t.Fatalf("listen agent unix: %v", err)
	}
	t.Cleanup(func() { _ = agentLn.Close() })

	currentMode := api.GatewayMode_GATEWAY_MODE_PUBLIC
	attached := true

	opMux := http.NewServeMux()
	opMux.HandleFunc("GET /gateway/status", func(w http.ResponseWriter, _ *http.Request) {
		b, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&api.GatewayStatusResponse{
			Mode:         currentMode,
			MeshAttached: attached,
			UiUrl:        "http://127.0.0.1:8080/ui",
		})
		_, _ = w.Write(b)
	})
	opMux.HandleFunc("POST /gateway/route", func(w http.ResponseWriter, r *http.Request) {
		var req api.SetGatewayRouteRequest
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		if err := protojson.Unmarshal(buf.Bytes(), &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.GetMode() != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
			currentMode = req.GetMode()
		}
		b, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&api.GatewayStatusResponse{
			Mode:           currentMode,
			ActiveProvider: req.GetActiveProvider(),
			ActiveModel:    req.GetActiveModel(),
			MeshAttached:   attached,
		})
		_, _ = w.Write(b)
	})
	opMux.HandleFunc("GET /gateway/stats", func(w http.ResponseWriter, _ *http.Request) {
		b, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&api.GatewayStatsResponse{
			Totals: &api.GatewayUsageBucket{Requests: 4, EstimatedCostUsd: 0.12},
		})
		_, _ = w.Write(b)
	})
	opMux.HandleFunc("POST /gateway/ui-session", func(w http.ResponseWriter, _ *http.Request) {
		b, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&api.GatewayUISessionResponse{
			Token: "tok-123",
			Url:   "http://127.0.0.1:8080/ui?op_token=tok-123",
		})
		_, _ = w.Write(b)
	})
	opMux.HandleFunc("POST /gateway/mesh/detach", func(w http.ResponseWriter, _ *http.Request) {
		attached = false
		b, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&api.GatewayStatusResponse{
			Mode:         currentMode,
			MeshAttached: attached,
		})
		_, _ = w.Write(b)
	})
	opMux.HandleFunc("POST /gateway/mesh/attach", func(w http.ResponseWriter, _ *http.Request) {
		attached = true
		b, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&api.GatewayStatusResponse{
			Mode:         api.GatewayMode_GATEWAY_MODE_MESH,
			MeshAttached: attached,
		})
		_, _ = w.Write(b)
	})

	opSrv := &http.Server{Handler: opMux}
	go func() { _ = opSrv.Serve(opLn) }()
	t.Cleanup(func() { _ = opSrv.Close() })

	agentMux := http.NewServeMux()
	agentMux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"mesh:qwen3","owned_by":"agentmesh"}]}`))
	})
	agentSrv := &http.Server{Handler: agentMux}
	go func() { _ = agentSrv.Serve(agentLn) }()
	t.Cleanup(func() { _ = agentSrv.Close() })

	client := NewClient(opSock, agentSock, "", "")
	ctx := context.Background()

	st, err := client.SetMode(ctx, api.GatewayMode_GATEWAY_MODE_MESH)
	if err != nil || st.GetMode() != api.GatewayMode_GATEWAY_MODE_MESH {
		t.Fatalf("SetMode failed: st=%v err=%v", st, err)
	}
	st, err = client.PinModel(ctx, "mesh", "qwen3")
	if err != nil || st.GetActiveProvider() != "mesh" || st.GetActiveModel() != "qwen3" {
		t.Fatalf("PinModel failed: st=%v err=%v", st, err)
	}
	if _, err := client.PinModel(ctx, "", ""); err != nil {
		t.Fatalf("PinModel clear failed: %v", err)
	}
	stats, err := client.Stats(ctx, "5h")
	if err != nil || stats.GetTotals().GetRequests() != 4 {
		t.Fatalf("Stats failed: stats=%v err=%v", stats, err)
	}
	uiSess, err := client.MintUISession(ctx)
	if err != nil || !strings.Contains(uiSess.GetUrl(), "op_token=tok-123") {
		t.Fatalf("MintUISession failed: resp=%v err=%v", uiSess, err)
	}
	st, err = client.DetachMesh(ctx)
	if err != nil || st.GetMeshAttached() {
		t.Fatalf("DetachMesh failed: st=%v err=%v", st, err)
	}
	st, err = client.AttachStoredMesh(ctx, api.GatewayMode_GATEWAY_MODE_MESH)
	if err != nil || !st.GetMeshAttached() {
		t.Fatalf("AttachStoredMesh failed: st=%v err=%v", st, err)
	}
	models, err := client.ListModels(ctx)
	if err != nil || len(models) != 1 || models[0].ID != "mesh:qwen3" {
		t.Fatalf("ListModels failed: models=%+v err=%v", models, err)
	}
}

func TestValidateLoopbackBrowserURLAndDynamicTCPFallback(t *testing.T) {
	for _, valid := range []string{
		"http://127.0.0.1:8080/ui?op_token=abc123",
		"https://localhost:9443/ui",
		"http://[::1]:8080/ui",
	} {
		if _, err := ValidateLoopbackBrowserURL(valid); err != nil {
			t.Errorf("ValidateLoopbackBrowserURL(%q) unexpected error: %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"https://evil.example.com/ui",
		"http://user:pass@127.0.0.1:8080/ui",
		"http://127.0.0.1:8080/ui,calc.exe",
		"http://127.0.0.1:8080/ui\n--evil",
	} {
		if _, err := ValidateLoopbackBrowserURL(invalid); err == nil {
			t.Errorf("ValidateLoopbackBrowserURL(%q) succeeded, want error", invalid)
		}
	}

	// Verify Client.Status updates TCP fallback URL from GatewayStatusResponse.UiUrl
	// so ListModels works against custom non-8080 bind addresses when agent.sock is absent.
	tcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"ollama:llama3","owned_by":"ollama"}]}`))
	}))
	defer tcpSrv.Close()

	dir, err := os.MkdirTemp("", "amtray-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	opSock := filepath.Join(dir, "op.sock")
	opLn, err := net.Listen("unix", opSock)
	if err != nil {
		t.Fatalf("listen op.sock: %v", err)
	}
	t.Cleanup(func() { _ = opLn.Close() })

	opMux := http.NewServeMux()
	opMux.HandleFunc("GET /gateway/status", func(w http.ResponseWriter, _ *http.Request) {
		b, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&api.GatewayStatusResponse{
			Mode:  api.GatewayMode_GATEWAY_MODE_PUBLIC,
			UiUrl: tcpSrv.URL + "/ui",
		})
		_, _ = w.Write(b)
	})
	opSrv := &http.Server{Handler: opMux}
	go func() { _ = opSrv.Serve(opLn) }()
	t.Cleanup(func() { _ = opSrv.Close() })

	// Construct client with missing agent.sock and wrong default TCP URL.
	client := NewClient(opSock, filepath.Join(dir, "missing.sock"), "", "http://127.0.0.1:1")
	if _, err := client.Status(context.Background()); err != nil {
		t.Fatalf("Status: %v", err)
	}
	models, err := client.ListModels(context.Background())
	if err != nil {
		t.Fatalf("ListModels after dynamic UiUrl discovery failed: %v", err)
	}
	if len(models) != 1 || models[0].ID != "ollama:llama3" {
		t.Fatalf("ListModels = %+v, want [ollama:llama3]", models)
	}
}

func TestOperatorClientDefersTimeoutToCallerContext(t *testing.T) {
	dir, err := os.MkdirTemp("", "amtray-timeout-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	opSock := filepath.Join(dir, "op.sock")
	opLn, err := net.Listen("unix", opSock)
	if err != nil {
		t.Fatalf("listen op.sock: %v", err)
	}
	t.Cleanup(func() { _ = opLn.Close() })

	opMux := http.NewServeMux()
	opMux.HandleFunc("POST /gateway/mesh/attach", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(40 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		b, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&api.GatewayStatusResponse{
			Mode:         api.GatewayMode_GATEWAY_MODE_MESH,
			MeshAttached: true,
		})
		_, _ = w.Write(b)
	})
	opSrv := &http.Server{Handler: opMux}
	go func() { _ = opSrv.Serve(opLn) }()
	t.Cleanup(func() { _ = opSrv.Close() })

	client := NewClient(opSock, filepath.Join(dir, "missing.sock"), "", "http://127.0.0.1:1")
	if client.opHTTP.Timeout != 0 {
		t.Fatalf("opHTTP.Timeout = %v, want 0 so caller context controls request deadline", client.opHTTP.Timeout)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, err := client.AttachStoredMesh(ctx, api.GatewayMode_GATEWAY_MODE_MESH)
	if err != nil {
		t.Fatalf("AttachStoredMesh failed: %v", err)
	}
	if !st.GetMeshAttached() {
		t.Fatalf("expected MeshAttached=true, got %+v", st)
	}
}
