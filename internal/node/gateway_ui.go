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
	"crypto/sha256"
	_ "embed"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/usage"
)

//go:embed gateway_ui/index.html
var gatewayUIHTML []byte

const uiSessionCookieName = "agentmesh_gw_op"

// MintUISession mints a short-lived operator UI token (valid 12h) callable
// exclusively over operator.sock by `agentmesh-node ui`.
func (rt *GatewayRuntime) MintUISession() (string, time.Time) {
	tok := randomHex(32)
	h := sha256.Sum256([]byte(tok))
	exp := time.Now().UTC().Add(12 * time.Hour)
	rt.uiMu.Lock()
	rt.uiCookies[h] = exp
	rt.uiMu.Unlock()
	return tok, exp
}

func (rt *GatewayRuntime) validUICookie(raw string) bool {
	if raw == "" {
		return false
	}
	h := sha256.Sum256([]byte(raw))
	rt.uiMu.Lock()
	defer rt.uiMu.Unlock()
	exp, ok := rt.uiCookies[h]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(rt.uiCookies, h)
		return false
	}
	return true
}

func (rt *GatewayRuntime) registerGatewayUIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/ui", rt.handleGatewayUI)
	mux.HandleFunc("/ui/", rt.handleGatewayUI)
	mux.HandleFunc("/ui/api/status", rt.withUIAuth(false, rt.handleUIStatus))
	mux.HandleFunc("/ui/api/stats", rt.withUIAuth(false, rt.handleUIStats))
	mux.HandleFunc("/ui/api/events", rt.withUIAuth(false, rt.handleUIEvents))
	mux.HandleFunc("/ui/api/route", rt.withUIAuth(true, rt.handleUIRoute))
}

func (rt *GatewayRuntime) handleGatewayUI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// One-time query handoff from `agentmesh-node ui`: exchange ?op_token= into
	// an HttpOnly SameSite=Strict cookie and redirect cleanly to /ui so the
	// token leaves browser history.
	if tok := r.URL.Query().Get("op_token"); tok != "" && rt.validUICookie(tok) {
		http.SetCookie(w, &http.Cookie{
			Name:     uiSessionCookieName,
			Value:    tok,
			Path:     "/ui",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		http.Redirect(w, r, "/ui", http.StatusFound)
		return
	}
	if !rt.hasValidUIAuth(r) {
		http.Error(w, "Operator authentication required. Launch the dashboard with: agentmesh-node ui", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'")
	_, _ = w.Write(gatewayUIHTML)
}

func (rt *GatewayRuntime) hasValidUIAuth(r *http.Request) bool {
	c, err := r.Cookie(uiSessionCookieName)
	return err == nil && rt.validUICookie(c.Value)
}

func (rt *GatewayRuntime) withUIAuth(mutating bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !rt.hasValidUIAuth(r) {
			http.Error(w, "Unauthorized: run 'agentmesh-node ui' to open an operator session", http.StatusUnauthorized)
			return
		}
		if mutating {
			if !isSameOriginLoopback(r) {
				http.Error(w, "Forbidden: cross-origin mutation rejected", http.StatusForbidden)
				return
			}
		}
		next(w, r)
	}
}

func isSameOriginLoopback(r *http.Request) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func (rt *GatewayRuntime) handleUIStatus(w http.ResponseWriter, r *http.Request) {
	writeProtoJSONResponse(w, rt.Status(r.Context()))
}

func (rt *GatewayRuntime) handleUIStats(w http.ResponseWriter, r *http.Request) {
	stats, err := rt.queryStatsFromHTTP(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeProtoJSONResponse(w, stats)
}

func (rt *GatewayRuntime) handleUIEvents(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 200 {
			limit = v
		}
	}
	zone := strings.TrimSpace(r.URL.Query().Get("zone"))
	writeProtoJSONResponse(w, &api.GatewayRecentEventsResponse{
		Events: rt.ledger.RecentEvents(limit, zone),
	})
}

func (rt *GatewayRuntime) handleUIRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req api.SetGatewayRouteRequest
	if err := decodeStrictProtoJSON(w, r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := rt.UpdateSessionRoute(&req); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	writeProtoJSONResponse(w, rt.Status(r.Context()))
}

func (rt *GatewayRuntime) queryStatsFromHTTP(r *http.Request) (*api.GatewayStatsResponse, error) {
	q := r.URL.Query()
	window := 24 * time.Hour
	if s := q.Get("since"); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			window = d
		}
	}
	now := time.Now().UTC()
	return rt.ledger.QueryStats(r.Context(), usage.QueryFilter{
		Start:     now.Add(-window),
		End:       now,
		TrustZone: strings.TrimSpace(q.Get("zone")),
		SessionID: strings.TrimSpace(q.Get("session")),
		GroupBy:   strings.TrimSpace(q.Get("group_by")),
	})
}
