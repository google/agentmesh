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
	"bytes"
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

const (
	uiSessionCookieName = "agentmesh_gw_op"
	uiHandoffTTL        = 60 * time.Second
	uiSessionTTL        = 12 * time.Hour
	maxUISessions       = 64
)

// MintUISession mints a single-use, 60-second operator UI handoff code callable
// exclusively over operator.sock by `agentmesh-node ui`. Exchanging it at
// GET /ui?op_token= consumes the handoff code and mints a distinct 12h cookie.
func (rt *GatewayRuntime) MintUISession() (string, time.Time) {
	code := randomHex(32)
	h := sha256.Sum256([]byte(code))
	now := time.Now().UTC()
	exp := now.Add(uiHandoffTTL)

	rt.uiMu.Lock()
	evictExpiredUIMapLocked(rt.uiHandoffs, now, maxUISessions)
	rt.uiHandoffs[h] = exp
	rt.uiMu.Unlock()
	return code, exp
}

func (rt *GatewayRuntime) exchangeUIHandoff(code string) (string, time.Time, bool) {
	if code == "" {
		return "", time.Time{}, false
	}
	h := sha256.Sum256([]byte(code))
	now := time.Now().UTC()

	rt.uiMu.Lock()
	defer rt.uiMu.Unlock()

	exp, ok := rt.uiHandoffs[h]
	if !ok {
		return "", time.Time{}, false
	}
	// Single-use: consume immediately whether expired or valid.
	delete(rt.uiHandoffs, h)
	if now.After(exp) {
		return "", time.Time{}, false
	}

	cookieTok := randomHex(32)
	cookieHash := sha256.Sum256([]byte(cookieTok))
	cookieExp := now.Add(uiSessionTTL)
	evictExpiredUIMapLocked(rt.uiCookies, now, maxUISessions)
	rt.uiCookies[cookieHash] = cookieExp
	return cookieTok, cookieExp, true
}

func evictExpiredUIMapLocked(m map[[32]byte]time.Time, now time.Time, maxEntries int) {
	for k, exp := range m {
		if now.After(exp) {
			delete(m, k)
		}
	}
	for len(m) >= maxEntries {
		var oldestKey [32]byte
		var oldestTime time.Time
		first := true
		for k, exp := range m {
			if first || exp.Before(oldestTime) {
				oldestKey = k
				oldestTime = exp
				first = false
			}
		}
		if first {
			break
		}
		delete(m, oldestKey)
	}
}

func (rt *GatewayRuntime) validUICookie(raw string) bool {
	if raw == "" {
		return false
	}
	h := sha256.Sum256([]byte(raw))
	now := time.Now().UTC()
	rt.uiMu.Lock()
	defer rt.uiMu.Unlock()
	exp, ok := rt.uiCookies[h]
	if !ok {
		return false
	}
	if now.After(exp) {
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

func setUISecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
}

func (rt *GatewayRuntime) handleGatewayUI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	setUISecurityHeaders(w)

	// One-time query handoff from `agentmesh-node ui`: atomically consume
	// ?op_token=, mint a separate HttpOnly SameSite=Strict cookie, and redirect
	// via 303 See Other so the consumed handoff code leaves the address bar.
	if tok := r.URL.Query().Get("op_token"); tok != "" {
		cookieTok, _, ok := rt.exchangeUIHandoff(tok)
		if !ok {
			gatewayAuthRejectionsTotal.WithLabelValues("ui", "invalid_handoff").Inc()
			logger.Warnw("Gateway UI Rejected Invalid or Replayed Handoff Token")
			http.Error(w, "Unauthorized: UI handoff token is invalid, expired, or already used. Re-run 'agentmesh-node ui'.", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     uiSessionCookieName,
			Value:    cookieTok,
			Path:     "/ui",
			MaxAge:   int(uiSessionTTL.Seconds()),
			HttpOnly: true,
			Secure:   r.TLS != nil,
			SameSite: http.SameSiteStrictMode,
		})
		http.Redirect(w, r, "/ui", http.StatusSeeOther)
		return
	}
	if !rt.hasValidUIAuth(r) {
		gatewayAuthRejectionsTotal.WithLabelValues("ui", "missing_cookie").Inc()
		http.Error(w, "Operator authentication required. Launch the dashboard with: agentmesh-node ui", http.StatusUnauthorized)
		return
	}

	nonce := randomHex(16)
	html := bytes.ReplaceAll(gatewayUIHTML, []byte("__NONCE__"), []byte(nonce))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy",
		"default-src 'self'; style-src 'nonce-"+nonce+"'; script-src 'nonce-"+nonce+"'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	_, _ = w.Write(html)
}

func (rt *GatewayRuntime) hasValidUIAuth(r *http.Request) bool {
	c, err := r.Cookie(uiSessionCookieName)
	return err == nil && rt.validUICookie(c.Value)
}

func (rt *GatewayRuntime) withUIAuth(mutating bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setUISecurityHeaders(w)
		if !rt.hasValidUIAuth(r) {
			gatewayAuthRejectionsTotal.WithLabelValues("ui", "unauthenticated_api").Inc()
			logger.Warnw("Gateway UI API Rejected Unauthenticated Request", "path", r.URL.Path)
			http.Error(w, "Unauthorized: run 'agentmesh-node ui' to open an operator session", http.StatusUnauthorized)
			return
		}
		if mutating {
			if !isSameOriginLoopback(r) {
				gatewayAuthRejectionsTotal.WithLabelValues("ui", "csrf_rejected").Inc()
				logger.Warnw("Gateway UI API Rejected Cross-Origin Mutation",
					"path", r.URL.Path,
					"origin", r.Header.Get("Origin"),
					"sec_fetch_site", r.Header.Get("Sec-Fetch-Site"),
				)
				http.Error(w, "Forbidden: cross-origin mutation rejected", http.StatusForbidden)
				return
			}
		}
		next(w, r)
	}
}

func isSameOriginLoopback(r *http.Request) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	wantScheme := "http"
	if r.TLS != nil {
		wantScheme = "https"
	}
	if !strings.EqualFold(u.Scheme, wantScheme) {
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
	if zone != "" {
		zone = api.NormalizeTrustZone(zone)
	}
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
	zone := strings.TrimSpace(q.Get("zone"))
	if zone != "" {
		zone = api.NormalizeTrustZone(zone)
	}
	now := time.Now().UTC()
	return rt.ledger.QueryStats(r.Context(), usage.QueryFilter{
		Start:     now.Add(-window),
		End:       now,
		TrustZone: zone,
		SessionID: strings.TrimSpace(q.Get("session")),
		GroupBy:   strings.TrimSpace(q.Get("group_by")),
	})
}
