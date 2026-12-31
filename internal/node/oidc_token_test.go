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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseOIDCTokenResponse(t *testing.T) {
	hugeBody := strings.Repeat("secret-echo-", 1000)
	cases := []struct {
		name          string
		statusCode    int
		status        string
		body          string
		wantJWT       string
		wantRefresh   string
		wantErrSub    string
		wantMaxErrLen int
	}{
		{
			name:        "id_token-only response accepted",
			statusCode:  http.StatusOK,
			status:      "200 OK",
			body:        `{"id_token":"id-only","refresh_token":"rt-1"}`,
			wantJWT:     "id-only",
			wantRefresh: "rt-1",
		},
		{
			name:        "access_token fallback when id_token absent",
			statusCode:  http.StatusOK,
			status:      "200 OK",
			body:        `{"access_token":"at-1","refresh_token":"rt-2"}`,
			wantJWT:     "at-1",
			wantRefresh: "rt-2",
		},
		{
			name:        "id_token preferred over access_token",
			statusCode:  http.StatusOK,
			status:      "200 OK",
			body:        `{"access_token":"at-2","id_token":"id-2","refresh_token":"rt-3"}`,
			wantJWT:     "id-2",
			wantRefresh: "rt-3",
		},
		{
			name:       "empty token payload rejected",
			statusCode: http.StatusOK,
			status:     "200 OK",
			body:       `{}`,
			wantErrSub: "did not contain an access_token or id_token",
		},
		{
			name:          "structured OAuth2 error formatted without raw body",
			statusCode:    http.StatusBadRequest,
			status:        "400 Bad Request",
			body:          `{"error":"invalid_grant","error_description":"refresh token expired"}`,
			wantErrSub:    "invalid_grant - refresh token expired",
			wantMaxErrLen: 128,
		},
		{
			name:          "oversized non-JSON error body truncated",
			statusCode:    http.StatusBadGateway,
			status:        "502 Bad Gateway",
			body:          hugeBody,
			wantErrSub:    "502 Bad Gateway",
			wantMaxErrLen: 340,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotJWT, gotRefresh, err := parseOIDCTokenResponse(tc.statusCode, tc.status, []byte(tc.body))
			if tc.wantErrSub != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("parseOIDCTokenResponse() err = %v, want substring %q", err, tc.wantErrSub)
				}
				if tc.wantMaxErrLen > 0 && len(err.Error()) > tc.wantMaxErrLen {
					t.Fatalf("error too long (%d > %d): %q", len(err.Error()), tc.wantMaxErrLen, err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("parseOIDCTokenResponse() unexpected err = %v", err)
			}
			if gotJWT != tc.wantJWT || gotRefresh != tc.wantRefresh {
				t.Fatalf("parseOIDCTokenResponse() = (%q, %q), want (%q, %q)", gotJWT, gotRefresh, tc.wantJWT, tc.wantRefresh)
			}
		})
	}
}

func TestRefreshJWT(t *testing.T) {
	cases := []struct {
		name           string
		clientSecret   string
		handler        http.HandlerFunc
		wantJWT        string
		wantNewRefresh string
		wantErrSub     string
		wantMaxErrLen  int
	}{
		{
			name:         "non-rotating id_token-only IdP returns empty newRefresh",
			clientSecret: "sec-1",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				if r.FormValue("grant_type") != "refresh_token" || r.FormValue("client_secret") != "sec-1" || r.FormValue("refresh_token") != "rt-orig" {
					http.Error(w, "bad form", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"id_token": "id-fresh",
				})
			},
			wantJWT:        "id-fresh",
			wantNewRefresh: "",
		},
		{
			name: "rotating id_token-only IdP returns rotated refresh token",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"id_token":      "id-rotated",
					"refresh_token": "rt-rotated",
				})
			},
			wantJWT:        "id-rotated",
			wantNewRefresh: "rt-rotated",
		},
		{
			name: "echoed unchanged refresh_token normalized to empty",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"access_token":  "at-2",
					"refresh_token": "rt-orig",
				})
			},
			wantJWT:        "at-2",
			wantNewRefresh: "",
		},
		{
			name: "oversized non-JSON error body is truncated",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(strings.Repeat("X", 8192)))
			},
			wantErrSub:    "500 Internal Server Error",
			wantMaxErrLen: 400,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()

			n := &AgentMeshNode{}
			gotJWT, gotRefresh, err := n.RefreshJWT(context.Background(), srv.URL, "client-1", tc.clientSecret, "rt-orig")
			if tc.wantErrSub != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("RefreshJWT() err = %v, want substring %q", err, tc.wantErrSub)
				}
				if tc.wantMaxErrLen > 0 && len(err.Error()) > tc.wantMaxErrLen {
					t.Fatalf("RefreshJWT() error too long (%d > %d)", len(err.Error()), tc.wantMaxErrLen)
				}
				return
			}
			if err != nil {
				t.Fatalf("RefreshJWT() unexpected err = %v", err)
			}
			if gotJWT != tc.wantJWT || gotRefresh != tc.wantNewRefresh {
				t.Fatalf("RefreshJWT() = (%q, %q), want (%q, %q)", gotJWT, gotRefresh, tc.wantJWT, tc.wantNewRefresh)
			}
		})
	}
}
