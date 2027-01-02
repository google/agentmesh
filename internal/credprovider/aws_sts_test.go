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

package credprovider

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/google/agentmesh/api"
)

func TestBoundedHTTPClient(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		bodySize  int
		limit     int64
		wantBytes int
	}{
		{"below limit", http.StatusOK, 16, 64, 16},
		{"exact limit", http.StatusOK, 64, 64, 64},
		{"truncated above limit", http.StatusOK, 200, 64, 64},
		{"non-200 returns response with bounded body", http.StatusBadGateway, maxSTSErrorSnippetBytes + 200, 128, 128},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write(bytes.Repeat([]byte("a"), tc.bodySize))
			}))
			defer srv.Close()

			bc := &boundedHTTPClient{client: srv.Client(), limit: tc.limit}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			resp, err := bc.Do(req)
			if err != nil {
				t.Fatalf("Do: unexpected err = %v", err)
			}
			if resp.StatusCode != tc.status {
				t.Fatalf("StatusCode = %d, want %d", resp.StatusCode, tc.status)
			}
			got, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if len(got) != tc.wantBytes {
				t.Fatalf("read %d bytes, want %d", len(got), tc.wantBytes)
			}
		})
	}
}

func TestAWSAssumeRolePreservesStructuredSDKErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>InvalidIdentityToken</Code><Message>Incorrect token audience</Message></Error><RequestId>req-1</RequestId></ErrorResponse>`))
	}))
	defer srv.Close()

	ex := NewAWSAssumeRoleExchanger(
		"aws.example",
		&api.AWSAssumeRole{RoleArn: "arn:aws:iam::123456789012:role/test"},
		func(_ context.Context, _, _ string) (string, time.Time, error) {
			return "border-jwt", time.Now().Add(10 * time.Minute), nil
		},
		srv.Client(),
	)
	ex.stsEndpoint = srv.URL

	_, _, err := ex.Exchange(t.Context(), "alice", nil)
	if err == nil {
		t.Fatal("expected error for InvalidIdentityToken XML response")
	}
	var invalidTok *ststypes.InvalidIdentityTokenException
	if !errors.As(err, &invalidTok) {
		t.Fatalf("expected structured *ststypes.InvalidIdentityTokenException in error chain, got %T: %v", err, err)
	}
}

func TestAWSAssumeRoleRejectsWhitespaceSessionToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIA123</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>   ` + "\n\t" + `</SessionToken><Expiration>` + time.Now().Add(15*time.Minute).UTC().Format(time.RFC3339) + `</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`))
	}))
	defer srv.Close()

	ex := NewAWSAssumeRoleExchanger(
		"aws.example",
		&api.AWSAssumeRole{RoleArn: "arn:aws:iam::123456789012:role/test"},
		func(_ context.Context, _, _ string) (string, time.Time, error) {
			return "border-jwt", time.Now().Add(10 * time.Minute), nil
		},
		srv.Client(),
	)
	ex.stsEndpoint = srv.URL

	if _, _, err := ex.Exchange(t.Context(), "alice", nil); err == nil || !strings.Contains(err.Error(), "missing session token") {
		t.Fatalf("Exchange() err = %v, want missing session token error", err)
	}
	if ex.CacheLen() != 0 {
		t.Fatalf("CacheLen() = %d, want 0 after rejected whitespace token", ex.CacheLen())
	}
}
