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
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

func TestTARNarrowsNeverSelects_OIDCScopes(t *testing.T) {
	policyScopes := []string{
		"https://www.googleapis.com/auth/bigquery.readonly",
		"https://www.googleapis.com/auth/devstorage.read_only",
	}

	got, err := NarrowOIDCScopes(policyScopes, "bigquery.googleapis.com", nil)
	if err != nil {
		t.Fatalf("NarrowOIDCScopes(nil): %v", err)
	}
	if !slices.Equal(got, policyScopes) {
		t.Fatalf("expected %v, got %v", policyScopes, got)
	}

	tar1 := &api.TaskAuthorizationRule{
		Name: "tasks/bq-only",
		Rules: []*api.TaskRule{{
			AllowedServices: []string{"egress://bigquery.googleapis.com"},
			Operation: &api.TaskOperation{
				AllowedPermissions: []string{"https://www.googleapis.com/auth/bigquery.readonly"},
			},
		}},
	}
	got, err = NarrowOIDCScopes(policyScopes, "bigquery.googleapis.com", []*api.TaskAuthorizationRule{tar1})
	if err != nil {
		t.Fatalf("NarrowOIDCScopes(tar1): %v", err)
	}
	if !slices.Equal(got, []string{"https://www.googleapis.com/auth/bigquery.readonly"}) {
		t.Fatalf("expected narrowed scope, got %v", got)
	}

	tarEscalate := &api.TaskAuthorizationRule{
		Name: "tasks/escalate-cloud-platform",
		Rules: []*api.TaskRule{{
			AllowedServices: []string{"egress://bigquery.googleapis.com"},
			Operation: &api.TaskOperation{
				AllowedPermissions: []string{"https://www.googleapis.com/auth/cloud-platform"},
			},
		}},
	}
	if _, err := NarrowOIDCScopes(policyScopes, "bigquery.googleapis.com", []*api.TaskAuthorizationRule{tarEscalate}); err == nil {
		t.Fatal("expected NarrowOIDCScopes to reject TAR requesting scope outside policyScopes")
	}

	tarMixed := &api.TaskAuthorizationRule{
		Name: "tasks/mixed",
		Rules: []*api.TaskRule{{
			AllowedServices: []string{"egress://bigquery.googleapis.com"},
			Operation: &api.TaskOperation{
				AllowedPermissions: []string{
					"https://www.googleapis.com/auth/bigquery.readonly",
					"https://www.googleapis.com/auth/cloud-platform",
				},
			},
		}},
	}
	got, err = NarrowOIDCScopes(policyScopes, "bigquery.googleapis.com", []*api.TaskAuthorizationRule{tarMixed})
	if err != nil {
		t.Fatalf("NarrowOIDCScopes(tarMixed): %v", err)
	}
	if !slices.Equal(got, []string{"https://www.googleapis.com/auth/bigquery.readonly"}) {
		t.Fatalf("expected only policy-allowed scope, got %v", got)
	}

	got, err = NarrowOIDCScopes(nil, "bigquery.googleapis.com", []*api.TaskAuthorizationRule{tar1})
	if err != nil || len(got) != 0 {
		t.Fatalf("expected empty scopes when policyScopes is empty, got %v, err=%v", got, err)
	}

	hop1 := &api.TaskAuthorizationRule{
		Name: "tasks/session-bq-read-sales",
		Rules: []*api.TaskRule{{
			AllowedServices: []string{"egress://bigquery.googleapis.com"},
			Operation: &api.TaskOperation{
				AllowedMethods: []string{"GET", "POST"},
				AllowedPaths:   []string{"/bigquery/v2/projects/my-proj/datasets/sales_2026/*"},
				AllowedPermissions: []string{
					"bigquery.googleapis.com/datasets.get",
					"bigquery.googleapis.com/tables.get",
					"bigquery.googleapis.com/tables.getData",
					"bigquery.googleapis.com/jobs.create",
				},
			},
			AllowedResources: []string{"//bigquery.googleapis.com/projects/my-proj/datasets/sales_2026/*"},
		}},
	}
	hop2 := &api.TaskAuthorizationRule{
		Name: "tasks/subagent-q1-only",
		Rules: []*api.TaskRule{{
			AllowedServices: []string{"egress://bigquery.googleapis.com"},
			Operation: &api.TaskOperation{
				AllowedMethods:     []string{"GET"},
				AllowedPaths:       []string{"/bigquery/v2/projects/my-proj/datasets/sales_2026/tables/q1/*"},
				AllowedPermissions: []string{"bigquery.googleapis.com/tables.getData"},
			},
			AllowedResources: []string{"//bigquery.googleapis.com/projects/my-proj/datasets/sales_2026/tables/q1"},
		}},
	}
	got, err = NarrowOIDCScopes([]string{"https://www.googleapis.com/auth/bigquery.readonly"}, "bigquery.googleapis.com", []*api.TaskAuthorizationRule{hop1, hop2})
	if err != nil || !slices.Equal(got, []string{"https://www.googleapis.com/auth/bigquery.readonly"}) {
		t.Fatalf("expected bigquery.readonly scope preserved, got %v, err=%v", got, err)
	}
	perms, resources, err := IntersectTaskPermissionsAndResources("bigquery.googleapis.com", []*api.TaskAuthorizationRule{hop1, hop2})
	if err != nil {
		t.Fatalf("IntersectTaskPermissionsAndResources: %v", err)
	}
	if !slices.Equal(perms, []string{"bigquery.googleapis.com/tables.getData"}) {
		t.Fatalf("expected intersected perms [bigquery.googleapis.com/tables.getData], got %v", perms)
	}
	if !slices.Equal(resources, []string{"//bigquery.googleapis.com/projects/my-proj/datasets/sales_2026/tables/q1"}) {
		t.Fatalf("expected intersected resources [../tables/q1], got %v", resources)
	}

	emptyTAR := &api.TaskAuthorizationRule{Name: "tasks/empty-fail-closed"}
	if _, err := NarrowOIDCScopes(policyScopes, "bigquery.googleapis.com", []*api.TaskAuthorizationRule{emptyTAR}); err == nil {
		t.Fatal("expected NarrowOIDCScopes to reject TAR with empty rules list")
	}
	if _, err := NarrowOIDCScopes(nil, "bigquery.googleapis.com", []*api.TaskAuthorizationRule{emptyTAR}); err == nil {
		t.Fatal("expected NarrowOIDCScopes(nil scopes) to reject TAR with empty rules list")
	}
	otherSvcTAR := &api.TaskAuthorizationRule{
		Name: "tasks/storage-only",
		Rules: []*api.TaskRule{{
			AllowedServices: []string{"egress://storage.googleapis.com"},
		}},
	}
	if _, err := NarrowOIDCScopes(policyScopes, "bigquery.googleapis.com", []*api.TaskAuthorizationRule{otherSvcTAR}); err == nil {
		t.Fatal("expected NarrowOIDCScopes to reject TAR targeting a different service")
	}
}

func TestTARNarrowsNeverSelects_AWSSessionPolicy(t *testing.T) {
	template := `{
		"Version": "2012-10-17",
		"Statement": [{
			"Effect": "Allow",
			"Action": ["s3:GetObject", "s3:ListBucket"],
			"Resource": ["arn:aws:s3:::acme-analytics/*"]
		}]
	}`

	hop1 := &api.TaskAuthorizationRule{
		Name: "tasks/s3-read",
		Rules: []*api.TaskRule{{
			AllowedServices: []string{"egress://s3.amazonaws.com"},
			Operation: &api.TaskOperation{
				AllowedPermissions: []string{"s3:GetObject", "s3:ListBucket"},
			},
			AllowedResources: []string{"arn:aws:s3:::acme-analytics/2026/*"},
		}},
	}
	hop2 := &api.TaskAuthorizationRule{
		Name: "tasks/s3-q1-only",
		Rules: []*api.TaskRule{{
			AllowedServices: []string{"egress://s3.amazonaws.com"},
			Operation: &api.TaskOperation{
				AllowedPermissions: []string{"s3:GetObject"},
			},
			AllowedResources: []string{"arn:aws:s3:::acme-analytics/2026/q1.parquet"},
		}},
	}
	compiled, err := CompileAWSSessionPolicy(template, "s3.amazonaws.com", []*api.TaskAuthorizationRule{hop1, hop2})
	if err != nil {
		t.Fatalf("CompileAWSSessionPolicy: %v", err)
	}
	if !strings.Contains(compiled, `"s3:GetObject"`) || strings.Contains(compiled, `"s3:ListBucket"`) {
		t.Fatalf("expected only s3:GetObject in compiled policy: %s", compiled)
	}
	if !strings.Contains(compiled, `"arn:aws:s3:::acme-analytics/2026/q1.parquet"`) {
		t.Fatalf("expected narrowed resource in compiled policy: %s", compiled)
	}

	escalateAction := &api.TaskAuthorizationRule{
		Name: "tasks/s3-delete",
		Rules: []*api.TaskRule{{
			AllowedServices: []string{"egress://s3.amazonaws.com"},
			Operation: &api.TaskOperation{
				AllowedPermissions: []string{"s3:DeleteObject"},
			},
		}},
	}
	if _, err := CompileAWSSessionPolicy(template, "s3.amazonaws.com", []*api.TaskAuthorizationRule{escalateAction}); err == nil {
		t.Fatal("expected CompileAWSSessionPolicy to reject Action outside template")
	}

	escalateRes := &api.TaskAuthorizationRule{
		Name: "tasks/s3-other-bucket",
		Rules: []*api.TaskRule{{
			AllowedServices:  []string{"egress://s3.amazonaws.com"},
			AllowedResources: []string{"arn:aws:s3:::payroll-secrets/*"},
		}},
	}
	if _, err := CompileAWSSessionPolicy(template, "s3.amazonaws.com", []*api.TaskAuthorizationRule{escalateRes}); err == nil {
		t.Fatal("expected CompileAWSSessionPolicy to reject Resource outside template")
	}
}

func TestOIDCFederationAndAWSExchangers(t *testing.T) {
	var stsCalls atomic.Int32
	var iamCalls atomic.Int32
	mockSTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, ":generateAccessToken") {
			iamCalls.Add(1)
			if r.Header.Get("Authorization") != "Bearer federated-sts-token" {
				http.Error(w, "unexpected federated token", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accessToken": "impersonated-sa-token",
				"expireTime":  time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
			})
			return
		}
		stsCalls.Add(1)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.FormValue("subject_token") != "cp-minted-es256-jwt" {
			http.Error(w, "unexpected subject_token", http.StatusBadRequest)
			return
		}
		if r.FormValue("audience") != "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/agentmesh/providers/agentmesh-cp" {
			http.Error(w, "unexpected audience", http.StatusBadRequest)
			return
		}
		if r.FormValue("scope") != "https://www.googleapis.com/auth/bigquery.readonly" {
			http.Error(w, "unexpected scope: "+r.FormValue("scope"), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "federated-sts-token",
			"expires_in":   300,
		})
	}))
	defer mockSTS.Close()

	var mintCalls atomic.Int32
	mintFn := func(_ context.Context, destination, audience string) (string, time.Time, error) {
		mintCalls.Add(1)
		return "cp-minted-es256-jwt", time.Now().Add(5 * time.Minute), nil
	}

	ex := NewOIDCFederationExchanger("bigquery.googleapis.com", &api.OIDCFederation{
		TokenEndpoint: mockSTS.URL + "/v1/token",
		Audience:      "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/agentmesh/providers/agentmesh-cp",
		Impersonate:   "bq-reader@my-proj.iam.gserviceaccount.com",
		Scopes: []string{
			"https://www.googleapis.com/auth/bigquery.readonly",
			"https://www.googleapis.com/auth/devstorage.read_only",
		},
	}, mintFn, mockSTS.Client())
	ex.iamCredentialsEndpoint = mockSTS.URL

	tar := &api.TaskAuthorizationRule{
		Name: "tasks/bq-only",
		Rules: []*api.TaskRule{{
			AllowedServices: []string{"egress://bigquery.googleapis.com"},
			Operation: &api.TaskOperation{
				AllowedPermissions: []string{"https://www.googleapis.com/auth/bigquery.readonly"},
			},
		}},
	}
	ctx := WithCallerBiscuit(context.Background(), []byte("caller-biscuit-bytes"))
	tok, exp, err := ex.Exchange(ctx, "alice@example.com", []*api.TaskAuthorizationRule{tar})
	if err != nil {
		t.Fatalf("OIDCFederationExchanger.Exchange: %v", err)
	}
	if tok != "impersonated-sa-token" || exp.IsZero() {
		t.Fatalf("unexpected token=%q exp=%v", tok, exp)
	}
	tok2, _, err := ex.Exchange(ctx, "alice@example.com", []*api.TaskAuthorizationRule{tar})
	if err != nil || tok2 != "impersonated-sa-token" {
		t.Fatalf("cached Exchange failed: %v", err)
	}
	if mintCalls.Load() != 1 || stsCalls.Load() != 1 || iamCalls.Load() != 1 {
		t.Fatalf("expected 1 mint/sts/iam call with cache hit, got mint=%d sts=%d iam=%d", mintCalls.Load(), stsCalls.Load(), iamCalls.Load())
	}

	mockAWS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.FormValue("Action") != "AssumeRoleWithWebIdentity" || r.FormValue("RoleArn") != "arn:aws:iam::123456789012:role/agentmesh-reader" {
			http.Error(w, "invalid AWS request", http.StatusBadRequest)
			return
		}
		if !strings.Contains(r.FormValue("Policy"), `"s3:GetObject"`) {
			http.Error(w, "missing compiled session policy", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIA123</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>aws-downscoped-session-token</SessionToken><Expiration>` + time.Now().Add(15*time.Minute).UTC().Format(time.RFC3339) + `</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`))
	}))
	defer mockAWS.Close()

	awsEx := NewAWSAssumeRoleExchanger("s3.amazonaws.com", &api.AWSAssumeRole{
		RoleArn: "arn:aws:iam::123456789012:role/agentmesh-reader",
	}, mintFn, mockAWS.Client())
	awsEx.stsEndpoint = mockAWS.URL

	awsTAR := &api.TaskAuthorizationRule{
		Name: "tasks/s3-get",
		Rules: []*api.TaskRule{{
			AllowedServices:  []string{"egress://s3.amazonaws.com"},
			Operation:        &api.TaskOperation{AllowedPermissions: []string{"s3:GetObject"}},
			AllowedResources: []string{"arn:aws:s3:::my-bucket/data.csv"},
		}},
	}
	awsTok, _, err := awsEx.Exchange(ctx, "alice@example.com", []*api.TaskAuthorizationRule{awsTAR})
	if err != nil || awsTok != "aws-downscoped-session-token" {
		t.Fatalf("AWSAssumeRoleExchanger.Exchange: tok=%q err=%v", awsTok, err)
	}
}

func TestCompileAWSSessionPolicySingleStatementObject(t *testing.T) {
	singleStmtTemplate := `{
		"Version": "2012-10-17",
		"Statement": {
			"Effect": "Allow",
			"Action": ["s3:GetObject", "s3:PutObject"],
			"Resource": "arn:aws:s3:::corp-bucket/*"
		}
	}`
	tar := &api.TaskAuthorizationRule{
		Name: "read-only-s3",
		Rules: []*api.TaskRule{
			{
				AllowedServices:  []string{"egress://s3.amazonaws.com"},
				AllowedResources: []string{"arn:aws:s3:::corp-bucket/reports/*"},
				Operation: &api.TaskOperation{
					AllowedPermissions: []string{"s3:GetObject"},
				},
			},
		},
	}
	compiled, err := CompileAWSSessionPolicy(singleStmtTemplate, "s3.amazonaws.com", []*api.TaskAuthorizationRule{tar})
	if err != nil {
		t.Fatalf("CompileAWSSessionPolicy with single Statement object failed: %v", err)
	}
	if !strings.Contains(compiled, "s3:GetObject") || strings.Contains(compiled, "s3:PutObject") {
		t.Fatalf("unexpected compiled policy actions: %s", compiled)
	}
	if !strings.Contains(compiled, "arn:aws:s3:::corp-bucket/reports/*") {
		t.Fatalf("unexpected compiled policy resources: %s", compiled)
	}
}

func TestCompileAWSSessionPolicyValidationAndBrokerCacheKey(t *testing.T) {
	badActionTAR := &api.TaskAuthorizationRule{
		Name: "tasks/bad-action",
		Rules: []*api.TaskRule{{
			AllowedServices: []string{"egress://s3.amazonaws.com"},
			Operation:       &api.TaskOperation{AllowedPermissions: []string{"s3:GetObject invalid"}},
		}},
	}
	if _, err := CompileAWSSessionPolicy("", "s3.amazonaws.com", []*api.TaskAuthorizationRule{badActionTAR}); err == nil {
		t.Fatal("expected CompileAWSSessionPolicy to reject invalid AWS action")
	}

	badResTAR := &api.TaskAuthorizationRule{
		Name: "tasks/bad-arn",
		Rules: []*api.TaskRule{{
			AllowedServices:  []string{"egress://s3.amazonaws.com"},
			AllowedResources: []string{"not-an-arn"},
		}},
	}
	if _, err := CompileAWSSessionPolicy("", "s3.amazonaws.com", []*api.TaskAuthorizationRule{badResTAR}); err == nil {
		t.Fatal("expected CompileAWSSessionPolicy to reject non-ARN resource")
	}

	staticEx := NewStaticSecretExchanger(t.TempDir(), "../etc/passwd")
	if _, _, err := staticEx.Exchange(context.Background(), "alice", nil); err == nil {
		t.Fatal("expected StaticSecretExchanger to reject path traversal secret name")
	}

	ctx := WithCallerBiscuit(context.Background(), []byte("same-biscuit"))
	tarA := &api.TaskAuthorizationRule{
		Name: "tasks/same-name",
		Rules: []*api.TaskRule{{
			AllowedServices:  []string{"egress://s3.amazonaws.com"},
			AllowedResources: []string{"arn:aws:s3:::bucket-a/*"},
		}},
	}
	tarB := &api.TaskAuthorizationRule{
		Name: "tasks/same-name",
		Rules: []*api.TaskRule{{
			AllowedServices:  []string{"egress://s3.amazonaws.com"},
			AllowedResources: []string{"arn:aws:s3:::bucket-b/*"},
		}},
	}
	keyA := brokerCacheKey(ctx, "aws", "s3.amazonaws.com", "arn:aws:iam::123456789012:role/r", "alice", nil, []string{"tasks/same-name"}, []*api.TaskAuthorizationRule{tarA})
	keyB := brokerCacheKey(ctx, "aws", "s3.amazonaws.com", "arn:aws:iam::123456789012:role/r", "alice", nil, []string{"tasks/same-name"}, []*api.TaskAuthorizationRule{tarB})
	if keyA == keyB {
		t.Fatalf("expected distinct brokerCacheKey for different TAR rules, both got %q", keyA)
	}
}

func TestCompileAWSSessionPolicyPreservesStatementsAndAvoidsCrossProduct(t *testing.T) {
	template := `{
		"Version": "2012-10-17",
		"Statement": [
			{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::public/*"},
			{"Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::uploads/*", "Condition": {"StringEquals": {"s3:x-amz-server-side-encryption": "aws:kms"}}},
			{"Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::public/secret/*"}
		]
	}`

	type policyDoc struct {
		Version   string           `json:"Version"`
		Statement []map[string]any `json:"Statement"`
	}
	decodeDoc := func(t *testing.T, raw string) policyDoc {
		t.Helper()
		var doc policyDoc
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("json.Unmarshal(%s): %v", raw, err)
		}
		return doc
	}

	t.Run("no TAR preserves all 3 statements including Deny and Condition", func(t *testing.T) {
		compiled, err := CompileAWSSessionPolicy(template, "s3.amazonaws.com", nil)
		if err != nil {
			t.Fatalf("CompileAWSSessionPolicy(no TAR): %v", err)
		}
		doc := decodeDoc(t, compiled)
		if len(doc.Statement) != 3 {
			t.Fatalf("statements len = %d, want 3: %s", len(doc.Statement), compiled)
		}
		if doc.Statement[1]["Condition"] == nil {
			t.Fatalf("Condition dropped from Allow statement: %s", compiled)
		}
		if doc.Statement[2]["Effect"] != "Deny" {
			t.Fatalf("Deny statement dropped or altered: %s", compiled)
		}
	})

	t.Run("TAR for s3:GetObject drops PutObject statement and keeps Deny", func(t *testing.T) {
		tar := &api.TaskAuthorizationRule{
			Name: "read-only",
			Rules: []*api.TaskRule{{
				AllowedServices: []string{"egress://s3.amazonaws.com"},
				Operation:       &api.TaskOperation{AllowedPermissions: []string{"s3:GetObject"}},
			}},
		}
		compiled, err := CompileAWSSessionPolicy(template, "s3.amazonaws.com", []*api.TaskAuthorizationRule{tar})
		if err != nil {
			t.Fatalf("CompileAWSSessionPolicy(GetObject): %v", err)
		}
		doc := decodeDoc(t, compiled)
		if len(doc.Statement) != 2 {
			t.Fatalf("statements len = %d, want 2 (1 Allow + 1 Deny): %s", len(doc.Statement), compiled)
		}
		if strings.Contains(compiled, "s3:PutObject") {
			t.Fatalf("PutObject leaked into compiled policy: %s", compiled)
		}
		if doc.Statement[0]["Effect"] != "Allow" || doc.Statement[1]["Effect"] != "Deny" {
			t.Fatalf("unexpected statement effects: %s", compiled)
		}
	})

	t.Run("TAR for s3:PutObject preserves Condition and Deny", func(t *testing.T) {
		tar := &api.TaskAuthorizationRule{
			Name: "put-only",
			Rules: []*api.TaskRule{{
				AllowedServices: []string{"egress://s3.amazonaws.com"},
				Operation:       &api.TaskOperation{AllowedPermissions: []string{"s3:PutObject"}},
			}},
		}
		compiled, err := CompileAWSSessionPolicy(template, "s3.amazonaws.com", []*api.TaskAuthorizationRule{tar})
		if err != nil {
			t.Fatalf("CompileAWSSessionPolicy(PutObject): %v", err)
		}
		doc := decodeDoc(t, compiled)
		if len(doc.Statement) != 2 {
			t.Fatalf("statements len = %d, want 2: %s", len(doc.Statement), compiled)
		}
		if doc.Statement[0]["Condition"] == nil {
			t.Fatalf("Condition dropped on narrowed PutObject statement: %s", compiled)
		}
		if strings.Contains(compiled, "s3:GetObject") {
			t.Fatalf("GetObject leaked into PutObject policy: %s", compiled)
		}
		if doc.Statement[1]["Effect"] != "Deny" {
			t.Fatalf("Deny dropped: %s", compiled)
		}
	})

	t.Run("2-rule TAR emits separate statements without Action x Resource cross product", func(t *testing.T) {
		tar := &api.TaskAuthorizationRule{
			Name: "two-rules",
			Rules: []*api.TaskRule{
				{
					AllowedServices:  []string{"egress://s3.amazonaws.com"},
					Operation:        &api.TaskOperation{AllowedPermissions: []string{"s3:GetObject"}},
					AllowedResources: []string{"arn:aws:s3:::a/*"},
				},
				{
					AllowedServices:  []string{"egress://s3.amazonaws.com"},
					Operation:        &api.TaskOperation{AllowedPermissions: []string{"s3:PutObject"}},
					AllowedResources: []string{"arn:aws:s3:::b/*"},
				},
			},
		}
		compiled, err := CompileAWSSessionPolicy("", "s3.amazonaws.com", []*api.TaskAuthorizationRule{tar})
		if err != nil {
			t.Fatalf("CompileAWSSessionPolicy(2-rule TAR): %v", err)
		}
		doc := decodeDoc(t, compiled)
		if len(doc.Statement) != 2 {
			t.Fatalf("statements len = %d, want 2 separate statements: %s", len(doc.Statement), compiled)
		}
		for _, st := range doc.Statement {
			acts, _ := parseAWSStringOrSlice(st["Action"])
			ress, _ := parseAWSStringOrSlice(st["Resource"])
			if slices.Contains(acts, "s3:PutObject") && slices.Contains(ress, "arn:aws:s3:::a/*") {
				t.Fatalf("cross-product granted PutObject on a/*: %s", compiled)
			}
			if slices.Contains(acts, "s3:GetObject") && slices.Contains(ress, "arn:aws:s3:::b/*") {
				t.Fatalf("cross-product granted GetObject on b/*: %s", compiled)
			}
		}
	})

	t.Run("rejects NotAction, NotResource, and Deny-only templates", func(t *testing.T) {
		for _, bad := range []string{
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}`,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","NotResource":"arn:aws:s3:::secret/*"}]}`,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*"}]}`,
			`{"Version":"2012-10-17","Statement":[]}`,
		} {
			if _, err := CompileAWSSessionPolicy(bad, "s3.amazonaws.com", nil); err == nil {
				t.Errorf("CompileAWSSessionPolicy(%s) = nil, want fail-closed error", bad)
			}
		}
	})
}

func TestBrokerServiceMatchingParityWithPEP(t *testing.T) {
	const dest = "bigquery.googleapis.com"
	policyScopes := []string{"https://www.googleapis.com/auth/bigquery.readonly"}
	now := time.Now()

	cases := []struct {
		name      string
		pattern   string
		wantAllow bool
	}{
		{"global wildcard", "*", true},
		{"egress type wildcard", "egress://*", true},
		{"suffix wildcard", "egress://*.googleapis.com", true},
		{"prefix wildcard", "egress://bigquery.*", true},
		{"exact match", "egress://bigquery.googleapis.com", true},
		{"non-matching suffix", "egress://*.amazonaws.com", false},
		{"non-matching exact", "egress://storage.googleapis.com", false},
		{"wrong scheme", "mcp://*", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tar := &api.TaskAuthorizationRule{
				Name: "t",
				Rules: []*api.TaskRule{{
					AllowedServices: []string{tc.pattern},
				}},
			}
			pepErr := api.EvaluateTaskRulesForDestination([]*api.TaskAuthorizationRule{tar}, api.ServiceTypeStringEgress, dest, now)
			if (pepErr == nil) != tc.wantAllow {
				t.Fatalf("PEP EvaluateTaskRulesForDestination(%q) err=%v, wantAllow=%v", tc.pattern, pepErr, tc.wantAllow)
			}
			_, oidcErr := NarrowOIDCScopes(policyScopes, dest, []*api.TaskAuthorizationRule{tar})
			if (oidcErr == nil) != tc.wantAllow {
				t.Errorf("NarrowOIDCScopes(%q) err=%v, wantAllow=%v (diverged from PEP)", tc.pattern, oidcErr, tc.wantAllow)
			}
			_, _, intErr := IntersectTaskPermissionsAndResources(dest, []*api.TaskAuthorizationRule{tar})
			if (intErr == nil) != tc.wantAllow {
				t.Errorf("IntersectTaskPermissionsAndResources(%q) err=%v, wantAllow=%v (diverged from PEP)", tc.pattern, intErr, tc.wantAllow)
			}
			_, awsErr := CompileAWSSessionPolicy("", dest, []*api.TaskAuthorizationRule{tar})
			if (awsErr == nil) != tc.wantAllow {
				t.Errorf("CompileAWSSessionPolicy(%q) err=%v, wantAllow=%v (diverged from PEP)", tc.pattern, awsErr, tc.wantAllow)
			}
		})
	}
}

func TestExchangersRefuseRedirectsAndTruncateErrorBodies(t *testing.T) {
	var sinkHits atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sinkHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer sink.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	hugeErrBody := strings.Repeat("E", 64*1024)
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(hugeErrBody))
	}))
	defer errSrv.Close()

	mintFn := func(_ context.Context, _, _ string) (string, time.Time, error) {
		return "secret-border-jwt", time.Now().Add(5 * time.Minute), nil
	}

	// 1. All three exchangers must refuse 307 redirects without contacting the sink.
	oidcRedir := NewOIDCFederationExchanger("bigquery.googleapis.com", &api.OIDCFederation{
		TokenEndpoint: redirector.URL,
		Audience:      "aud",
	}, mintFn, redirector.Client())
	if _, _, err := oidcRedir.Exchange(context.Background(), "alice", nil); err == nil {
		t.Fatal("OIDCFederationExchanger followed 307 redirect, want error")
	}

	awsRedir := NewAWSAssumeRoleExchanger("s3.amazonaws.com", &api.AWSAssumeRole{
		RoleArn: "arn:aws:iam::123456789012:role/r",
	}, mintFn, redirector.Client())
	awsRedir.stsEndpoint = redirector.URL
	if _, _, err := awsRedir.Exchange(context.Background(), "alice", nil); err == nil {
		t.Fatal("AWSAssumeRoleExchanger followed 307 redirect, want error")
	}

	platRedir := NewPlatformIdentityExchanger("bigquery.googleapis.com", &api.PlatformIdentity{}, redirector.Client())
	platRedir.metadataEndpoint = redirector.URL
	if _, _, err := platRedir.Exchange(context.Background(), "alice", nil); err == nil {
		t.Fatal("PlatformIdentityExchanger followed 307 redirect, want error")
	}

	if hits := sinkHits.Load(); hits != 0 {
		t.Fatalf("redirect target received %d request(s), want 0", hits)
	}

	// 2. All three exchangers must truncate oversized upstream error bodies.
	checkTruncated := func(t *testing.T, name string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: got nil error, want error", name)
		}
		if !strings.Contains(err.Error(), "... (truncated)") {
			t.Errorf("%s: error missing truncation marker: len=%d", name, len(err.Error()))
		}
		if len(err.Error()) > maxSTSErrorSnippetBytes+256 {
			t.Errorf("%s: error length %d exceeds bounded cap", name, len(err.Error()))
		}
	}

	oidcErr := NewOIDCFederationExchanger("bigquery.googleapis.com", &api.OIDCFederation{
		TokenEndpoint: errSrv.URL,
		Audience:      "aud",
	}, mintFn, errSrv.Client())
	_, _, err := oidcErr.Exchange(context.Background(), "alice", nil)
	checkTruncated(t, "OIDC", err)

	awsErr := NewAWSAssumeRoleExchanger("s3.amazonaws.com", &api.AWSAssumeRole{
		RoleArn: "arn:aws:iam::123456789012:role/r",
	}, mintFn, errSrv.Client())
	awsErr.stsEndpoint = errSrv.URL
	_, _, err = awsErr.Exchange(context.Background(), "alice", nil)
	checkTruncated(t, "AWS", err)

	platErr := NewPlatformIdentityExchanger("bigquery.googleapis.com", &api.PlatformIdentity{}, errSrv.Client())
	platErr.metadataEndpoint = errSrv.URL
	_, _, err = platErr.Exchange(context.Background(), "alice", nil)
	checkTruncated(t, "Platform", err)
}

func TestIntersectTaskClauses_BlowupCapAndUnconstrainedRuleNarrowing(t *testing.T) {
	// 1. Identical 16 rules across 4 blocks must deduplicate cleanly to 16 clauses.
	var distinctBlowup []*api.TaskAuthorizationRule
	for b := range 4 {
		var rules []*api.TaskRule
		for i := range 16 {
			rules = append(rules, &api.TaskRule{
				AllowedServices:  []string{"egress://s3.amazonaws.com"},
				AllowedResources: []string{fmt.Sprintf("arn:aws:s3:::p%d-*", i)},
				Operation: &api.TaskOperation{
					AllowedPermissions: []string{"s3:*"},
				},
			})
		}
		distinctBlowup = append(distinctBlowup, &api.TaskAuthorizationRule{
			Name:  fmt.Sprintf("dedup-%d", b),
			Rules: rules,
		})
	}
	clauses, narrowed, err := intersectTaskClauses("s3.amazonaws.com", distinctBlowup)
	if err != nil {
		t.Fatalf("deduplicated 4x16 blocks unexpected error: %v", err)
	}
	if !narrowed || len(clauses) != 16 {
		t.Fatalf("deduplicated 4x16 blocks = (%d clauses, narrowed=%v), want (16, true)", len(clauses), narrowed)
	}
	// Truly distinct 16x16=256 clauses across 2 blocks must hit maxAWSPolicyClauses (128).
	var blockA, blockB []*api.TaskRule
	for i := range 16 {
		blockA = append(blockA, &api.TaskRule{
			AllowedServices: []string{"egress://s3.amazonaws.com"},
			Operation: &api.TaskOperation{
				AllowedPermissions: []string{fmt.Sprintf("s3:Get%d", i)},
			},
		})
		blockB = append(blockB, &api.TaskRule{
			AllowedServices:  []string{"egress://s3.amazonaws.com"},
			AllowedResources: []string{fmt.Sprintf("arn:aws:s3:::bucket-%d/*", i)},
		})
	}
	if _, _, err := intersectTaskClauses("s3.amazonaws.com", []*api.TaskAuthorizationRule{
		{Name: "a", Rules: blockA},
		{Name: "b", Rules: blockB},
	}); err == nil || !strings.Contains(err.Error(), "exceeds maximum AWS policy clauses") {
		t.Fatalf("16x16 cross-product = %v, want exceeds maximum AWS policy clauses error", err)
	}

	// 2. A second rule without cloud permissions must NOT erase narrowing from other rules.
	singleTAR := []*api.TaskAuthorizationRule{{
		Name: "mixed-rules",
		Rules: []*api.TaskRule{
			{
				AllowedServices:  []string{"egress://s3.amazonaws.com"},
				AllowedResources: []string{"arn:aws:s3:::docs/*"},
				Operation: &api.TaskOperation{
					AllowedPermissions: []string{"s3:GetObject"},
				},
			},
			{
				AllowedServices: []string{"egress://s3.amazonaws.com"},
				Operation: &api.TaskOperation{
					AllowedMethods: []string{"GET"},
				},
			},
		},
	}}
	clauses, narrowed, err = intersectTaskClauses("s3.amazonaws.com", singleTAR)
	if err != nil {
		t.Fatalf("singleTAR mixed rules unexpected error: %v", err)
	}
	if !narrowed || len(clauses) != 1 || len(clauses[0].actions) != 1 || clauses[0].actions[0] != "s3:GetObject" {
		t.Fatalf("singleTAR mixed rules = (%+v, narrowed=%v), want 1 clause narrowed to s3:GetObject", clauses, narrowed)
	}

	// 3. A second TAR block without cloud permissions must preserve narrowing from the first block.
	multiTAR := []*api.TaskAuthorizationRule{
		{
			Name: "narrow",
			Rules: []*api.TaskRule{{
				AllowedServices: []string{"egress://s3.amazonaws.com"},
				Operation: &api.TaskOperation{
					AllowedPermissions: []string{"s3:GetObject"},
				},
			}},
		},
		{
			Name: "http-only",
			Rules: []*api.TaskRule{{
				AllowedServices: []string{"egress://s3.amazonaws.com"},
				Operation: &api.TaskOperation{
					AllowedMethods: []string{"GET"},
				},
			}},
		},
	}
	clauses, narrowed, err = intersectTaskClauses("s3.amazonaws.com", multiTAR)
	if err != nil {
		t.Fatalf("multiTAR unconstrained second block unexpected error: %v", err)
	}
	if !narrowed || len(clauses) != 1 || len(clauses[0].actions) != 1 || clauses[0].actions[0] != "s3:GetObject" {
		t.Fatalf("multiTAR unconstrained second block = (%+v, narrowed=%v), want s3:GetObject narrowing preserved", clauses, narrowed)
	}
}

func TestBrokerExchangerTargetedPurgeAndRevocationCheck(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-" + string(rune('0'+n)),
			"expires_in":   300,
		})
	}))
	defer srv.Close()

	mintFn := func(_ context.Context, _, _ string) (string, time.Time, error) {
		return "border-jwt", time.Now().Add(5 * time.Minute), nil
	}
	ex := NewOIDCFederationExchanger("api.cloud.example", &api.OIDCFederation{
		TokenEndpoint: srv.URL,
		Audience:      "aud-1",
	}, mintFn, srv.Client())

	aliceDigest := sha256.Sum256([]byte("https://idp.example\x00alice"))
	bobDigest := sha256.Sum256([]byte("https://idp.example\x00bob"))

	aliceCtx := WithCallerRevocationTags(WithCallerBiscuit(context.Background(), []byte("alice-biscuit")), CallerRevocationTags{
		SubjectDigests: [][sha256.Size]byte{aliceDigest},
	})
	bobCtx := WithCallerRevocationTags(WithCallerBiscuit(context.Background(), []byte("bob-biscuit")), CallerRevocationTags{
		SubjectDigests: [][sha256.Size]byte{bobDigest},
	})

	tokA1, _, err := ex.Exchange(aliceCtx, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	tokB1, _, err := ex.Exchange(bobCtx, "bob", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ex.Exchange(aliceCtx, "alice", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ex.Exchange(bobCtx, "bob", nil); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 STS calls before purge, got %d", calls.Load())
	}

	purged := ex.PurgeMatching(func(tags CallerRevocationTags) bool {
		return slices.Contains(tags.SubjectDigests, aliceDigest)
	})
	if purged != 1 {
		t.Fatalf("PurgeMatching(alice) = %d, want 1", purged)
	}

	tokB2, _, err := ex.Exchange(bobCtx, "bob", nil)
	if err != nil || tokB2 != tokB1 {
		t.Fatalf("bob cache disturbed: err=%v tok=%q want=%q", err, tokB2, tokB1)
	}
	if calls.Load() != 2 {
		t.Fatalf("bob suffered cache miss after alice purge: calls=%d", calls.Load())
	}
	tokA2, _, err := ex.Exchange(aliceCtx, "alice", nil)
	if err != nil || tokA2 == tokA1 || calls.Load() != 3 {
		t.Fatalf("expected alice cache miss after purge: err=%v tokA2=%q calls=%d", err, tokA2, calls.Load())
	}
}

func TestBrokerExchangerBypassCache(t *testing.T) {
	var oidcCalls atomic.Int32
	oidcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := oidcCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "oidc-tok-" + string(rune('0'+n)),
			"expires_in":   300,
		})
	}))
	defer oidcSrv.Close()

	var awsCalls atomic.Int32
	awsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := awsCalls.Add(1)
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>AKIA` + string(rune('0'+n)) + `</AccessKeyId><SecretAccessKey>sec</SecretAccessKey><SessionToken>sess-` + string(rune('0'+n)) + `</SessionToken><Expiration>` + time.Now().Add(15*time.Minute).UTC().Format(time.RFC3339) + `</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`))
	}))
	defer awsSrv.Close()

	mintFn := func(_ context.Context, _, _ string) (string, time.Time, error) {
		return "border.jwt.tok", time.Now().Add(5 * time.Minute), nil
	}

	oidcEx := NewOIDCFederationExchanger("dest.example", &api.OIDCFederation{
		TokenEndpoint: oidcSrv.URL,
		Audience:      "aud",
	}, mintFn, oidcSrv.Client())
	awsEx := NewAWSAssumeRoleExchanger("s3.example", &api.AWSAssumeRole{
		RoleArn: "arn:aws:iam::123456789012:role/test",
	}, mintFn, awsSrv.Client())
	awsEx.stsEndpoint = awsSrv.URL

	baseCtx := WithCallerBiscuit(t.Context(), []byte("caller-biscuit"))
	bypassCtx := WithBypassCache(baseCtx)

	// 1. Bypass call MUST NOT populate cache, so a subsequent normal call still misses.
	if _, _, err := oidcEx.Exchange(bypassCtx, "alice", nil); err != nil {
		t.Fatalf("OIDC bypass exchange 1: %v", err)
	}
	if oidcEx.CacheLen() != 0 {
		t.Fatalf("OIDC cache len after bypass = %d, want 0", oidcEx.CacheLen())
	}
	if _, _, err := oidcEx.Exchange(baseCtx, "alice", nil); err != nil {
		t.Fatalf("OIDC normal exchange: %v", err)
	}
	if oidcCalls.Load() != 2 || oidcEx.CacheLen() != 1 {
		t.Fatalf("OIDC calls=%d cacheLen=%d, want 2/1", oidcCalls.Load(), oidcEx.CacheLen())
	}
	// 2. Subsequent bypass call MUST skip the populated cache entry.
	if _, _, err := oidcEx.Exchange(bypassCtx, "alice", nil); err != nil {
		t.Fatalf("OIDC bypass exchange 2: %v", err)
	}
	if oidcCalls.Load() != 3 {
		t.Fatalf("OIDC bypass hit populated cache (calls=%d, want 3)", oidcCalls.Load())
	}

	// Same guarantees for AWSAssumeRoleExchanger.
	if _, _, err := awsEx.Exchange(bypassCtx, "alice", nil); err != nil {
		t.Fatalf("AWS bypass exchange 1: %v", err)
	}
	if awsEx.CacheLen() != 0 {
		t.Fatalf("AWS cache len after bypass = %d, want 0", awsEx.CacheLen())
	}
	if _, _, err := awsEx.Exchange(baseCtx, "alice", nil); err != nil {
		t.Fatalf("AWS normal exchange: %v", err)
	}
	if awsCalls.Load() != 2 || awsEx.CacheLen() != 1 {
		t.Fatalf("AWS calls=%d cacheLen=%d, want 2/1", awsCalls.Load(), awsEx.CacheLen())
	}
	if _, _, err := awsEx.Exchange(bypassCtx, "alice", nil); err != nil {
		t.Fatalf("AWS bypass exchange 2: %v", err)
	}
	if awsCalls.Load() != 3 {
		t.Fatalf("AWS bypass hit populated cache (calls=%d, want 3)", awsCalls.Load())
	}
}
