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
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/google/agentmesh/api"
)

// egressTemplateVars supplies safe, static template substitution values for
// declarative egress transforms and static ingress document templates.
type egressTemplateVars struct {
	IngressURL  string
	PeerID      string
	Destination string
	KeyID       string
	PublicJWK   string
	PublicJWKS  string
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func expandEgressTransformTemplate(tmpl string, vars egressTemplateVars) string {
	out := strings.NewReplacer(
		"{{ingress_url}}", vars.IngressURL,
		"{{peer_id}}", vars.PeerID,
		"{{destination}}", vars.Destination,
		"{{key_id}}", vars.KeyID,
	).Replace(tmpl)
	for strings.Contains(out, "{{uuid}}") {
		out = strings.Replace(out, "{{uuid}}", newUUIDv4(), 1)
	}
	return out
}

func expandEgressDocumentTemplate(tmpl string, vars egressTemplateVars) string {
	return strings.NewReplacer(
		"{{ingress_url}}", vars.IngressURL,
		"{{peer_id}}", vars.PeerID,
		"{{destination}}", vars.Destination,
		"{{key_id}}", vars.KeyID,
		"{{public_jwk}}", vars.PublicJWK,
		"{{public_jwks}}", vars.PublicJWKS,
	).Replace(tmpl)
}

// applyEgressTransforms runs stateless declarative header and JSON body
// mutations on req and body before credential brokering and RFC 9421 signing.
func applyEgressTransforms(req *http.Request, body []byte, transforms []*api.EgressTransform, vars egressTemplateVars) ([]byte, error) {
	if len(transforms) == 0 {
		return body, nil
	}

	var (
		jsonParsed bool
		jsonObj    map[string]any
		jsonDirty  bool
	)
	parseJSONObj := func() map[string]any {
		if jsonParsed {
			return jsonObj
		}
		jsonParsed = true
		if len(body) == 0 {
			return nil
		}
		var obj map[string]any
		if err := json.Unmarshal(body, &obj); err == nil {
			jsonObj = obj
		}
		return jsonObj
	}

	for _, tr := range transforms {
		if tr == nil {
			continue
		}
		if !egressTransformMatches(req, tr.GetMatch(), parseJSONObj) {
			continue
		}
		for k, v := range tr.GetSetHeaders() {
			if isProtectedTransformHeader(k) {
				continue
			}
			req.Header.Set(k, expandEgressTransformTemplate(v, vars))
		}
		for k, v := range tr.GetDefaultHeaders() {
			if isProtectedTransformHeader(k) {
				continue
			}
			if req.Header.Get(k) == "" {
				req.Header.Set(k, expandEgressTransformTemplate(v, vars))
			}
		}
		if len(tr.GetSetJson()) > 0 {
			obj := parseJSONObj()
			if obj == nil {
				continue
			}
			for _, mut := range tr.GetSetJson() {
				changed, err := applyEgressJSONMutation(obj, mut, vars)
				if err != nil {
					return nil, err
				}
				if changed {
					jsonDirty = true
				}
			}
		}
	}

	if jsonDirty {
		encoded, err := json.Marshal(jsonObj)
		if err != nil {
			return nil, fmt.Errorf("marshal transformed JSON body: %w", err)
		}
		return encoded, nil
	}
	return body, nil
}

func isProtectedTransformHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "cookie", "host", "signature", "signature-input", "content-digest",
		"content-length", "transfer-encoding", "connection", "te", "upgrade", "proxy-authorization":
		return true
	}
	return strings.HasPrefix(lower, "x-mesh-") || strings.HasPrefix(lower, "x-forwarded-") || strings.EqualFold(lower, api.HeaderPeerID)
}

func egressTransformMatches(req *http.Request, m *api.EgressTransformMatch, parseJSONObj func() map[string]any) bool {
	if m == nil {
		return true
	}
	if len(m.GetMethods()) > 0 && !slices.Contains(m.GetMethods(), strings.ToUpper(req.Method)) {
		return false
	}
	if pp := m.GetPathPrefix(); pp != "" {
		reqPath := "/"
		if req.URL != nil && req.URL.Path != "" {
			reqPath = req.URL.Path
		}
		if !strings.HasPrefix(reqPath, pp) {
			return false
		}
	}
	if len(m.GetJsonEquals()) > 0 {
		obj := parseJSONObj()
		if obj == nil {
			return false
		}
		for dotPath, want := range m.GetJsonEquals() {
			got, ok := lookupJSONStringPath(obj, strings.Split(dotPath, "."))
			if !ok || got != want {
				return false
			}
		}
	}
	return true
}

func lookupJSONStringPath(obj map[string]any, segs []string) (string, bool) {
	cur := any(obj)
	for _, seg := range segs {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		cur, ok = m[seg]
		if !ok {
			return "", false
		}
	}
	s, ok := cur.(string)
	return s, ok
}

func applyEgressJSONMutation(root map[string]any, mut *api.EgressJSONMutation, vars egressTemplateVars) (bool, error) {
	path := mut.GetPath()
	if len(path) == 0 {
		return false, nil
	}
	cur := root
	for i := 0; i < len(path)-1; i++ {
		seg := path[i]
		next, exists := cur[seg]
		if !exists || next == nil {
			child := make(map[string]any)
			cur[seg] = child
			cur = child
			continue
		}
		child, ok := next.(map[string]any)
		if !ok {
			return false, fmt.Errorf("JSON transform path segment %q is not an object", seg)
		}
		cur = child
	}

	leaf := path[len(path)-1]
	if mut.GetOnlyIfAbsent() {
		if existing, ok := cur[leaf]; ok && existing != nil {
			if s, isStr := existing.(string); !isStr || strings.TrimSpace(s) != "" {
				return false, nil
			}
		}
	}

	expanded := expandEgressTransformTemplate(mut.GetValue(), vars)
	if mut.GetRawJson() {
		var parsed any
		if err := json.Unmarshal([]byte(expanded), &parsed); err != nil {
			return false, fmt.Errorf("JSON transform raw_json at %v: %w", path, err)
		}
		cur[leaf] = parsed
		return true, nil
	}
	cur[leaf] = expanded
	return true, nil
}
