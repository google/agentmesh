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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/google/agentmesh/api"
	"github.com/google/uuid"
)

// errEgressTransformBadRequest marks caller payload defects (malformed JSON,
// duplicate keys, batch arrays, scalar where object expected) so the PEP
// returns 400 Bad Request rather than 502 proxy_configuration_error.
var errEgressTransformBadRequest = errors.New("invalid JSON request body for egress transform")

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

func newUUIDv4() (string, error) {
	u, err := uuid.NewRandom()
	if err != nil {
		return "", fmt.Errorf("generate UUIDv4: %w", err)
	}
	return u.String(), nil
}

func expandEgressTransformTemplate(tmpl string, vars egressTemplateVars) (string, error) {
	if strings.Contains(tmpl, "{{ingress_url}}") && vars.IngressURL == "" {
		return "", errors.New("egress transform template references {{ingress_url}}, but no router ingress_url is active")
	}
	out := strings.NewReplacer(
		"{{ingress_url}}", vars.IngressURL,
		"{{peer_id}}", vars.PeerID,
		"{{destination}}", vars.Destination,
		"{{key_id}}", vars.KeyID,
	).Replace(tmpl)
	for strings.Contains(out, "{{uuid}}") {
		u, err := newUUIDv4()
		if err != nil {
			return "", err
		}
		out = strings.Replace(out, "{{uuid}}", u, 1)
	}
	return out, nil
}

func jsonEscapeStringContent(s string) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return "", err
	}
	encoded := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(encoded) < 2 || encoded[0] != '"' || encoded[len(encoded)-1] != '"' {
		return "", errors.New("unexpected JSON string encoding")
	}
	return string(encoded[1 : len(encoded)-1]), nil
}

func expandEgressDocumentTemplate(tmpl, contentType string, vars egressTemplateVars) (string, error) {
	if strings.Contains(tmpl, "{{ingress_url}}") && vars.IngressURL == "" {
		return "", errors.New("ingress document template references {{ingress_url}}, but no router ingress_url is active")
	}
	ingressURL := vars.IngressURL
	peerID := vars.PeerID
	dest := vars.Destination
	keyID := vars.KeyID

	normCT := strings.ToLower(strings.TrimSpace(contentType))
	if normCT == "application/json" || strings.HasSuffix(normCT, "+json") {
		var err error
		if ingressURL, err = jsonEscapeStringContent(ingressURL); err != nil {
			return "", err
		}
		if peerID, err = jsonEscapeStringContent(peerID); err != nil {
			return "", err
		}
		if dest, err = jsonEscapeStringContent(dest); err != nil {
			return "", err
		}
		if keyID, err = jsonEscapeStringContent(keyID); err != nil {
			return "", err
		}
	}
	pubJWKS := vars.PublicJWKS
	if pubJWKS == "" {
		pubJWKS = "[]"
	}
	return strings.NewReplacer(
		"{{ingress_url}}", ingressURL,
		"{{peer_id}}", peerID,
		"{{destination}}", dest,
		"{{key_id}}", keyID,
		"{{public_jwk}}", vars.PublicJWK,
		"{{public_jwks}}", pubJWKS,
	).Replace(tmpl), nil
}

// decodeStrictJSONObject parses body as a single RFC 8259 JSON object using
// json.Number (preserving 64-bit integer precision), rejecting UTF-8 BOMs,
// non-object payloads (such as JSON-RPC batch arrays), duplicate object keys at
// any nesting level, and trailing data.
func decodeStrictJSONObject(body []byte) (map[string]any, error) {
	if bytes.HasPrefix(body, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, fmt.Errorf("%w: unexpected UTF-8 BOM", errEgressTransformBadRequest)
	}
	obj, err := decodeStrictJSONObjectWithErr(body, errEgressTransformBadRequest)
	if err != nil {
		if errors.Is(err, errEgressTransformBadRequest) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", errEgressTransformBadRequest, err)
	}
	return obj, nil
}

// decodeStrictJSONObjectWithErr decodes a single top-level JSON object while
// rejecting case-folded duplicate keys at every nesting depth (wrapping
// dupKeyErr when non-nil). Structural and syntax errors stay unwrapped so
// callers can distinguish duplicate-key smuggling from non-JSON payloads.
func decodeStrictJSONObjectWithErr(body []byte, dupKeyErr error) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("top-level JSON value must be an object")
	}
	obj, err := decodeStrictJSONMap(dec, 0, dupKeyErr)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing tokens after JSON object")
	}
	return obj, nil
}

const maxStrictJSONDepth = 64

func decodeStrictJSONMap(dec *json.Decoder, depth int, dupKeyErr error) (map[string]any, error) {
	if depth > maxStrictJSONDepth {
		return nil, fmt.Errorf("JSON nesting depth exceeds %d", maxStrictJSONDepth)
	}
	m := make(map[string]any)
	seenFold := make(map[string]string)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("expected string object key")
		}
		foldKey := canonicalCaseFoldKey(key)
		if prev, dup := seenFold[foldKey]; dup {
			if dupKeyErr != nil {
				return nil, fmt.Errorf("%w: duplicate JSON key %q (conflicts with %q)", dupKeyErr, key, prev)
			}
			return nil, fmt.Errorf("duplicate JSON key %q (conflicts with %q)", key, prev)
		}
		seenFold[foldKey] = key
		val, err := decodeStrictJSONValue(dec, depth+1, dupKeyErr)
		if err != nil {
			return nil, err
		}
		m[key] = val
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, errors.New("expected closing '}'")
	}
	return m, nil
}

func decodeStrictJSONValue(dec *json.Decoder, depth int, dupKeyErr error) (any, error) {
	if depth > maxStrictJSONDepth {
		return nil, fmt.Errorf("JSON nesting depth exceeds %d", maxStrictJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); ok {
		switch d {
		case '{':
			return decodeStrictJSONMap(dec, depth, dupKeyErr)
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				elem, err := decodeStrictJSONValue(dec, depth+1, dupKeyErr)
				if err != nil {
					return nil, err
				}
				arr = append(arr, elem)
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if ed, ok := endTok.(json.Delim); !ok || ed != ']' {
				return nil, errors.New("expected closing ']'")
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("unexpected delimiter %q", d)
		}
	}
	return tok, nil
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
		jsonErr    error
		jsonDirty  bool
	)
	parseJSONObj := func() (map[string]any, error) {
		if jsonParsed {
			return jsonObj, jsonErr
		}
		jsonParsed = true
		if len(body) == 0 {
			return nil, nil
		}
		jsonObj, jsonErr = decodeStrictJSONObject(body)
		return jsonObj, jsonErr
	}

	for _, tr := range transforms {
		if tr == nil {
			continue
		}
		if !egressTransformMatchesHTTP(req, tr.GetMatch()) {
			continue
		}
		// Fail closed on malformed/duplicate-key/batch JSON payloads whenever
		// a matching transform inspects json_equals or mutates set_json.
		if len(tr.GetMatch().GetJsonEquals()) > 0 || len(tr.GetSetJson()) > 0 {
			obj, err := parseJSONObj()
			if err != nil {
				return nil, err
			}
			if len(tr.GetMatch().GetJsonEquals()) > 0 {
				if obj == nil || !egressTransformMatchesJSON(obj, tr.GetMatch().GetJsonEquals()) {
					continue
				}
			}
		}

		for k, v := range tr.GetSetHeaders() {
			if isProtectedTransformHeader(k) {
				logger.Warnw("[Egress] Refusing to set protected header in transform", "destination", vars.Destination, "header", k)
				continue
			}
			expanded, err := expandEgressTransformTemplate(v, vars)
			if err != nil {
				return nil, err
			}
			req.Header.Set(k, expanded)
		}
		for k, v := range tr.GetDefaultHeaders() {
			if isProtectedTransformHeader(k) {
				logger.Warnw("[Egress] Refusing to set protected default header in transform", "destination", vars.Destination, "header", k)
				continue
			}
			if isHeaderBlank(req.Header, k) {
				expanded, err := expandEgressTransformTemplate(v, vars)
				if err != nil {
					return nil, err
				}
				req.Header.Set(k, expanded)
			}
		}
		if len(tr.GetSetJson()) > 0 {
			obj, err := parseJSONObj()
			if err != nil {
				return nil, err
			}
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
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(jsonObj); err != nil {
			return nil, fmt.Errorf("marshal transformed JSON body: %w", err)
		}
		return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
	}
	return body, nil
}

func isHeaderBlank(h http.Header, name string) bool {
	vals := h.Values(name)
	if len(vals) == 0 {
		return true
	}
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return false
		}
	}
	return true
}

func isProtectedTransformHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "cookie", "host", "content-digest", "repr-digest",
		"content-length", "content-encoding", "transfer-encoding", "connection",
		"keep-alive", "proxy-connection", "te", "trailer", "upgrade",
		"proxy-authorization", "forwarded":
		return true
	}
	if strings.HasPrefix(lower, "signature") {
		return true
	}
	return strings.HasPrefix(lower, "x-mesh-") || strings.HasPrefix(lower, "x-forwarded-") || strings.EqualFold(lower, api.HeaderPeerID)
}

func egressTransformMatchesHTTP(req *http.Request, m *api.EgressTransformMatch) bool {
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
	return true
}

func egressTransformMatchesJSON(obj map[string]any, jsonEquals map[string]string) bool {
	for dotPath, want := range jsonEquals {
		got, ok := lookupJSONStringPath(obj, strings.Split(dotPath, "."))
		if !ok || got != want {
			return false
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
			return false, fmt.Errorf("%w: path segment %q is not an object", errEgressTransformBadRequest, seg)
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

	expanded, err := expandEgressTransformTemplate(mut.GetValue(), vars)
	if err != nil {
		return false, err
	}
	if mut.GetRawJson() {
		dec := json.NewDecoder(strings.NewReader(expanded))
		dec.UseNumber()
		parsed, err := decodeStrictJSONValue(dec, 0, nil)
		if err != nil {
			return false, fmt.Errorf("JSON transform raw_json at %v: %w", path, err)
		}
		if _, err := dec.Token(); err != io.EOF {
			return false, fmt.Errorf("JSON transform raw_json at %v has trailing tokens", path)
		}
		cur[leaf] = parsed
		return true, nil
	}
	cur[leaf] = expanded
	return true, nil
}
