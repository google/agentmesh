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

package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf16"
)

const (
	// JSONRPCCodeToolManifestMismatch is the synchronous JSON-RPC error code
	// returned when an MCP tools/list response mutates a pinned RFC 8785 JCS
	// manifest digest or a tools/call targets an undeclared tool.
	JSONRPCCodeToolManifestMismatch = -32005

	// maxManifestTools bounds the number of tools permitted in a single MCP
	// tools/list payload verified inline.
	maxManifestTools = 1024
)

// ErrToolManifestMismatch indicates an inline MCP tool-manifest integrity failure
// (1-character tool rug pull, paginated nextCursor smuggling, unexpected _meta,
// duplicate/case-colliding keys, or undeclared tools/call).
var ErrToolManifestMismatch = errors.New("mcp tool manifest digest mismatch")

// ValidateMCPToolManifestDigest verifies that digest is either empty (unpinned)
// or a 32-byte SHA-256 digest.
func ValidateMCPToolManifestDigest(digest []byte) error {
	if len(digest) != 0 && len(digest) != sha256.Size {
		return fmt.Errorf("tool_manifest_sha256 must be %d bytes (got %d)", sha256.Size, len(digest))
	}
	return nil
}

type canonicalToolEntry struct {
	name      string
	nameUTF16 []uint16
	canonical []byte
}

// ComputeMCPToolManifestSHA256 computes SHA-256(RFC8785_JCS(sorted_tools)) over
// an MCP tools/list result JSON payload (either {"tools": [...], ...} or a raw
// JSON array of tool objects).
//
// Fail-closed security invariants:
//   - Strict RFC 8785 JCS validation (no duplicate keys, no lone UTF-16
//     surrogates, no trailing tokens, bounded depth).
//   - Rejects paginated responses (any non-empty "nextCursor"), non-"complete"
//     "resultType", invalid "ttlMs"/"cacheScope", arbitrary "_meta" or
//     unknown top-level keys, and case-variant keys ("TOOLS", "NextCursor",
//     "_META", "ResultType", "NAME").
//   - Permits only strictly validated MCP protocol envelope metadata
//     ("resultType":"complete", non-negative integer "ttlMs", enum "cacheScope",
//     and "_meta" containing solely identifier-only "io.modelcontextprotocol/serverInfo")
//     so digests are invariant across MCP protocol versions (2025-11-25 vs
//     2026-07-28) while leaving zero prompt-injection smuggling surface.
//   - Every tool must have an exact non-empty unique "name" string; tools are
//     sorted ascending by UTF-16 code units of "name" per RFC 8785 §3.2.3.
func ComputeMCPToolManifestSHA256(payload []byte) ([sha256.Size]byte, []string, error) {
	var zero [sha256.Size]byte
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return zero, nil, fmt.Errorf("%w: empty tools/list payload", ErrToolManifestMismatch)
	}
	canonWhole, err := CanonicalizeJSON(trimmed)
	if err != nil {
		return zero, nil, fmt.Errorf("%w: %v", ErrToolManifestMismatch, err)
	}

	var rawTools []json.RawMessage
	switch canonWhole[0] {
	case '{':
		fields, _, err := ParseExactJSONObject(canonWhole)
		if err != nil {
			return zero, nil, fmt.Errorf("%w: %v", ErrToolManifestMismatch, err)
		}
		for k, v := range fields {
			switch k {
			case "tools":
				// Handled below.
			case "nextCursor":
				if string(v) == "null" {
					continue
				}
				var cur string
				if err := json.Unmarshal(v, &cur); err != nil || cur != "" {
					return zero, nil, fmt.Errorf("%w: paginated tools/list with nextCursor is forbidden under manifest pinning", ErrToolManifestMismatch)
				}
			case "resultType":
				var rt string
				if err := json.Unmarshal(v, &rt); err != nil || rt != "complete" {
					return zero, nil, fmt.Errorf("%w: tools/list resultType %s must be \"complete\" under manifest pinning", ErrToolManifestMismatch, string(v))
				}
			case "ttlMs":
				var ttl int64
				if err := json.Unmarshal(v, &ttl); err != nil || ttl < 0 {
					return zero, nil, fmt.Errorf("%w: invalid tools/list ttlMs %s", ErrToolManifestMismatch, string(v))
				}
			case "cacheScope":
				var scope string
				if err := json.Unmarshal(v, &scope); err != nil || (scope != "" && scope != "public" && scope != "private") {
					return zero, nil, fmt.Errorf("%w: invalid tools/list cacheScope %s", ErrToolManifestMismatch, string(v))
				}
			case "_meta":
				if err := validateToolsListMeta(v); err != nil {
					return zero, nil, fmt.Errorf("%w: %v", ErrToolManifestMismatch, err)
				}
			default:
				return zero, nil, fmt.Errorf("%w: unexpected top-level key %q in tools/list result", ErrToolManifestMismatch, k)
			}
		}
		toolsRaw, hasTools := fields["tools"]
		if !hasTools || string(toolsRaw) == "null" {
			return zero, nil, fmt.Errorf("%w: tools/list result missing tools array", ErrToolManifestMismatch)
		}
		if err := json.Unmarshal(toolsRaw, &rawTools); err != nil {
			return zero, nil, fmt.Errorf("%w: parse tools array: %v", ErrToolManifestMismatch, err)
		}
	case '[':
		if err := json.Unmarshal(canonWhole, &rawTools); err != nil {
			return zero, nil, fmt.Errorf("%w: parse tools array: %v", ErrToolManifestMismatch, err)
		}
	default:
		return zero, nil, fmt.Errorf("%w: tools/list payload must be JSON object or array", ErrToolManifestMismatch)
	}

	if len(rawTools) > maxManifestTools {
		return zero, nil, fmt.Errorf("%w: tools count %d exceeds max %d", ErrToolManifestMismatch, len(rawTools), maxManifestTools)
	}

	entries := make([]canonicalToolEntry, 0, len(rawTools))
	seen := make(map[string]struct{}, len(rawTools))
	for i, rt := range rawTools {
		toolFields, canonTool, err := ParseExactJSONObject(rt)
		if err != nil {
			return zero, nil, fmt.Errorf("%w: tools[%d]: %v", ErrToolManifestMismatch, i, err)
		}
		for k := range toolFields {
			if k != "name" && strings.EqualFold(k, "name") {
				return zero, nil, fmt.Errorf("%w: tools[%d] contains ambiguous case-variant key %q", ErrToolManifestMismatch, i, k)
			}
		}
		nameRaw, ok := toolFields["name"]
		if !ok {
			return zero, nil, fmt.Errorf("%w: tools[%d] missing exact \"name\" field", ErrToolManifestMismatch, i)
		}
		var name string
		if err := json.Unmarshal(nameRaw, &name); err != nil || strings.TrimSpace(name) == "" {
			return zero, nil, fmt.Errorf("%w: tools[%d] invalid or empty name", ErrToolManifestMismatch, i)
		}
		if _, dup := seen[name]; dup {
			return zero, nil, fmt.Errorf("%w: duplicate tool name %q", ErrToolManifestMismatch, name)
		}
		seen[name] = struct{}{}

		entries = append(entries, canonicalToolEntry{
			name:      name,
			nameUTF16: utf16.Encode([]rune(name)),
			canonical: canonTool,
		})
	}

	slices.SortFunc(entries, func(a, b canonicalToolEntry) int {
		return slices.Compare(a.nameUTF16, b.nameUTF16)
	})

	var buf bytes.Buffer
	buf.WriteByte('[')
	names := make([]string, 0, len(entries))
	for i, e := range entries {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(e.canonical)
		names = append(names, e.name)
	}
	buf.WriteByte(']')

	return sha256.Sum256(buf.Bytes()), names, nil
}

// validateToolsListMeta allows only empty "_meta" (null/{}) or MCP 2026-07-28's
// "io.modelcontextprotocol/serverInfo" carrying strictly identifier-safe name
// and version strings (no spaces, prose, or extra keys), blocking prompt
// injection smuggling through "_meta".
func validateToolsListMeta(raw json.RawMessage) error {
	if string(raw) == "null" || string(raw) == "{}" {
		return nil
	}
	metaFields, _, err := ParseExactJSONObject(raw)
	if err != nil {
		return fmt.Errorf("invalid _meta object: %v", err)
	}
	for k, v := range metaFields {
		if k != "io.modelcontextprotocol/serverInfo" {
			return fmt.Errorf("unexpected _meta key %q forbidden under manifest pinning", k)
		}
		infoFields, _, err := ParseExactJSONObject(v)
		if err != nil {
			return fmt.Errorf("invalid _meta serverInfo: %v", err)
		}
		for ik, iv := range infoFields {
			if ik != "name" && ik != "version" {
				return fmt.Errorf("unexpected serverInfo key %q in _meta", ik)
			}
			var s string
			if err := json.Unmarshal(iv, &s); err != nil || !isSafeProtocolIdent(s) {
				return fmt.Errorf("unsafe serverInfo.%s value in _meta", ik)
			}
		}
	}
	return nil
}

func isSafeProtocolIdent(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == '/' || c == '@' || c == ':' || c == '+'
		if !ok {
			return false
		}
	}
	return true
}

// ComputeMCPToolManifestSHA256FromTools marshals a Go tool slice or
// ListToolsResult value and computes its RFC 8785 JCS SHA-256 manifest digest.
func ComputeMCPToolManifestSHA256FromTools(v any) ([sha256.Size]byte, []string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		var zero [sha256.Size]byte
		return zero, nil, fmt.Errorf("marshal MCP tools for manifest digest: %w", err)
	}
	return ComputeMCPToolManifestSHA256(raw)
}

// ExtractStrictMCPCallToolName validates an MCP tools/call params JSON object
// strictly via RFC 8785 JCS (rejecting duplicate keys, lone surrogates, and
// case-variant keys such as "NAME") and returns the exact "name" string and
// canonicalized params JSON bytes.
func ExtractStrictMCPCallToolName(paramsJSON []byte) (string, []byte, error) {
	fields, canon, err := ParseExactJSONObject(paramsJSON)
	if err != nil {
		return "", nil, fmt.Errorf("invalid tools/call params: %w", err)
	}
	for k := range fields {
		if k != "name" && strings.EqualFold(k, "name") {
			return "", nil, fmt.Errorf("ambiguous case-variant key %q in tools/call params", k)
		}
	}
	nameRaw, ok := fields["name"]
	if !ok {
		return "", nil, errors.New("tools/call requires an exact \"name\" string")
	}
	var name string
	if err := json.Unmarshal(nameRaw, &name); err != nil || name == "" {
		return "", nil, errors.New("tools/call requires a non-empty string \"name\"")
	}
	return name, canon, nil
}

// RejectToolsListCursor rejects any MCP tools/list params carrying a non-empty
// "cursor" (or case-variant) when manifest pinning is active.
func RejectToolsListCursor(paramsJSON []byte) error {
	trimmed := bytes.TrimSpace(paramsJSON)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	fields, _, err := ParseExactJSONObject(trimmed)
	if err != nil {
		return fmt.Errorf("%w: invalid tools/list params: %v", ErrToolManifestMismatch, err)
	}
	for k, v := range fields {
		if strings.EqualFold(k, "cursor") {
			if k != "cursor" {
				return fmt.Errorf("%w: ambiguous case-variant key %q in tools/list params", ErrToolManifestMismatch, k)
			}
			if string(v) == "null" {
				continue
			}
			var cur string
			if err := json.Unmarshal(v, &cur); err != nil || cur != "" {
				return fmt.Errorf("%w: paginated tools/list cursor is forbidden under manifest pinning", ErrToolManifestMismatch)
			}
		}
	}
	return nil
}
