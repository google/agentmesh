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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// maxJCSDepth bounds JSON nesting depth to prevent stack-exhaustion DoS
	// during RFC 8785 canonicalization of untrusted MCP tool manifests.
	maxJCSDepth = 64
	// maxJCSBytes caps the size of a single JSON payload canonicalized inline.
	maxJCSBytes = 2 << 20 // 2 MiB
)

// CanonicalizeJSON implements RFC 8785 JSON Canonicalization Scheme (JCS):
//   - Strict UTF-8 validation and single top-level JSON value (no trailing tokens).
//   - Duplicate object member names are rejected (fail closed).
//   - Object member names sorted lexicographically by UTF-16 code units (§3.2.3).
//   - Minimal RFC 8785 §3.2.2.2 string escaping.
//   - Exact ECMAScript / IEEE-754 double-precision number formatting (§3.2.2.3).
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("jcs: empty JSON input")
	}
	if len(raw) > maxJCSBytes {
		return nil, fmt.Errorf("jcs: JSON input exceeds max size %d bytes", maxJCSBytes)
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("jcs: input is not valid UTF-8")
	}
	if err := validateRawJSONNoLoneSurrogates(raw); err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := parseJCSValue(dec, 0)
	if err != nil {
		return nil, err
	}
	// Reject any trailing tokens after the single root JSON value.
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("jcs: trailing JSON error: %w", err)
		}
		return nil, fmt.Errorf("jcs: unexpected trailing JSON token %v", extra)
	}

	var out bytes.Buffer
	out.Grow(len(raw))
	if err := writeJCSValue(&out, val); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

type jcsMember struct {
	key   string
	utf16 []uint16
	val   any
}

type jcsObject []jcsMember

func parseJCSValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJCSDepth {
		return nil, fmt.Errorf("jcs: JSON nesting exceeds max depth %d", maxJCSDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("jcs: parse token: %w", err)
	}
	return parseJCSToken(dec, tok, depth)
}

func parseJCSToken(dec *json.Decoder, tok json.Token, depth int) (any, error) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			var members jcsObject
			seen := make(map[string]struct{})
			for dec.More() {
				kTok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("jcs: object key: %w", err)
				}
				key, ok := kTok.(string)
				if !ok {
					return nil, fmt.Errorf("jcs: expected string object key, got %T", kTok)
				}
				if _, dup := seen[key]; dup {
					return nil, fmt.Errorf("jcs: duplicate object key %q", key)
				}
				seen[key] = struct{}{}
				val, err := parseJCSValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				members = append(members, jcsMember{
					key:   key,
					utf16: utf16.Encode([]rune(key)),
					val:   val,
				})
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("jcs: closing object brace: %w", err)
			}
			if endTok != json.Delim('}') {
				return nil, fmt.Errorf("jcs: expected '}', got %v", endTok)
			}
			slices.SortFunc(members, func(a, b jcsMember) int {
				return slices.Compare(a.utf16, b.utf16)
			})
			return members, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				val, err := parseJCSValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("jcs: closing array bracket: %w", err)
			}
			if endTok != json.Delim(']') {
				return nil, fmt.Errorf("jcs: expected ']', got %v", endTok)
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("jcs: unexpected delimiter %q", t)
		}
	case string, bool, nil, json.Number:
		return t, nil
	default:
		return nil, fmt.Errorf("jcs: unexpected token type %T", tok)
	}
}

func writeJCSValue(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		writeJCSString(buf, x)
		return nil
	case json.Number:
		formatted, err := formatJCSNumber(string(x))
		if err != nil {
			return err
		}
		buf.WriteString(formatted)
		return nil
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case jcsObject:
		buf.WriteByte('{')
		for i, m := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, m.key)
			buf.WriteByte(':')
			if err := writeJCSValue(buf, m.val); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return fmt.Errorf("jcs: unsupported value type %T", v)
	}
}

// writeJCSString serializes s per RFC 8785 §3.2.2.2 (minimal escaping, raw UTF-8
// for all non-control code points >= 0x20, lowercase \u00xx for other controls).
func writeJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// formatJCSNumber formats a JSON number literal according to RFC 8785 §3.2.2.3
// (ECMAScript Number::toString over IEEE-754 double-precision float64).
func formatJCSNumber(raw string) (string, error) {
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		// RFC 8785 §3.2.2.3: IEEE-754 subnormal underflow to 0 serializes as "0".
		if errors.Is(err, strconv.ErrRange) && f == 0 {
			return "0", nil
		}
		return "", fmt.Errorf("jcs: invalid IEEE-754 number %q: %w", raw, err)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("jcs: non-finite IEEE-754 number %q", raw)
	}
	if f == 0 {
		return "0", nil
	}
	neg := f < 0
	if neg {
		f = -f
	}
	// Shortest round-trip decimal representation in scientific notation:
	// d(.ddd)?e[+-]dd...
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	eIdx := strings.IndexByte(sci, 'e')
	if eIdx < 0 {
		return "", fmt.Errorf("jcs: unexpected float formatting %q", sci)
	}
	mantissa := sci[:eIdx]
	exp, err := strconv.Atoi(sci[eIdx+1:])
	if err != nil {
		return "", fmt.Errorf("jcs: parse exponent in %q: %w", sci, err)
	}
	digits := strings.Replace(mantissa, ".", "", 1)
	k := len(digits)
	n := exp + 1

	var out strings.Builder
	if neg {
		out.WriteByte('-')
	}
	switch {
	case k <= n && n <= 21:
		out.WriteString(digits)
		for i := 0; i < n-k; i++ {
			out.WriteByte('0')
		}
	case 0 < n && n <= 21:
		out.WriteString(digits[:n])
		out.WriteByte('.')
		out.WriteString(digits[n:])
	case -6 < n && n <= 0:
		out.WriteString("0.")
		for i := 0; i < -n; i++ {
			out.WriteByte('0')
		}
		out.WriteString(digits)
	case k == 1:
		out.WriteString(digits)
		out.WriteByte('e')
		if n-1 >= 0 {
			out.WriteByte('+')
		}
		out.WriteString(strconv.Itoa(n - 1))
	default:
		out.WriteByte(digits[0])
		out.WriteByte('.')
		out.WriteString(digits[1:])
		out.WriteByte('e')
		if n-1 >= 0 {
			out.WriteByte('+')
		}
		out.WriteString(strconv.Itoa(n - 1))
	}
	return out.String(), nil
}

func parseHex4(b []byte) (uint16, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var v uint16
	for i := 0; i < 4; i++ {
		c := b[i]
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			v |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= uint16(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

// validateRawJSONNoLoneSurrogates rejects unpaired UTF-16 high/low surrogate
// escapes (\uD800..\uDFFF) before encoding/json can silently collapse them to
// U+FFFD, preventing RFC 8785 / I-JSON hash collisions and parser differentials.
func validateRawJSONNoLoneSurrogates(raw []byte) error {
	inString := false
	for i := 0; i < len(raw); {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			i++
			continue
		}
		if c == '"' {
			inString = false
			i++
			continue
		}
		if c != '\\' {
			i++
			continue
		}
		if i+1 >= len(raw) {
			return errors.New("jcs: truncated escape sequence")
		}
		if raw[i+1] != 'u' {
			i += 2
			continue
		}
		if i+6 > len(raw) {
			return errors.New("jcs: truncated \\uXXXX escape")
		}
		u1, ok := parseHex4(raw[i+2 : i+6])
		if !ok {
			return errors.New("jcs: invalid hex digits in \\uXXXX escape")
		}
		if u1 >= 0xD800 && u1 <= 0xDBFF {
			if i+12 > len(raw) || raw[i+6] != '\\' || raw[i+7] != 'u' {
				return fmt.Errorf("jcs: unpaired UTF-16 high surrogate \\u%04x", u1)
			}
			u2, ok2 := parseHex4(raw[i+8 : i+12])
			if !ok2 || u2 < 0xDC00 || u2 > 0xDFFF {
				return fmt.Errorf("jcs: invalid UTF-16 surrogate pair \\u%04x\\u%04x", u1, u2)
			}
			i += 12
			continue
		}
		if u1 >= 0xDC00 && u1 <= 0xDFFF {
			return fmt.Errorf("jcs: unpaired UTF-16 low surrogate \\u%04x", u1)
		}
		i += 6
	}
	return nil
}

// ParseExactJSONObject validates raw with RFC 8785 JCS (rejecting duplicate
// keys, lone surrogates, invalid UTF-8, and trailing tokens) and returns its
// top-level object fields with exact case-sensitive keys alongside the
// canonicalized JSON bytes.
func ParseExactJSONObject(raw []byte) (map[string]json.RawMessage, []byte, error) {
	canon, err := CanonicalizeJSON(raw)
	if err != nil {
		return nil, nil, err
	}
	if len(canon) == 0 || canon[0] != '{' {
		return nil, nil, errors.New("jcs: expected JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(canon))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, nil, errors.New("jcs: malformed JSON object")
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return nil, nil, fmt.Errorf("jcs: read object key: %w", err)
		}
		key, ok := kTok.(string)
		if !ok {
			return nil, nil, fmt.Errorf("jcs: expected string key, got %T", kTok)
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, nil, fmt.Errorf("jcs: decode value for %q: %w", key, err)
		}
		fields[key] = val
	}
	return fields, canon, nil
}
