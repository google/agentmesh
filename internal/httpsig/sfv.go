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

package httpsig

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

const (
	sfIntMin = -999999999999999
	sfIntMax = 999999999999999
)

// ValidateSFKey validates k against RFC 8941 §3.1.2 (key = (lcalpha / "*") *(lcalpha / DIGIT / "_" / "-" / "." / "*")).
func ValidateSFKey(k string) error {
	if k == "" {
		return errors.New("structured field key is empty")
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if i == 0 {
			if (c < 'a' || c > 'z') && c != '*' {
				return fmt.Errorf("invalid structured field key %q", k)
			}
			continue
		}
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' && c != '*' {
			return fmt.Errorf("invalid structured field key %q", k)
		}
	}
	return nil
}

// FormatSFString serializes s as an RFC 8941 §4.1.6 String, failing closed if s
// contains bytes outside printable ASCII (0x20..0x7E).
func FormatSFString(s string) (string, error) {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7E {
			return "", fmt.Errorf("structured field string contains non-printable ASCII byte 0x%02x", c)
		}
		if c == '\\' || c == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String(), nil
}

// NormalizeAuthority canonicalizes an HTTP authority for RFC 9421 §2.2.3
// ("@authority"): lowercases the host, handles IPv6 literals, strips the
// scheme's default port (:443 for https, :80 for http) and trailing empty ":",
// and rejects control characters, whitespace, paths, or userinfo.
func NormalizeAuthority(raw, scheme string) (string, error) {
	if raw == "" {
		return "", errors.New("authority is empty")
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c >= 0x7F || c == '/' || c == '?' || c == '#' || c == '@' || c == '\\' {
			return "", fmt.Errorf("invalid character in authority %q", raw)
		}
	}
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	defaultPort := ""
	switch scheme {
	case "https":
		defaultPort = "443"
	case "http":
		defaultPort = "80"
	}

	host := raw
	port := ""
	hasPort := false
	if strings.HasPrefix(raw, "[") {
		closeBracket := strings.IndexByte(raw, ']')
		if closeBracket < 0 {
			return "", fmt.Errorf("unterminated IPv6 literal in authority %q", raw)
		}
		rest := raw[closeBracket+1:]
		if rest != "" {
			if rest[0] != ':' {
				return "", fmt.Errorf("invalid IPv6 authority %q", raw)
			}
			host = raw[1:closeBracket]
			port = rest[1:]
			hasPort = true
		} else {
			host = raw[1:closeBracket]
		}
		if ip := net.ParseIP(host); ip == nil {
			return "", fmt.Errorf("invalid IPv6 address in authority %q", raw)
		}
		host = strings.ToLower(host)
		if hasPort && port != "" {
			if err := validatePortString(port); err != nil {
				return "", fmt.Errorf("invalid port in authority %q: %w", raw, err)
			}
			if port != defaultPort {
				return "[" + host + "]:" + port, nil
			}
		}
		return "[" + host + "]", nil
	}

	if colon := strings.LastIndexByte(raw, ':'); colon >= 0 {
		if strings.IndexByte(raw[:colon], ':') >= 0 {
			return "", fmt.Errorf("unbracketed IPv6 address in authority %q", raw)
		}
		host = raw[:colon]
		port = raw[colon+1:]
		hasPort = true
	}
	if host == "" {
		return "", fmt.Errorf("empty host in authority %q", raw)
	}
	host = strings.ToLower(host)
	if hasPort && port != "" {
		if err := validatePortString(port); err != nil {
			return "", fmt.Errorf("invalid port in authority %q: %w", raw, err)
		}
		if port != defaultPort {
			return host + ":" + port, nil
		}
	}
	return host, nil
}

func validatePortString(port string) error {
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return errors.New("port must be digits")
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("port out of range 1..65535")
	}
	return nil
}

// normalizeHTTPFieldValue applies RFC 9421 §2.1 / RFC 9110 §5.5 canonicalization:
// trims leading/trailing HTTP OWS (SP and HTAB only) and replaces obs-fold
// (CRLF 1*(SP / HTAB)) with a single SP.
func normalizeHTTPFieldValue(v string) string {
	v = strings.Trim(v, " \t")
	if !strings.Contains(v, "\r\n") {
		return v
	}
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); {
		if i+1 < len(v) && v[i] == '\r' && v[i+1] == '\n' {
			j := i + 2
			for j < len(v) && (v[j] == ' ' || v[j] == '\t') {
				j++
			}
			if j > i+2 {
				b.WriteByte(' ')
				i = j
				continue
			}
		}
		b.WriteByte(v[i])
		i++
	}
	return strings.Trim(b.String(), " \t")
}

type sfValueKind int

const (
	sfKindBool sfValueKind = iota
	sfKindInt
	sfKindDecimal
	sfKindString
	sfKindToken
	sfKindByteSeq
)

type sfBareItem struct {
	Kind  sfValueKind
	Bool  bool
	Int   int64
	Str   string
	Bytes []byte
}

func (b sfBareItem) serialize() (string, error) {
	switch b.Kind {
	case sfKindBool:
		if b.Bool {
			return "?1", nil
		}
		return "?0", nil
	case sfKindInt:
		return strconv.FormatInt(b.Int, 10), nil
	case sfKindDecimal, sfKindToken:
		return b.Str, nil
	case sfKindString:
		return FormatSFString(b.Str)
	case sfKindByteSeq:
		return ":" + base64.StdEncoding.EncodeToString(b.Bytes) + ":", nil
	default:
		return "", fmt.Errorf("unsupported sf item kind %d", b.Kind)
	}
}

type sfParam struct {
	Key string
	Val sfBareItem
}

type sfItem struct {
	Bare   sfBareItem
	Params []sfParam
}

func serializeSFParams(params []sfParam) (string, error) {
	if len(params) == 0 {
		return "", nil
	}
	var b strings.Builder
	for _, p := range params {
		if err := ValidateSFKey(p.Key); err != nil {
			return "", err
		}
		b.WriteByte(';')
		b.WriteString(p.Key)
		if p.Val.Kind == sfKindBool && p.Val.Bool {
			continue
		}
		s, err := p.Val.serialize()
		if err != nil {
			return "", err
		}
		b.WriteByte('=')
		b.WriteString(s)
	}
	return b.String(), nil
}

func (it sfItem) serialize() (string, error) {
	s, err := it.Bare.serialize()
	if err != nil {
		return "", err
	}
	ps, err := serializeSFParams(it.Params)
	if err != nil {
		return "", err
	}
	return s + ps, nil
}

type sfDictMember struct {
	Key         string
	IsInnerList bool
	Items       []sfItem
	Item        sfItem
	Params      []sfParam // inner-list parameters when IsInnerList is true
	RawValue    string    // raw member value substring (exact wire bytes for @signature-params)
}

func (m sfDictMember) serializeValue() (string, error) {
	if !m.IsInnerList {
		return m.Item.serialize()
	}
	var b strings.Builder
	b.WriteByte('(')
	for i, it := range m.Items {
		if i > 0 {
			b.WriteByte(' ')
		}
		s, err := it.serialize()
		if err != nil {
			return "", err
		}
		b.WriteString(s)
	}
	b.WriteByte(')')
	ps, err := serializeSFParams(m.Params)
	if err != nil {
		return "", err
	}
	b.WriteString(ps)
	return b.String(), nil
}

type sfParser struct {
	s   string
	pos int
}

func (p *sfParser) skipSP() {
	for p.pos < len(p.s) && p.s[p.pos] == ' ' {
		p.pos++
	}
}

func (p *sfParser) skipOWS() {
	for p.pos < len(p.s) && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t') {
		p.pos++
	}
}

func (p *sfParser) parseKey() (string, error) {
	if p.pos >= len(p.s) {
		return "", errors.New("unexpected end of structured field expecting key")
	}
	start := p.pos
	c := p.s[p.pos]
	if (c < 'a' || c > 'z') && c != '*' {
		return "", fmt.Errorf("invalid structured field key start %q at offset %d", c, p.pos)
	}
	p.pos++
	for p.pos < len(p.s) {
		ch := p.s[p.pos]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.' || ch == '*' {
			p.pos++
			continue
		}
		break
	}
	return p.s[start:p.pos], nil
}

func (p *sfParser) parseString() (string, error) {
	if p.pos >= len(p.s) || p.s[p.pos] != '"' {
		return "", fmt.Errorf("expected '\"' at offset %d", p.pos)
	}
	p.pos++
	var b strings.Builder
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		p.pos++
		if c == '\\' {
			if p.pos >= len(p.s) {
				return "", errors.New("unterminated escape in structured field string")
			}
			next := p.s[p.pos]
			p.pos++
			if next != '"' && next != '\\' {
				return "", fmt.Errorf("invalid escape '\\%c' in structured field string", next)
			}
			b.WriteByte(next)
			continue
		}
		if c == '"' {
			return b.String(), nil
		}
		if c < 0x20 || c > 0x7E {
			return "", fmt.Errorf("invalid byte 0x%02x in structured field string", c)
		}
		b.WriteByte(c)
	}
	return "", errors.New("unterminated structured field string")
}

func isBase64Char(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='
}

func (p *sfParser) parseByteSeq() ([]byte, error) {
	if p.pos >= len(p.s) || p.s[p.pos] != ':' {
		return nil, fmt.Errorf("expected ':' at offset %d", p.pos)
	}
	p.pos++
	start := p.pos
	for p.pos < len(p.s) && p.s[p.pos] != ':' {
		c := p.s[p.pos]
		if !isBase64Char(c) {
			return nil, fmt.Errorf("invalid base64 byte 0x%02x in byte sequence", c)
		}
		p.pos++
	}
	if p.pos >= len(p.s) || p.s[p.pos] != ':' {
		return nil, errors.New("unterminated structured field byte sequence")
	}
	b64 := p.s[start:p.pos]
	p.pos++
	raw, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode structured field byte sequence: %w", err)
	}
	return raw, nil
}

func (p *sfParser) parseNumber() (sfBareItem, error) {
	start := p.pos
	if p.s[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.s) || p.s[p.pos] < '0' || p.s[p.pos] > '9' {
		return sfBareItem{}, fmt.Errorf("invalid number at offset %d", start)
	}
	intDigits := 0
	for p.pos < len(p.s) && p.s[p.pos] >= '0' && p.s[p.pos] <= '9' {
		intDigits++
		p.pos++
	}
	if p.pos < len(p.s) && p.s[p.pos] == '.' {
		if intDigits > 12 {
			return sfBareItem{}, errors.New("structured field decimal integer part exceeds 12 digits")
		}
		p.pos++
		fracDigits := 0
		for p.pos < len(p.s) && p.s[p.pos] >= '0' && p.s[p.pos] <= '9' {
			fracDigits++
			p.pos++
		}
		if fracDigits == 0 || fracDigits > 3 {
			return sfBareItem{}, errors.New("structured field decimal fraction must have 1..3 digits")
		}
		return sfBareItem{Kind: sfKindDecimal, Str: p.s[start:p.pos]}, nil
	}
	if intDigits > 15 {
		return sfBareItem{}, errors.New("structured field integer exceeds 15 digits")
	}
	n, err := strconv.ParseInt(p.s[start:p.pos], 10, 64)
	if err != nil || n < sfIntMin || n > sfIntMax {
		return sfBareItem{}, fmt.Errorf("structured field integer out of range: %q", p.s[start:p.pos])
	}
	return sfBareItem{Kind: sfKindInt, Int: n}, nil
}

func isTokenFirst(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '*'
}

func isTokenChar(c byte) bool {
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~', ':', '/':
		return true
	}
	return false
}

func (p *sfParser) parseToken() (string, error) {
	if p.pos >= len(p.s) || !isTokenFirst(p.s[p.pos]) {
		return "", fmt.Errorf("invalid token at offset %d", p.pos)
	}
	start := p.pos
	p.pos++
	for p.pos < len(p.s) && isTokenChar(p.s[p.pos]) {
		p.pos++
	}
	return p.s[start:p.pos], nil
}

func (p *sfParser) parseBool() (bool, error) {
	if p.pos+1 >= len(p.s) || p.s[p.pos] != '?' {
		return false, fmt.Errorf("invalid boolean at offset %d", p.pos)
	}
	switch p.s[p.pos+1] {
	case '0':
		p.pos += 2
		return false, nil
	case '1':
		p.pos += 2
		return true, nil
	default:
		return false, fmt.Errorf("invalid boolean value %q at offset %d", p.s[p.pos:p.pos+2], p.pos)
	}
}

func (p *sfParser) parseBareItem() (sfBareItem, error) {
	if p.pos >= len(p.s) {
		return sfBareItem{}, errors.New("unexpected end of structured field expecting bare item")
	}
	c := p.s[p.pos]
	switch {
	case c == '"':
		s, err := p.parseString()
		if err != nil {
			return sfBareItem{}, err
		}
		return sfBareItem{Kind: sfKindString, Str: s}, nil
	case c == ':':
		b, err := p.parseByteSeq()
		if err != nil {
			return sfBareItem{}, err
		}
		return sfBareItem{Kind: sfKindByteSeq, Bytes: b}, nil
	case c == '?':
		v, err := p.parseBool()
		if err != nil {
			return sfBareItem{}, err
		}
		return sfBareItem{Kind: sfKindBool, Bool: v}, nil
	case c == '-' || (c >= '0' && c <= '9'):
		return p.parseNumber()
	case isTokenFirst(c):
		tok, err := p.parseToken()
		if err != nil {
			return sfBareItem{}, err
		}
		return sfBareItem{Kind: sfKindToken, Str: tok}, nil
	default:
		return sfBareItem{}, fmt.Errorf("unexpected character %q at offset %d", c, p.pos)
	}
}

// parseParams parses RFC 8941 §4.2.3.2 parameters. Duplicate keys follow
// RFC 8941 last-wins unless rejectDuplicates is true.
func (p *sfParser) parseParams(rejectDuplicates bool) ([]sfParam, error) {
	var params []sfParam
	index := map[string]int{}
	for p.pos < len(p.s) && p.s[p.pos] == ';' {
		p.pos++
		p.skipSP()
		k, err := p.parseKey()
		if err != nil {
			return nil, err
		}
		val := sfBareItem{Kind: sfKindBool, Bool: true}
		if p.pos < len(p.s) && p.s[p.pos] == '=' {
			p.pos++
			val, err = p.parseBareItem()
			if err != nil {
				return nil, err
			}
		}
		if idx, exists := index[k]; exists {
			if rejectDuplicates {
				return nil, fmt.Errorf("duplicate structured field parameter %q", k)
			}
			params[idx].Val = val
		} else {
			index[k] = len(params)
			params = append(params, sfParam{Key: k, Val: val})
		}
	}
	return params, nil
}

func (p *sfParser) parseItem(rejectDuplicateParams bool) (sfItem, error) {
	bare, err := p.parseBareItem()
	if err != nil {
		return sfItem{}, err
	}
	params, err := p.parseParams(rejectDuplicateParams)
	if err != nil {
		return sfItem{}, err
	}
	return sfItem{Bare: bare, Params: params}, nil
}

func (p *sfParser) parseInnerList(rejectDuplicateParams bool) ([]sfItem, []sfParam, error) {
	if p.pos >= len(p.s) || p.s[p.pos] != '(' {
		return nil, nil, fmt.Errorf("expected '(' at offset %d", p.pos)
	}
	p.pos++
	var items []sfItem
	for p.pos < len(p.s) {
		p.skipSP()
		if p.pos < len(p.s) && p.s[p.pos] == ')' {
			p.pos++
			params, err := p.parseParams(rejectDuplicateParams)
			if err != nil {
				return nil, nil, err
			}
			return items, params, nil
		}
		it, err := p.parseItem(rejectDuplicateParams)
		if err != nil {
			return nil, nil, err
		}
		items = append(items, it)
		if p.pos >= len(p.s) {
			return nil, nil, errors.New("unterminated inner list")
		}
		if p.s[p.pos] != ' ' && p.s[p.pos] != ')' {
			return nil, nil, fmt.Errorf("expected space or ')' in inner list at offset %d", p.pos)
		}
	}
	return nil, nil, errors.New("unterminated inner list")
}

// parseSFDictionary parses an RFC 8941 §4.2.2 Dictionary. Duplicate member keys
// follow RFC 8941 last-wins semantics unless rejectDuplicateKeys is true.
func parseSFDictionary(input string, rejectDuplicateKeys, rejectDuplicateParams bool) ([]sfDictMember, error) {
	p := &sfParser{s: input}
	p.skipOWS()
	if p.pos >= len(p.s) {
		return nil, nil
	}
	var members []sfDictMember
	index := map[string]int{}
	for p.pos < len(p.s) {
		k, err := p.parseKey()
		if err != nil {
			return nil, err
		}
		var m sfDictMember
		m.Key = k
		if p.pos < len(p.s) && p.s[p.pos] == '=' {
			p.pos++
			valStart := p.pos
			if p.pos < len(p.s) && p.s[p.pos] == '(' {
				items, params, err := p.parseInnerList(rejectDuplicateParams)
				if err != nil {
					return nil, err
				}
				m.IsInnerList = true
				m.Items = items
				m.Params = params
			} else {
				it, err := p.parseItem(rejectDuplicateParams)
				if err != nil {
					return nil, err
				}
				m.Item = it
			}
			m.RawValue = p.s[valStart:p.pos]
		} else {
			params, err := p.parseParams(rejectDuplicateParams)
			if err != nil {
				return nil, err
			}
			m.Item = sfItem{
				Bare:   sfBareItem{Kind: sfKindBool, Bool: true},
				Params: params,
			}
			raw, err := m.Item.serialize()
			if err != nil {
				return nil, err
			}
			m.RawValue = raw
		}

		if idx, exists := index[k]; exists {
			if rejectDuplicateKeys {
				return nil, fmt.Errorf("duplicate structured field dictionary key %q", k)
			}
			members[idx] = m
		} else {
			index[k] = len(members)
			members = append(members, m)
		}

		p.skipOWS()
		if p.pos >= len(p.s) {
			break
		}
		if p.s[p.pos] != ',' {
			return nil, fmt.Errorf("expected ',' in dictionary at offset %d (got %q)", p.pos, p.s[p.pos])
		}
		p.pos++
		p.skipOWS()
		if p.pos >= len(p.s) {
			return nil, errors.New("trailing ',' in structured field dictionary")
		}
	}
	return members, nil
}
