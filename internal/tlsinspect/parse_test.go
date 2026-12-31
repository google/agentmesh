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

package tlsinspect

import (
	"bytes"
	"crypto/fips140"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
)

// captureClientHelloRecord captures a genuine ClientHello TLS record emitted by
// Go's crypto/tls client with the provided config.
func captureClientHelloRecord(t *testing.T, cfg *tls.Config) []byte {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Read the first ClientHello write from net.Pipe, then close so tls.Client exits.
		tmp := make([]byte, 32*1024)
		if n, _ := serverConn.Read(tmp); n > 0 {
			buf.Write(tmp[:n])
		}
		_ = serverConn.Close()
	}()
	_ = tls.Client(clientConn, cfg).Handshake()
	_ = clientConn.Close()
	<-done
	if buf.Len() < 5 {
		t.Fatalf("captured ClientHello too short: %d bytes", buf.Len())
	}
	return buf.Bytes()
}

// fragmentHandshakePayload splits a single TLS handshake message across
// multiple TLS Handshake records of at most chunkSize bytes each.
func fragmentHandshakePayload(payload []byte, chunkSize int) []byte {
	var out bytes.Buffer
	for rem := payload; len(rem) > 0; {
		n := min(len(rem), chunkSize)
		out.Write([]byte{RecordTypeHandshake, 0x03, 0x01, byte(n >> 8), byte(n)})
		out.Write(rem[:n])
		rem = rem[n:]
	}
	return out.Bytes()
}

// injectECHExtension appends a syntactically valid 0xfe0d (ECH) extension to a
// captured ClientHello TLS record without requiring non-FIPS X25519 keygen, so
// ECH detection is tested under both standard and GODEBUG=fips140=only modes.
func injectECHExtension(t *testing.T, rec []byte) []byte {
	t.Helper()
	if len(rec) < 9 {
		t.Fatalf("record too short: %d", len(rec))
	}
	payload := append([]byte(nil), rec[5:]...)
	// Skip handshake header (4), legacy_version (2), random (32).
	off := 4 + 2 + 32
	sidLen := int(payload[off])
	off += 1 + sidLen
	csLen := int(binary.BigEndian.Uint16(payload[off : off+2]))
	off += 2 + csLen
	compLen := int(payload[off])
	off += 1 + compLen
	extLenOff := off
	extLen := int(binary.BigEndian.Uint16(payload[extLenOff : extLenOff+2]))
	// Append a 4-byte ECH extension header + 4-byte payload (type=0xfe0d, len=4).
	echExt := []byte{0xfe, 0x0d, 0x00, 0x04, 0x00, 0x01, 0x02, 0x03}
	payload = append(payload, echExt...)
	binary.BigEndian.PutUint16(payload[extLenOff:extLenOff+2], uint16(extLen+len(echExt)))
	hsLen := len(payload) - 4
	payload[1] = byte(hsLen >> 16)
	payload[2] = byte(hsLen >> 8)
	payload[3] = byte(hsLen)
	out := make([]byte, 5+len(payload))
	copy(out[:3], rec[:3])
	binary.BigEndian.PutUint16(out[3:5], uint16(len(payload)))
	copy(out[5:], payload)
	return out
}

func TestReadClientHello(t *testing.T) {
	normalRec := captureClientHelloRecord(t, &tls.Config{
		ServerName:         "api.example.com",
		InsecureSkipVerify: true,
	})
	normalPayload := normalRec[5:]
	fragmentedRec := fragmentHandshakePayload(normalPayload, 64)

	// Record containing trailing handshake bytes after the ClientHello body.
	trailingPayload := append(append([]byte(nil), normalPayload...), 0x0b, 0x00, 0x00, 0x00)
	trailingRec := make([]byte, 5+len(trailingPayload))
	copy(trailingRec[:3], normalRec[:3])
	binary.BigEndian.PutUint16(trailingRec[3:5], uint16(len(trailingPayload)))
	copy(trailingRec[5:], trailingPayload)

	// Fragmented ClientHello with an interleaved TLS Alert record (0x15).
	var interleavedAlert bytes.Buffer
	splitAt := len(normalPayload) / 2
	interleavedAlert.Write([]byte{RecordTypeHandshake, 0x03, 0x01, byte(splitAt >> 8), byte(splitAt)})
	interleavedAlert.Write(normalPayload[:splitAt])
	interleavedAlert.Write([]byte{0x15, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00})
	rem := normalPayload[splitAt:]
	interleavedAlert.Write([]byte{RecordTypeHandshake, 0x03, 0x01, byte(len(rem) >> 8), byte(len(rem))})
	interleavedAlert.Write(rem)

	// Fragmented ClientHello with invalid TLS record version 0x0300 on fragment 2.
	var badFragVer bytes.Buffer
	badFragVer.Write([]byte{RecordTypeHandshake, 0x03, 0x01, byte(splitAt >> 8), byte(splitAt)})
	badFragVer.Write(normalPayload[:splitAt])
	badFragVer.Write([]byte{RecordTypeHandshake, 0x03, 0x00, byte(len(rem) >> 8), byte(len(rem))})
	badFragVer.Write(rem)

	var echRec []byte
	echWantSNI := "api.example.com"
	if !fips140.Enabled() {
		echRec = captureClientHelloRecord(t, &tls.Config{
			MinVersion:                     tls.VersionTLS13,
			ServerName:                     "inner.example.com",
			EncryptedClientHelloConfigList: buildECHConfigList(t, "outer.example.com"),
			InsecureSkipVerify:             true,
		})
		echWantSNI = "outer.example.com"
	} else {
		echRec = injectECHExtension(t, normalRec)
	}

	cases := []struct {
		name       string
		input      []byte
		wantSNI    string
		wantECH    bool
		wantErrSub string
	}{
		{
			name:    "single record with SNI",
			input:   normalRec,
			wantSNI: "api.example.com",
		},
		{
			name:    "multi-record fragmented ClientHello",
			input:   fragmentedRec,
			wantSNI: "api.example.com",
		},
		{
			name:    "ECH ClientHello detected",
			input:   echRec,
			wantSNI: echWantSNI,
			wantECH: true,
		},
		{
			name:       "non-handshake record rejected",
			input:      []byte("GET / HTTP/1.1\r\n\r\n"),
			wantErrSub: "expected TLS Handshake record",
		},
		{
			name:       "invalid TLS record version",
			input:      []byte{RecordTypeHandshake, 0x04, 0x00, 0x00, 0x10},
			wantErrSub: "invalid TLS record version",
		},
		{
			name:       "zero record length",
			input:      []byte{RecordTypeHandshake, 0x03, 0x01, 0x00, 0x00},
			wantErrSub: "invalid TLS record length",
		},
		{
			name:       "oversized record length",
			input:      []byte{RecordTypeHandshake, 0x03, 0x01, 0x40, 0x01},
			wantErrSub: "invalid TLS record length",
		},
		{
			name:       "truncated record body",
			input:      normalRec[:20],
			wantErrSub: "failed to parse TLS ClientHello",
		},
		{
			name:       "trailing handshake bytes in record rejected",
			input:      trailingRec,
			wantErrSub: "trailing bytes",
		},
		{
			name:       "interleaved alert between fragments rejected",
			input:      interleavedAlert.Bytes(),
			wantErrSub: "expected TLS Handshake record",
		},
		{
			name:       "invalid record version on fragment 2 rejected",
			input:      badFragVer.Bytes(),
			wantErrSub: "invalid TLS record version",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ch, err := ReadClientHello(bytes.NewReader(tc.input))
			if tc.wantErrSub != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("ReadClientHello() err = %v, want substring %q", err, tc.wantErrSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReadClientHello() unexpected err = %v", err)
			}
			if ch.ServerName != tc.wantSNI {
				t.Errorf("ServerName = %q, want %q", ch.ServerName, tc.wantSNI)
			}
			if ch.HasECH != tc.wantECH {
				t.Errorf("HasECH = %v, want %v", ch.HasECH, tc.wantECH)
			}
			if !bytes.Equal(ch.RawRecord, tc.input) {
				t.Errorf("RawRecord length = %d, want exact replay %d", len(ch.RawRecord), len(tc.input))
			}
		})
	}

	t.Run("pipelined bytes after ClientHello remain unread", func(t *testing.T) {
		pipelined := bytes.Repeat([]byte("early-data-"), 100)
		combined := append(append([]byte(nil), normalRec...), pipelined...)
		rd := bytes.NewReader(combined)
		ch, err := ReadClientHello(rd)
		if err != nil {
			t.Fatalf("ReadClientHello() err = %v", err)
		}
		if !bytes.Equal(ch.RawRecord, normalRec) {
			t.Fatalf("RawRecord len = %d, want exact ClientHello %d (over-read pipelined bytes)", len(ch.RawRecord), len(normalRec))
		}
		rest, err := io.ReadAll(rd)
		if err != nil {
			t.Fatalf("ReadAll remainder: %v", err)
		}
		if !bytes.Equal(rest, pipelined) {
			t.Fatalf("remaining stream len = %d, want %d", len(rest), len(pipelined))
		}
	})
}

func TestParseClientHelloHandshake(t *testing.T) {
	normalRec := captureClientHelloRecord(t, &tls.Config{
		ServerName:         "svc.example.com",
		InsecureSkipVerify: true,
	})
	normalPayload := normalRec[5:]

	var echPayload []byte
	echWantSNI := "svc.example.com"
	if !fips140.Enabled() {
		echRec := captureClientHelloRecord(t, &tls.Config{
			MinVersion:                     tls.VersionTLS13,
			ServerName:                     "inner.example.com",
			EncryptedClientHelloConfigList: buildECHConfigList(t, "outer.example.com"),
			InsecureSkipVerify:             true,
		})
		echPayload = echRec[5:]
		echWantSNI = "outer.example.com"
	} else {
		echPayload = injectECHExtension(t, normalRec)[5:]
	}

	trailingPayload := append(append([]byte(nil), normalPayload...), 0x00)
	nonClientHello := append([]byte{0x02}, normalPayload[1:]...)
	// Valid header claiming more bytes than present.
	shortPayload := make([]byte, len(normalPayload))
	copy(shortPayload, normalPayload)
	binary.BigEndian.PutUint16(shortPayload[2:4], uint16(len(normalPayload)+10))

	cases := []struct {
		name       string
		payload    []byte
		wantSNI    string
		wantECH    bool
		wantErrSub string
	}{
		{"valid SNI", normalPayload, "svc.example.com", false, ""},
		{"valid ECH", echPayload, echWantSNI, true, ""},
		{"truncated header", []byte{0x01, 0x00}, "", false, "truncated"},
		{"non-ClientHello handshake", nonClientHello, "", false, "expected TLS ClientHello"},
		{"shorter than handshake length", shortPayload, "", false, "shorter than handshake length"},
		{"trailing bytes rejected", trailingPayload, "", false, "trailing bytes"},
		{"oversized payload rejected before framing", make([]byte, maxClientHelloBytes+1), "", false, "exceeds maximum size"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sni, hasECH, err := ParseClientHelloHandshake(tc.payload)
			if tc.wantErrSub != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("ParseClientHelloHandshake() err = %v, want substring %q", err, tc.wantErrSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseClientHelloHandshake() unexpected err = %v", err)
			}
			if sni != tc.wantSNI || hasECH != tc.wantECH {
				t.Fatalf("got (sni=%q, ech=%v), want (%q, %v)", sni, hasECH, tc.wantSNI, tc.wantECH)
			}
		})
	}
}

func TestReadOnlyConn(t *testing.T) {
	rc := readOnlyConn{r: strings.NewReader("abc")}
	buf := make([]byte, 3)
	n, err := rc.Read(buf)
	if err != nil || n != 3 || string(buf) != "abc" {
		t.Fatalf("Read = (%d, %q, %v), want (3, abc, nil)", n, string(buf), err)
	}
	if _, err := rc.Write([]byte("x")); err != errReadOnly {
		t.Fatalf("Write err = %v, want %v", err, errReadOnly)
	}
	if rc.LocalAddr().Network() != "tcp" || rc.RemoteAddr().String() == "" {
		t.Fatalf("unexpected dummy addr: local=%v remote=%v", rc.LocalAddr(), rc.RemoteAddr())
	}
	if err := rc.Close(); err != nil {
		t.Fatalf("Close err = %v", err)
	}
	var unused io.Reader = rc
	_ = unused
}
