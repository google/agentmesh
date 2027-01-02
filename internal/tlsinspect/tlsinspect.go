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

// Package tlsinspect parses and verifies TLS ClientHello records on named TCP
// tunnels without terminating TLS. It delegates ClientHello parsing to Go's
// standard crypto/tls package to extract the SNI server_name extension and
// detect Encrypted Client Hello (ECH), including multi-record fragmented
// post-quantum ClientHello messages.
package tlsinspect

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"time"

	"github.com/google/agentmesh/api"
)

const (
	// RecordTypeHandshake is the TLS record content type for Handshake (22).
	RecordTypeHandshake = 0x16
	// HandshakeTypeClientHello is the TLS handshake message type for ClientHello (1).
	HandshakeTypeClientHello = 0x01
	// ExtServerName is the TLS extension type for SNI server_name (0).
	ExtServerName = 0x0000
	// ExtEncryptedClientHello is the TLS extension type for Encrypted Client Hello (0xfe0d).
	ExtEncryptedClientHello = 0xfe0d
	// MaxRecordBytes is the maximum RFC 8446 TLS record payload length (16 KiB).
	MaxRecordBytes = 16384
	// maxClientHelloBytes bounds the maximum ClientHello handshake payload
	// (including its 4-byte handshake header) buffered across TLS records
	// (supports fragmented post-quantum key shares while preventing memory exhaustion).
	maxClientHelloBytes = 64 * 1024
	// maxClientHelloWireBytes bounds total wire bytes including 5-byte TLS
	// record headers across fragmented records carrying maxClientHelloBytes.
	maxClientHelloWireBytes = maxClientHelloBytes + 5*(maxClientHelloBytes/MaxRecordBytes+2)
)

var (
	errInspectDone = errors.New("tlsinspect: client hello inspected")
	errReadOnly    = errors.New("tlsinspect: read-only connection")
)

// ClientHello holds the parsed metadata and raw wire bytes of a TLS
// ClientHello read from a stream.
type ClientHello struct {
	// RawRecord contains the exact raw TLS record bytes read from the stream,
	// suitable for replaying verbatim to the upstream server after inspection.
	RawRecord []byte
	// ServerName is the raw host_name extracted from the SNI extension, if present.
	ServerName string
	// HasECH reports whether the ClientHello includes the Encrypted Client Hello extension.
	HasECH bool
}

// readOnlyConn adapts an io.Reader into a net.Conn for crypto/tls.Server
// inspection, rejecting any server-side writes so no ServerHello or alert is
// ever emitted to the peer.
type readOnlyConn struct {
	r io.Reader
}

func (c readOnlyConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c readOnlyConn) Write([]byte) (int, error)        { return 0, errReadOnly }
func (c readOnlyConn) Close() error                     { return nil }
func (c readOnlyConn) LocalAddr() net.Addr              { return dummyAddr{} }
func (c readOnlyConn) RemoteAddr() net.Addr             { return dummyAddr{} }
func (c readOnlyConn) SetDeadline(time.Time) error      { return nil }
func (c readOnlyConn) SetReadDeadline(time.Time) error  { return nil }
func (c readOnlyConn) SetWriteDeadline(time.Time) error { return nil }

type dummyAddr struct{}

func (dummyAddr) Network() string { return "tcp" }
func (dummyAddr) String() string  { return "0.0.0.0:0" }

// ReadClientHello reads one or more TLS Handshake records forming a single
// ClientHello message from r and parses it via Go's crypto/tls without
// terminating TLS. It validates every TLS record header, enforces exact
// handshake-message boundaries (rejecting trailing handshake bytes, interleaved
// alerts, or invalid record versions across fragments), and stops at the exact
// end of the ClientHello so pipelined post-ClientHello bytes remain unread on r.
// Even when handshake parsing fails after bytes have been read, RawRecord is
// populated on the returned struct if non-nil.
func ReadClientHello(r io.Reader) (*ClientHello, error) {
	var (
		rawBuf       bytes.Buffer
		payloadBuf   bytes.Buffer
		expectedLen  int
		haveHSHeader bool
	)

	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if rawBuf.Len() == 0 {
				return nil, fmt.Errorf("failed to read TLS record header: %w", err)
			}
			return &ClientHello{RawRecord: slices.Clone(rawBuf.Bytes())}, fmt.Errorf("failed to parse TLS ClientHello: %w", err)
		}
		if hdr[0] != RecordTypeHandshake {
			if rawBuf.Len() == 0 {
				return nil, fmt.Errorf("expected TLS Handshake record (0x16), got 0x%02x", hdr[0])
			}
			rawBuf.Write(hdr[:])
			return &ClientHello{RawRecord: slices.Clone(rawBuf.Bytes())}, fmt.Errorf("expected TLS Handshake record (0x16), got 0x%02x", hdr[0])
		}
		if hdr[1] != 0x03 || hdr[2] < 0x01 || hdr[2] > 0x04 {
			if rawBuf.Len() == 0 {
				return nil, fmt.Errorf("invalid TLS record version 0x%02x%02x", hdr[1], hdr[2])
			}
			rawBuf.Write(hdr[:])
			return &ClientHello{RawRecord: slices.Clone(rawBuf.Bytes())}, fmt.Errorf("invalid TLS record version 0x%02x%02x", hdr[1], hdr[2])
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen <= 0 || recLen > MaxRecordBytes {
			if rawBuf.Len() == 0 {
				return nil, fmt.Errorf("invalid TLS record length %d", recLen)
			}
			rawBuf.Write(hdr[:])
			return &ClientHello{RawRecord: slices.Clone(rawBuf.Bytes())}, fmt.Errorf("invalid TLS record length %d", recLen)
		}
		if payloadBuf.Len()+recLen > maxClientHelloBytes || rawBuf.Len()+5+recLen > maxClientHelloWireBytes {
			return &ClientHello{RawRecord: slices.Clone(rawBuf.Bytes())}, fmt.Errorf("TLS ClientHello exceeds maximum size %d", maxClientHelloBytes)
		}

		rawBuf.Write(hdr[:])
		recPayload := make([]byte, recLen)
		n, err := io.ReadFull(r, recPayload)
		if n > 0 {
			rawBuf.Write(recPayload[:n])
			payloadBuf.Write(recPayload[:n])
		}
		if err != nil {
			return &ClientHello{RawRecord: slices.Clone(rawBuf.Bytes())}, fmt.Errorf("failed to parse TLS ClientHello: %w", err)
		}

		if !haveHSHeader && payloadBuf.Len() >= 4 {
			p := payloadBuf.Bytes()
			if p[0] != HandshakeTypeClientHello {
				return &ClientHello{RawRecord: slices.Clone(rawBuf.Bytes())}, fmt.Errorf("expected TLS ClientHello (0x01), got 0x%02x", p[0])
			}
			hsLen := int(p[1])<<16 | int(p[2])<<8 | int(p[3])
			expectedLen = 4 + hsLen
			if expectedLen > maxClientHelloBytes {
				return &ClientHello{RawRecord: slices.Clone(rawBuf.Bytes())}, fmt.Errorf("TLS ClientHello exceeds maximum size %d", maxClientHelloBytes)
			}
			haveHSHeader = true
		}
		if haveHSHeader && payloadBuf.Len() >= expectedLen {
			break
		}
	}

	raw := slices.Clone(rawBuf.Bytes())
	if payloadBuf.Len() != expectedLen {
		return &ClientHello{RawRecord: raw}, errors.New("TLS ClientHello record contains trailing bytes or multiple handshake messages")
	}

	var (
		sni    string
		hasECH bool
	)
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS10,
		GetEncryptedClientHelloKeys: func(chi *tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
			if chi != nil {
				sni = chi.ServerName
			}
			hasECH = true
			return nil, errInspectDone
		},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = chi.ServerName
			if slices.Contains(chi.Extensions, ExtEncryptedClientHello) {
				hasECH = true
			}
			return nil, errInspectDone
		},
	}

	err := tls.Server(readOnlyConn{r: bytes.NewReader(raw)}, cfg).Handshake()
	if !errors.Is(err, errInspectDone) {
		return &ClientHello{RawRecord: raw}, fmt.Errorf("failed to parse TLS ClientHello: %w", err)
	}
	return &ClientHello{
		RawRecord:  raw,
		ServerName: sni,
		HasECH:     hasECH,
	}, nil
}

// VerifyClientHello reads a TLS ClientHello from r, verifies that it is an
// unencrypted ClientHello whose SNI matches expectedHost and that Encrypted
// Client Hello (ECH, 0xfe0d) is not present, and returns the exact raw record
// bytes so the caller can replay them to the upstream server before splicing.
func VerifyClientHello(r io.Reader, expectedHost string) (rawRecord []byte, normalizedSNI string, err error) {
	ch, err := ReadClientHello(r)
	if ch != nil {
		rawRecord = ch.RawRecord
	}
	if err != nil {
		return rawRecord, "", err
	}
	if ch.HasECH {
		return rawRecord, ch.ServerName, errors.New("TLS ClientHello contains Encrypted Client Hello (ECH), which is forbidden on named TCP tunnels")
	}
	if ch.ServerName == "" {
		return rawRecord, "", errors.New("TLS ClientHello is missing SNI server_name extension")
	}
	normSNI := api.NormalizeMeshHost(ch.ServerName)
	normExpected := api.NormalizeMeshHost(expectedHost)
	if normSNI != normExpected {
		return rawRecord, ch.ServerName, fmt.Errorf("TLS ClientHello SNI %q does not match destination %q", ch.ServerName, expectedHost)
	}
	return rawRecord, normSNI, nil
}

// ParseClientHelloHandshake parses the payload of a TLS Handshake message
// containing a single ClientHello and extracts the SNI host_name and ECH
// presence via Go's crypto/tls.
func ParseClientHelloHandshake(b []byte) (sni string, hasECH bool, err error) {
	if len(b) < 4 {
		return "", false, errors.New("truncated TLS handshake message")
	}
	if len(b) > maxClientHelloBytes {
		return "", false, fmt.Errorf("TLS ClientHello exceeds maximum size %d", maxClientHelloBytes)
	}
	if b[0] != HandshakeTypeClientHello {
		return "", false, fmt.Errorf("expected TLS ClientHello (0x01), got 0x%02x", b[0])
	}
	hsLen := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if len(b)-4 < hsLen {
		return "", false, errors.New("TLS ClientHello record shorter than handshake length")
	}
	if len(b)-4 > hsLen {
		return "", false, errors.New("TLS ClientHello record contains trailing bytes or multiple handshake messages")
	}

	var framed bytes.Buffer
	for rem := b; len(rem) > 0; {
		chunk := min(len(rem), MaxRecordBytes)
		framed.Write([]byte{RecordTypeHandshake, 0x03, 0x01, byte(chunk >> 8), byte(chunk)})
		framed.Write(rem[:chunk])
		rem = rem[chunk:]
	}
	ch, err := ReadClientHello(&framed)
	if err != nil {
		return "", false, err
	}
	return ch.ServerName, ch.HasECH, nil
}
