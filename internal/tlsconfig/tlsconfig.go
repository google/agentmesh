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

// Package tlsconfig provides shared, standard-library-only TLS helpers for
// Agent Mesh servers and clients: fail-fast keypair validation, polling
// certificate hot-reload, and scoped custom-CA trust pools.
package tlsconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/agentmesh/internal/fipsmode"
)

// DefaultReloadInterval is how often CertReloader checks the certificate and
// key files on disk for changes. Polling is used rather than inotify so
// Kubernetes Secret atomic symlink swaps and platform secret mounts reload
// reliably.
const DefaultReloadInterval = 30 * time.Second

// ValidatePair returns an error if exactly one of certPath or keyPath is set.
func ValidatePair(certPath, keyPath string) error {
	if (certPath == "") != (keyPath == "") {
		return errors.New("both TLS certificate and private key paths must be provided together")
	}
	return nil
}

// ValidateCACertURL returns an error when caCertPath is set alongside a
// plaintext http:// URL, since a CA bundle has no effect on plaintext HTTP and
// indicates a misconfiguration.
func ValidateCACertURL(caCertPath, rawURL string) error {
	if caCertPath == "" || rawURL == "" {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	if strings.EqualFold(u.Scheme, "http") {
		return fmt.Errorf("--ca-cert %q cannot be used with plaintext http:// URL %q (use https://, or omit --ca-cert)", caCertPath, rawURL)
	}
	return nil
}

var (
	// ErrNoPEMBlocks reports that input bytes contained no PEM blocks.
	ErrNoPEMBlocks = errors.New("no valid PEM blocks found")
	// ErrMalformedPEMData reports damaged, sandwiched, truncated, or trailing
	// non-whitespace data in a PEM bundle.
	ErrMalformedPEMData = errors.New("malformed or trailing PEM data")
)

// DecodeStrictPEMBlocks decodes every PEM block in raw while failing closed on
// empty inputs, damaged or sandwiched blocks (including damaged BEGIN/END
// headers), or non-whitespace trailing data after the final block. Comments
// before or between blocks (without PEM markers) remain permitted.
func DecodeStrictPEMBlocks(raw []byte) ([]*pem.Block, error) {
	var blocks []*pem.Block
	rest := raw
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		consumed := rest[:len(rest)-len(next)]
		if bytes.Count(consumed, []byte("-----BEGIN ")) > 1 || bytes.Count(consumed, []byte("-----END ")) > 1 {
			return nil, fmt.Errorf("%w: damaged or sandwiched PEM block before block %d (blocks do not decode)", ErrMalformedPEMData, len(blocks))
		}
		blocks = append(blocks, block)
		rest = next
	}
	if len(blocks) == 0 {
		if bytes.Contains(raw, []byte("-----BEGIN ")) || bytes.Contains(raw, []byte("-----END ")) {
			return nil, fmt.Errorf("%w: PEM markers present but blocks do not decode", ErrMalformedPEMData)
		}
		return nil, ErrNoPEMBlocks
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("%w: trailing or undecodable data after %d PEM block(s) (blocks do not decode)", ErrMalformedPEMData, len(blocks))
	}
	return blocks, nil
}

// LoadCACertPool parses one or more PEM-encoded CA certificates from path into
// a fresh x509.CertPool (custom-only, never merged with system roots). It fails
// closed if any PEM block is damaged, non-CERTIFICATE, unparseable, or followed
// by non-whitespace trailing data.
func LoadCACertPool(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate %q: %w", path, err)
	}
	blocks, err := DecodeStrictPEMBlocks(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("CA certificate %q: %w", path, err)
	}
	pool := x509.NewCertPool()
	for i, block := range blocks {
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("CA certificate %q: PEM block %d has type %q, want \"CERTIFICATE\"", path, i, block.Type)
		}
		if len(block.Headers) != 0 {
			return nil, fmt.Errorf("CA certificate %q: PEM block %d has unsupported PEM headers", path, i)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("CA certificate %q: parse PEM block %d: %w", path, i, err)
		}
		pool.AddCert(cert)
	}
	return pool, nil
}

// ClientTLSConfig builds a TLS 1.2+ client config pinned strictly to the CA
// bundle at caCertPath. Returns (nil, nil) when caCertPath is empty.
func ClientTLSConfig(caCertPath string) (*tls.Config, error) {
	if caCertPath == "" {
		return nil, nil
	}
	pool, err := LoadCACertPool(caCertPath)
	if err != nil {
		return nil, err
	}
	return fipsmode.TLSConfig(&tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	})
}

// ReloaderOptions customizes CertReloader behavior and observability hooks.
type ReloaderOptions struct {
	// Interval is how often Start polls disk for updates. Defaults to DefaultReloadInterval.
	Interval time.Duration
	// OnReload is invoked after a new certificate/key pair replaces the active one
	// during Reload or Start (not during initial NewCertReloader).
	OnReload func(leaf *x509.Certificate)
	// OnError is invoked when Reload fails to read or parse updated files;
	// the previously loaded certificate stays active.
	OnError func(err error)
	// OnWarn is invoked on initial load and on reload when the leaf certificate
	// has hygiene issues (missing SANs, expired, or not yet valid).
	OnWarn func(msg string)
}

type certEntry struct {
	cert   tls.Certificate
	leaf   *x509.Certificate
	digest [sha256.Size]byte
}

// CertReloader holds a validated server TLS certificate/key pair loaded from
// disk and supports atomic hot-reload via tls.Config.GetCertificate.
type CertReloader struct {
	certPath string
	keyPath  string
	interval time.Duration
	onReload func(leaf *x509.Certificate)
	onError  func(err error)
	onWarn   func(msg string)

	reloadMu sync.Mutex
	entry    atomic.Pointer[certEntry]
}

// NewCertReloader synchronously reads and validates certPath and keyPath so
// missing files, invalid PEM data, or mismatched keypairs fail fast at startup.
func NewCertReloader(certPath, keyPath string, opts ReloaderOptions) (*CertReloader, error) {
	if err := ValidatePair(certPath, keyPath); err != nil {
		return nil, err
	}
	if certPath == "" {
		return nil, errors.New("TLS certificate and key paths are required")
	}
	initial, err := loadCertEntry(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = DefaultReloadInterval
	}
	r := &CertReloader{
		certPath: certPath,
		keyPath:  keyPath,
		interval: interval,
		onReload: opts.OnReload,
		onError:  opts.OnError,
		onWarn:   opts.OnWarn,
	}
	r.entry.Store(initial)
	warnLeaf(initial.leaf, certPath, r.onWarn)
	return r, nil
}

// ServerTLSConfig returns a TLS 1.2+ server config backed by GetCertificate.
// It works identically with http.Server.ServeTLS(l, "", "") and go-libp2p's
// websocket.WithTLSConfig(cfg).
func (r *CertReloader) ServerTLSConfig() *tls.Config {
	minVersion := uint16(tls.VersionTLS12)
	if fipsmode.Active() {
		minVersion = tls.VersionTLS13
	}
	return &tls.Config{
		MinVersion:     minVersion,
		GetCertificate: r.GetCertificate,
	}
}

// GetCertificate satisfies tls.Config.GetCertificate, returning the currently
// active server certificate lock-free.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cur := r.entry.Load()
	if cur == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	return &cur.cert, nil
}

// Leaf returns the parsed leaf x509.Certificate of the currently active pair.
func (r *CertReloader) Leaf() *x509.Certificate {
	cur := r.entry.Load()
	if cur == nil {
		return nil
	}
	return cur.leaf
}

// Reload checks disk for updated certificate/key bytes and atomically swaps
// the active certificate if the content changed. If reading or parsing fails
// (for example during a non-atomic renewal), the previous valid certificate is
// retained, OnError is called, and the error is returned.
func (r *CertReloader) Reload() error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()

	next, err := loadCertEntry(r.certPath, r.keyPath)
	if err != nil {
		if r.onError != nil {
			r.onError(err)
		}
		return err
	}
	cur := r.entry.Load()
	if cur != nil && next.digest == cur.digest {
		return nil
	}
	warnLeaf(next.leaf, r.certPath, r.onWarn)
	r.entry.Store(next)
	if r.onReload != nil {
		r.onReload(next.leaf)
	}
	return nil
}

// Start polls disk on the reloader's interval until ctx is canceled.
func (r *CertReloader) Start(ctx context.Context) {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = r.Reload()
		}
	}
}

func loadCertEntry(certPath, keyPath string) (*certEntry, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read TLS certificate %q: %w", certPath, err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read TLS private key %q: %w", keyPath, err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load TLS keypair (%q, %q): %w", certPath, keyPath, err)
	}
	if len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("TLS certificate %q contains no certificate blocks", certPath)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse TLS leaf certificate %q: %w", certPath, err)
	}
	cert.Leaf = leaf

	h := sha256.New()
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(certPEM)))
	h.Write(lenBuf[:])
	h.Write(certPEM)
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(keyPEM)))
	h.Write(lenBuf[:])
	h.Write(keyPEM)
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))

	return &certEntry{
		cert:   cert,
		leaf:   leaf,
		digest: digest,
	}, nil
}

func warnLeaf(leaf *x509.Certificate, certPath string, onWarn func(string)) {
	if leaf == nil || onWarn == nil {
		return
	}
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		onWarn(fmt.Sprintf("TLS certificate %q has no Subject Alternative Names (DNS or IP); Go clients reject CN-only certificates", certPath))
	}
	now := time.Now()
	if now.After(leaf.NotAfter) {
		onWarn(fmt.Sprintf("TLS certificate %q expired at %s", certPath, leaf.NotAfter.UTC().Format(time.RFC3339)))
	} else if now.Before(leaf.NotBefore) {
		onWarn(fmt.Sprintf("TLS certificate %q is not valid until %s", certPath, leaf.NotBefore.UTC().Format(time.RFC3339)))
	}
}
