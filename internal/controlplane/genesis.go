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

package controlplane

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/frost"
)

const genesisManifestDomainTag = "agentmesh:genesis-manifest:v1\x00"

// GenesisAdmin identifies a hardware-backed FIDO2/WebAuthn administrator key
// enrolled in the immutable GenesisManifest.
type GenesisAdmin struct {
	AdminID string
	// PublicKey is a canonical 33-byte SEC1 compressed secp256r1 (P-256) key.
	PublicKey []byte
	// AllowedOrigin optionally pins clientDataJSON.origin for this admin.
	AllowedOrigin string
}

// GenesisRootKey pins a Tier-0 BFT root verifying key in the GenesisManifest.
type GenesisRootKey struct {
	RootKeyID uint32
	Algorithm string // "ed25519" | "secp256r1"
	PublicKey []byte
}

// GenesisManifest is the immutable, out-of-band root-of-trust bundle for a
// BFT threshold AgentMesh deployment. It eliminates the single --admin-token
// and TOFU bootstrap assumptions.
type GenesisManifest struct {
	MeshID              string
	RPID                string
	RequireBFTThreshold bool
	QuorumN             int
	QuorumT             int
	QuorumF             int
	QuorumW             int
	RootKeys            []GenesisRootKey
	AdminThreshold      int
	Admins              []GenesisAdmin
}

// Clone returns a deep copy of m so subsequent mutations by the caller cannot
// race with or alter an active Server's genesis root of trust.
func (m *GenesisManifest) Clone() *GenesisManifest {
	if m == nil {
		return nil
	}
	out := *m
	out.RootKeys = make([]GenesisRootKey, len(m.RootKeys))
	for i, rk := range m.RootKeys {
		out.RootKeys[i] = GenesisRootKey{
			RootKeyID: rk.RootKeyID,
			Algorithm: rk.Algorithm,
			PublicKey: slices.Clone(rk.PublicKey),
		}
	}
	out.Admins = make([]GenesisAdmin, len(m.Admins))
	for i, adm := range m.Admins {
		out.Admins[i] = GenesisAdmin{
			AdminID:       adm.AdminID,
			PublicKey:     slices.Clone(adm.PublicKey),
			AllowedOrigin: adm.AllowedOrigin,
		}
	}
	return &out
}

func validateRPID(rpid string) error {
	if rpid == "" || strings.TrimSpace(rpid) != rpid || strings.ContainsAny(rpid, " \t\r\n/:@?#[]") {
		return fmt.Errorf("rp_id %q must be a bare valid hostname with no whitespace, scheme, path, or port", rpid)
	}
	u, err := url.Parse("https://" + rpid)
	if err != nil || u.Host != rpid || u.Hostname() != rpid || u.Port() != "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("rp_id %q must be a bare valid hostname", rpid)
	}
	return nil
}

func validateOriginForRPID(origin, rpid string) error {
	if strings.TrimSpace(origin) != origin {
		return errors.New("origin must not have surrounding whitespace")
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("origin %q must be a bare https:// origin", origin)
	}
	host := strings.ToLower(u.Hostname())
	rp := strings.ToLower(rpid)
	if host != rp && !strings.HasSuffix(host, "."+rp) {
		return fmt.Errorf("origin host %q does not match rp_id %q", host, rp)
	}
	return nil
}

// Validate checks mixed-fault BFT quorum parameters, Tier-0 root keys, and
// hardware admin quorum entries, failing closed on any ambiguity or duplicate.
func (m *GenesisManifest) Validate() error {
	if m == nil {
		return errors.New("genesis manifest is nil")
	}
	if strings.TrimSpace(m.MeshID) == "" {
		return errors.New("genesis manifest mesh_id must be non-empty")
	}
	if err := validateRPID(m.RPID); err != nil {
		return fmt.Errorf("genesis manifest: %w", err)
	}
	if m.RequireBFTThreshold || m.QuorumN > 0 || m.QuorumT > 0 || m.QuorumF > 0 || m.QuorumW > 0 {
		if err := frost.ValidateMixedFaultQuorum(m.QuorumN, m.QuorumT, m.QuorumF, m.QuorumW); err != nil {
			return fmt.Errorf("genesis manifest: %w", err)
		}
	}
	seenRoots := make(map[uint32]bool, len(m.RootKeys))
	for i, rk := range m.RootKeys {
		if !api.IsTier0RootKeyID(rk.RootKeyID) {
			return fmt.Errorf("genesis manifest root_keys[%d]: 0x%08x is not a valid Tier-0 root key ID", i, rk.RootKeyID)
		}
		if seenRoots[rk.RootKeyID] {
			return fmt.Errorf("genesis manifest root_keys[%d]: duplicate root_key_id 0x%08x", i, rk.RootKeyID)
		}
		if _, err := api.ParseSigningPublicKey(rk.Algorithm, rk.PublicKey); err != nil {
			return fmt.Errorf("genesis manifest root_keys[%d]: %w", i, err)
		}
		seenRoots[rk.RootKeyID] = true
	}
	if m.RequireBFTThreshold && len(m.RootKeys) == 0 {
		return errors.New("genesis manifest requires at least one Tier-0 root key in BFT threshold mode")
	}
	if m.AdminThreshold < 0 {
		return fmt.Errorf("genesis manifest admin_threshold %d must be non-negative", m.AdminThreshold)
	}
	if m.RequireBFTThreshold && m.AdminThreshold < 2 {
		return errors.New("genesis manifest requires admin_threshold >= 2 in BFT threshold mode")
	}
	seenAdmins := make(map[string]bool, len(m.Admins))
	seenAdminKeys := make(map[string]bool, len(m.Admins))
	for i, adm := range m.Admins {
		id := strings.TrimSpace(adm.AdminID)
		if id == "" || id != adm.AdminID {
			return fmt.Errorf("genesis manifest admins[%d]: admin_id must be non-empty and canonical (no surrounding whitespace)", i)
		}
		if seenAdmins[id] {
			return fmt.Errorf("genesis manifest admins[%d]: duplicate admin_id %q", i, id)
		}
		pub, err := api.ParseSigningPublicKey("secp256r1", adm.PublicKey)
		if err != nil {
			return fmt.Errorf("genesis manifest admins[%d] (%q): %w", i, id, err)
		}
		if _, ok := pub.(*ecdsa.PublicKey); !ok {
			return fmt.Errorf("genesis manifest admins[%d] (%q): expected P-256 ECDSA public key", i, id)
		}
		kh := hex.EncodeToString(adm.PublicKey)
		if seenAdminKeys[kh] {
			return fmt.Errorf("genesis manifest admins[%d] (%q): duplicate admin public key", i, id)
		}
		if adm.AllowedOrigin != "" {
			if err := validateOriginForRPID(adm.AllowedOrigin, m.RPID); err != nil {
				return fmt.Errorf("genesis manifest admins[%d] (%q): %w", i, id, err)
			}
		}
		seenAdmins[id] = true
		seenAdminKeys[kh] = true
	}
	if m.AdminThreshold > len(m.Admins) {
		return fmt.Errorf("genesis manifest admin_threshold %d exceeds configured admins %d", m.AdminThreshold, len(m.Admins))
	}
	return nil
}

// ManifestSHA256 computes a canonical, domain-separated SHA-256 digest of m
// independent of RootKeys/Admins slice ordering.
func (m *GenesisManifest) ManifestSHA256() ([sha256.Size]byte, error) {
	if err := m.Validate(); err != nil {
		return [sha256.Size]byte{}, err
	}
	h := sha256.New()
	writeBytes := func(b []byte) {
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(b)))
		_, _ = h.Write(lb[:])
		_, _ = h.Write(b)
	}
	writeStr := func(s string) { writeBytes([]byte(s)) }
	writeU64 := func(v uint64) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v)
		_, _ = h.Write(b[:])
	}

	_, _ = h.Write([]byte(genesisManifestDomainTag))
	writeStr(m.MeshID)
	writeStr(m.RPID)
	if m.RequireBFTThreshold {
		_, _ = h.Write([]byte{1})
	} else {
		_, _ = h.Write([]byte{0})
	}
	writeU64(uint64(m.QuorumN))
	writeU64(uint64(m.QuorumT))
	writeU64(uint64(m.QuorumF))
	writeU64(uint64(m.QuorumW))
	writeU64(uint64(m.AdminThreshold))

	roots := slices.Clone(m.RootKeys)
	slices.SortFunc(roots, func(a, b GenesisRootKey) int {
		if a.RootKeyID < b.RootKeyID {
			return -1
		}
		if a.RootKeyID > b.RootKeyID {
			return 1
		}
		return 0
	})
	writeU64(uint64(len(roots)))
	for _, rk := range roots {
		writeU64(uint64(rk.RootKeyID))
		writeStr(rk.Algorithm)
		writeBytes(rk.PublicKey)
	}

	admins := slices.Clone(m.Admins)
	slices.SortFunc(admins, func(a, b GenesisAdmin) int {
		return strings.Compare(a.AdminID, b.AdminID)
	})
	writeU64(uint64(len(admins)))
	for _, adm := range admins {
		writeStr(adm.AdminID)
		writeBytes(adm.PublicKey)
		writeStr(adm.AllowedOrigin)
	}

	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out, nil
}
