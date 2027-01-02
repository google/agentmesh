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

package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestBiscuitMintAttenuateSealFIPSCompatibility(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	_, nodePub, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	peerID, err := peer.IDFromPublicKey(nodePub)
	if err != nil {
		t.Fatalf("IDFromPublicKey: %v", err)
	}

	raw, err := MintBootstrapBiscuitToken(priv, peerID, api.RoleNode, time.Now().Add(time.Hour), nil, nil)
	if err != nil {
		t.Fatalf("MintBootstrapBiscuitToken: %v", err)
	}
	if _, err := VerifyBiscuit(raw, peerID, []ed25519.PublicKey{pub}, DefaultAuthorizerTimeout); err != nil {
		t.Fatalf("VerifyBiscuit: %v", err)
	}

	rule := &api.TaskAuthorizationRule{
		Name:  "fips-echo-task",
		Rules: []*api.TaskRule{{AllowedServices: []string{"mcp://echo"}}},
	}
	attenuated, err := AttenuateBiscuit(raw, rule)
	if err != nil {
		t.Fatalf("AttenuateBiscuit: %v", err)
	}
	sealed, err := SealBiscuit(attenuated)
	if err != nil {
		t.Fatalf("SealBiscuit: %v", err)
	}
	if _, err := VerifyBiscuit(sealed, peerID, []ed25519.PublicKey{pub}, DefaultAuthorizerTimeout); err != nil {
		t.Fatalf("VerifyBiscuit(sealed): %v", err)
	}

	// Custom non-crypto/rand.Reader RNG must fail closed (never panic) when
	// FIPS 140-only mode is enforced.
	if fipsmode.Enforced() {
		customRNG := bytes.NewReader(bytes.Repeat([]byte{0x42}, 256))
		if _, err := mintBiscuitWithBindingAndRand(customRNG, priv, peerID, false, []string{api.RoleNode}, time.Now().Add(time.Hour), nil, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "FIPS 140-3") {
			t.Fatalf("mint with custom RNG under fips140=only: err = %v, want FIPS error", err)
		}
		if _, err := AttenuateBiscuitWithRand(customRNG, raw, rule); err == nil || !strings.Contains(err.Error(), "FIPS 140-3") {
			t.Fatalf("attenuate with custom RNG under fips140=only: err = %v, want FIPS error", err)
		}
		if _, err := SealBiscuitWithRand(customRNG, raw); err == nil || !strings.Contains(err.Error(), "FIPS 140-3") {
			t.Fatalf("seal with custom RNG under fips140=only: err = %v, want FIPS error", err)
		}
	}
}
