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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"github.com/google/agentmesh/api"
	"google.golang.org/protobuf/proto"
)

func TestUnmarshalInboundHardening(t *testing.T) {
	_, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate root: %v", err)
	}
	builder := biscuit.NewBuilder(rootPriv)
	nodeFact, err := parser.FromStringFact(`node("12D3KooWTest")`)
	if err != nil {
		t.Fatalf("parse node fact: %v", err)
	}
	if err := builder.AddAuthorityFact(nodeFact); err != nil {
		t.Fatalf("AddAuthorityFact: %v", err)
	}
	baseTok, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	validTAR := &api.TaskAuthorizationRule{
		Name: "read-only",
		Rules: []*api.TaskRule{{
			AllowedServices: []string{"mcp://calc"},
		}},
	}
	tarFact, err := api.EncodeTARBlockFact(validTAR)
	if err != nil {
		t.Fatalf("EncodeTARBlockFact: %v", err)
	}

	t.Run("rejects third-party external signature block", func(t *testing.T) {
		attackerP256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate p256: %v", err)
		}
		req, err := baseTok.ThirdPartyBlockRequest()
		if err != nil {
			t.Fatalf("ThirdPartyBlockRequest: %v", err)
		}
		tpBuilder := biscuit.NewThirdPartyBlockBuilder()
		if err := tpBuilder.AddFact(tarFact); err != nil {
			t.Fatalf("AddFact: %v", err)
		}
		contents, err := req.SignRequest(attackerP256, tpBuilder)
		if err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		withTP, err := baseTok.AppendThirdPartyBlock(rand.Reader, &attackerP256.PublicKey, contents)
		if err != nil {
			t.Fatalf("AppendThirdPartyBlock: %v", err)
		}
		raw, err := withTP.Serialize()
		if err != nil {
			t.Fatalf("Serialize: %v", err)
		}
		if _, _, err := UnmarshalInbound(raw); !errors.Is(err, ErrAppendedBlocks) {
			t.Fatalf("UnmarshalInbound(third-party block): got %v, want %v", err, ErrAppendedBlocks)
		}
	})

	t.Run("rejects appended block with scope", func(t *testing.T) {
		bb := baseTok.CreateBlock()
		if err := bb.AddFact(tarFact); err != nil {
			t.Fatalf("AddFact: %v", err)
		}
		bb.AddScope(biscuit.TrustingAuthority())
		att, err := baseTok.Append(rand.Reader, bb.Build())
		if err != nil {
			t.Fatalf("Append: %v", err)
		}
		raw, err := att.Serialize()
		if err != nil {
			t.Fatalf("Serialize: %v", err)
		}
		if _, _, err := UnmarshalInbound(raw); !errors.Is(err, ErrAppendedBlocks) {
			t.Fatalf("UnmarshalInbound(scope): got %v, want %v", err, ErrAppendedBlocks)
		}
	})

	t.Run("rejects appended block with context", func(t *testing.T) {
		bb := baseTok.CreateBlock()
		if err := bb.AddFact(tarFact); err != nil {
			t.Fatalf("AddFact: %v", err)
		}
		bb.SetContext("attacker-context")
		att, err := baseTok.Append(rand.Reader, bb.Build())
		if err != nil {
			t.Fatalf("Append: %v", err)
		}
		raw, err := att.Serialize()
		if err != nil {
			t.Fatalf("Serialize: %v", err)
		}
		if _, _, err := UnmarshalInbound(raw); !errors.Is(err, ErrAppendedBlocks) {
			t.Fatalf("UnmarshalInbound(context): got %v, want %v", err, ErrAppendedBlocks)
		}
	})

	t.Run("rejects appended block with public keys or extra symbols before biscuit.Unmarshal", func(t *testing.T) {
		attBytes, err := AttenuateBiscuit(mustSerializeBiscuit(t, baseTok), validTAR)
		if err != nil {
			t.Fatalf("AttenuateBiscuit: %v", err)
		}
		var container pb.Biscuit
		if err := proto.Unmarshal(attBytes, &container); err != nil {
			t.Fatalf("unmarshal container: %v", err)
		}

		var blk pb.Block
		if err := proto.Unmarshal(container.Blocks[0].Block, &blk); err != nil {
			t.Fatalf("unmarshal block: %v", err)
		}

		// Case A: injected PublicKeys in block.
		withPK := proto.Clone(&blk).(*pb.Block)
		withPK.PublicKeys = []*pb.PublicKey{{
			Algorithm: pb.PublicKey_Ed25519.Enum(),
			Key:       make([]byte, 32),
		}}
		cPK := proto.Clone(&container).(*pb.Biscuit)
		var marshalErr error
		if cPK.Blocks[0].Block, marshalErr = proto.Marshal(withPK); marshalErr != nil {
			t.Fatalf("marshal withPK: %v", marshalErr)
		}
		rawPK, marshalErr := proto.Marshal(cPK)
		if marshalErr != nil {
			t.Fatalf("marshal cPK: %v", marshalErr)
		}
		if _, _, err := UnmarshalInbound(rawPK); !errors.Is(err, ErrAppendedBlocks) {
			t.Fatalf("UnmarshalInbound(public_keys): got %v, want %v", err, ErrAppendedBlocks)
		}

		// Case B: excessive symbols in block.
		withSyms := proto.Clone(&blk).(*pb.Block)
		withSyms.Symbols = append(withSyms.Symbols, "unused1", "unused2", "unused3")
		cSyms := proto.Clone(&container).(*pb.Biscuit)
		if cSyms.Blocks[0].Block, marshalErr = proto.Marshal(withSyms); marshalErr != nil {
			t.Fatalf("marshal withSyms: %v", marshalErr)
		}
		rawSyms, marshalErr := proto.Marshal(cSyms)
		if marshalErr != nil {
			t.Fatalf("marshal cSyms: %v", marshalErr)
		}
		if _, _, err := UnmarshalInbound(rawSyms); !errors.Is(err, ErrAppendedBlocks) {
			t.Fatalf("UnmarshalInbound(extra symbols): got %v, want %v", err, ErrAppendedBlocks)
		}
	})

	t.Run("TAR runtime taint fields validate strictly and fail closed on invalid values", func(t *testing.T) {
		validTainted := &api.TaskAuthorizationRule{
			Name:          "tainted",
			Rules:         []*api.TaskRule{{AllowedServices: []string{"*"}}},
			TaintLabels:   []string{"private_data", "pii.ssn"},
			DeniedRoles:   []api.FlowRole{api.FlowRole_FLOW_ROLE_EXTERNAL_EGRESS, api.FlowRole_FLOW_ROLE_UNTRUSTED_INPUT},
			TaintDomainId: 42,
			PinnedToolManifests: map[string][]byte{
				"mcp://weather": make([]byte, 32),
			},
		}
		if err := api.ValidateTaskAuthorizationRule(validTainted); err != nil {
			t.Fatalf("expected valid taint TAR to pass validation: %v", err)
		}

		invalidCases := []*api.TaskAuthorizationRule{
			{
				Name:        "bad-role",
				Rules:       []*api.TaskRule{{AllowedServices: []string{"*"}}},
				DeniedRoles: []api.FlowRole{api.FlowRole_FLOW_ROLE_UNSPECIFIED},
			},
			{
				Name:        "unknown-role",
				Rules:       []*api.TaskRule{{AllowedServices: []string{"*"}}},
				DeniedRoles: []api.FlowRole{api.FlowRole(99)},
			},
			{
				Name:        "bad-label",
				Rules:       []*api.TaskRule{{AllowedServices: []string{"*"}}},
				TaintLabels: []string{"UPPER INVALID LABEL"},
			},
			{
				Name:  "bad-manifest-key",
				Rules: []*api.TaskRule{{AllowedServices: []string{"*"}}},
				PinnedToolManifests: map[string][]byte{
					"mcp://*": make([]byte, 32),
				},
			},
			{
				Name:  "short-manifest-digest",
				Rules: []*api.TaskRule{{AllowedServices: []string{"*"}}},
				PinnedToolManifests: map[string][]byte{
					"mcp://weather": make([]byte, 31),
				},
			},
		}
		for _, tc := range invalidCases {
			if err := api.ValidateTaskAuthorizationRule(tc); err == nil {
				t.Fatalf("expected invalid taint TAR %q to fail validation", tc.Name)
			}
		}
	})
}

func mustSerializeBiscuit(t *testing.T, b *biscuit.Biscuit) []byte {
	t.Helper()
	raw, err := b.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	return raw
}
