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
	"testing"
)

func TestValidateCustomDatalogEntry(t *testing.T) {
	allowed := []string{
		"",
		"   ; ",
		`right("data:read");`,
		`custom_fact("hello")`,
		`custom_rule($x) <- fact($x), $x > 3;`,
		`region("emea")`,
		`right("custom:action") <- region("emea")`,
		`custom_arrow("a <- b") <- region("emea")`,
		`custom_url("https://example.com/a/*b*/") <- region("emea")`,
	}
	for _, entry := range allowed {
		if err := ValidateCustomDatalogEntry(entry); err != nil {
			t.Errorf("ValidateCustomDatalogEntry(%q) unexpected error: %v", entry, err)
		}
	}

	blocked := []string{
		// Unclosed comments and string literals must fail closed.
		"/* unclosed comment right(\"data:admin\") <- true",
		"right(\"unclosed string) <- true",
		// Bare granted_service_exact facts are rejected (conditional rules are role-scoped).
		`granted_service_exact("mcp", "admin-vault")`,
		// Non-fact/rule statements & multi-statement injection.
		`check if role("admin")`,
		`allow if true`,
		`deny if true`,
		`custom_fact("a"); role("admin")`,
		// 0-term predicates, excessive arity, recursion, and excessive body fan-out.
		`zero_arity()`,
		`zero_head() <- region("emea")`,
		`custom_ok("a") <- zero_body()`,
		`too_many("1", "2", "3", "4", "5", "6", "7", "8", "9")`,
		`self_rec($x) <- self_rec($x)`,
		`huge_join($x) <- p1($x), p2($x), p3($x), p4($x), p5($x), p6($x), p7($x), p8($x), p9($x)`,
		// Hardware attestation & stratification spoofing (including mixed case).
		`hw_tier(0, "tier_0_silicon_interlock")`,
		`HW_TIER(0, "tier_0_silicon_interlock")`,
		`hW_tier(0, "tier_0_silicon_interlock")`,
		`hw_tier(0, "tier_0_silicon_interlock") <- user($u)`,
		`hw_family("amd_sev_snp")`,
		`hw_mode("vmpl0_split")`,
		`hw_key_hash(hex:00)`,
		`hw_cap("nic_taint_interlock")`,
		`actor_hw_tier(0, "tier_0_silicon_interlock")`,
		`actor_hw_key_hash(hex:00)`,
		`actor_custom("x")`,
		`tuple_digest(hex:00)`,
		`effective_hw_rank(0) <- true`,
		`raw_eff_rank(0) <- true`,
		`auditor_tier_floor(0) <- true`,
		`auditor_verified_attr("k", "amd", "gcp")`,
		`declassifier_key(hex:00)`,
		`mcp_tool_manifest("mcp", "vault", "abc")`,
		`stratum(0)`,
		`issued_by(1)`,
		`agent("spoofed")`,
		`taint_level("untrusted")`,
		`flow_id("123")`,
		`quorum_epoch(1)`,
		`partition_epoch(1)`,
		`quarantine_state("clear")`,
		`mesh_role("router")`,
		// Third-party & grant namespace spoofing.
		`tp_declassify("a", "b", hex:00, hex:01, 2026-12-21T00:00:00Z)`,
		`tp_hw_pop("POST", "mcp://vault", hex:00, 2026-12-21T00:00:00Z, 2026-12-21T00:01:00Z)`,
		`granted_service_all_types(true)`,
		`http_granted_service_all_types(true)`,
		// Core identity/role/binding/right spoofing.
		`role("mesh:role:router")`,
		`rOle("mesh:role:router")`,
		`role("admin") <- user($u)`,
		`node("12D3KooWEvil")`,
		`actor_node("12D3KooWEvil")`,
		`client_peer_id("12D3KooWEvil")`,
		`claim("iss", "https://trusted")`,
		`label("region", "eu")`,
		`expiration(2099-01-01T00:00:00Z)`,
		`tar_block("abc")`,
		`right("relay")`,
		`right("RELAY")`,
		`right("service:invoke")`,
		`right("SERVICE:INVOKE")`,
		`right("data:read", "extra")`,
		`right($x) <- custom_fact($x)`,
		// Trusting scope injection in custom rule.
		`custom_ok(true) <- fact("a") trusting previous`,
		// Malformed syntax.
		`not datalog at all(`,
	}
	for _, entry := range blocked {
		if err := ValidateCustomDatalogEntry(entry); err == nil {
			t.Errorf("ValidateCustomDatalogEntry(%q) succeeded, want rejection", entry)
		}
	}
}
