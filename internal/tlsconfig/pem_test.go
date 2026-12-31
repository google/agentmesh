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

package tlsconfig

import (
	"encoding/pem"
	"errors"
	"strings"
	"testing"
)

func TestDecodeStrictPEMBlocks(t *testing.T) {
	blk1 := pem.EncodeToMemory(&pem.Block{Type: "TEST BLOCK", Bytes: []byte("first")})
	blk2 := pem.EncodeToMemory(&pem.Block{Type: "TEST BLOCK", Bytes: []byte("second")})
	damagedBody := append([]byte(nil), blk1...)
	damagedBody[strings.IndexByte(string(damagedBody), '\n')+2] = '*'
	damagedBegin := blk1[1:]
	damagedEnd := []byte(strings.Replace(string(blk2), "END TEST BLOCK", "END CORRUPT", 1))
	unclosed := []byte("-----BEGIN TEST BLOCK-----\nAAAA\n")

	cases := []struct {
		name       string
		raw        []byte
		wantCount  int
		wantErrIs  error
		wantSubstr string
	}{
		{
			name:      "single block",
			raw:       blk1,
			wantCount: 1,
		},
		{
			name:      "multi-block with comments and trailing whitespace",
			raw:       append(append(append(append([]byte("# header\n"), blk1...), []byte("\n# middle\n")...), blk2...), []byte("\n  \t\n")...),
			wantCount: 2,
		},
		{
			name:      "empty input",
			raw:       nil,
			wantErrIs: ErrNoPEMBlocks,
		},
		{
			name:      "plain text without markers",
			raw:       []byte("not pem at all\n"),
			wantErrIs: ErrNoPEMBlocks,
		},
		{
			name:       "only damaged block",
			raw:        unclosed,
			wantErrIs:  ErrMalformedPEMData,
			wantSubstr: "do not decode",
		},
		{
			name:       "damaged body before valid block",
			raw:        append(append([]byte(nil), damagedBody...), blk2...),
			wantErrIs:  ErrMalformedPEMData,
			wantSubstr: "do not decode",
		},
		{
			name:       "damaged BEGIN line before valid block",
			raw:        append(append([]byte(nil), damagedBegin...), blk2...),
			wantErrIs:  ErrMalformedPEMData,
			wantSubstr: "do not decode",
		},
		{
			name:       "sandwiched unclosed block",
			raw:        append(append(append([]byte(nil), blk1...), unclosed...), blk2...),
			wantErrIs:  ErrMalformedPEMData,
			wantSubstr: "do not decode",
		},
		{
			name:       "corrupted END line after valid block",
			raw:        append(append([]byte(nil), blk1...), damagedEnd...),
			wantErrIs:  ErrMalformedPEMData,
			wantSubstr: "do not decode",
		},
		{
			name:       "trailing garbage after valid block",
			raw:        append(append([]byte(nil), blk1...), []byte("trailing garbage\n")...),
			wantErrIs:  ErrMalformedPEMData,
			wantSubstr: "do not decode",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeStrictPEMBlocks(tc.raw)
			if tc.wantErrIs != nil {
				if !errors.Is(err, tc.wantErrIs) {
					t.Fatalf("DecodeStrictPEMBlocks() err = %v, want errors.Is(_, %v)", err, tc.wantErrIs)
				}
				if tc.wantSubstr != "" && !strings.Contains(err.Error(), tc.wantSubstr) {
					t.Fatalf("DecodeStrictPEMBlocks() err = %q, want substring %q", err.Error(), tc.wantSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("DecodeStrictPEMBlocks() unexpected err = %v", err)
			}
			if len(got) != tc.wantCount {
				t.Fatalf("DecodeStrictPEMBlocks() len = %d, want %d", len(got), tc.wantCount)
			}
		})
	}
}
