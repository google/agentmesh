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

package llmgateway

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/agentmesh/api"
)

func TestResponsesOutputIsAListWhenTheModelSaysNothing(t *testing.T) {
	// output is a required list in the Responses API. The OpenAI Python SDK
	// loops over it without a check, so a null there raises TypeError.
	for _, stop := range []StopReason{StopEndTurn, StopMaxTokens, StopContentFilter} {
		t.Run(string(stop), func(t *testing.T) {
			rec := httptest.NewRecorder()
			if err := WriteResponse(rec, api.GatewayProtocolOpenAIResponses, &CanonicalResponse{Model: "gpt-5", StopReason: stop}); err != nil {
				t.Fatalf("WriteResponse: %v", err)
			}
			var resp struct {
				Output json.RawMessage `json:"output"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decoding response %q: %v", rec.Body, err)
			}
			if got := string(resp.Output); got != "[]" {
				t.Errorf("response output = %s, want []", got)
			}

			rec = httptest.NewRecorder()
			enc := NewStreamEncoder(rec, api.GatewayProtocolOpenAIResponses, "gpt-5")
			for _, ev := range []StreamEvent{{Type: EventMessageStart}, {Type: EventMessageDelta, StopReason: stop}} {
				if err := enc.WriteEvent(ev); err != nil {
					t.Fatalf("WriteEvent: %v", err)
				}
			}
			if err := enc.Finish(); err != nil {
				t.Fatalf("Finish: %v", err)
			}
			events := strings.Split(strings.TrimSpace(rec.Body.String()), "\n\n")
			_, data, found := strings.Cut(events[len(events)-1], "data: ")
			if !found {
				t.Fatalf("last event = %q, want one with a data line", events[len(events)-1])
			}
			var last struct {
				Type     string `json:"type"`
				Response struct {
					Output json.RawMessage `json:"output"`
				} `json:"response"`
			}
			if err := json.Unmarshal([]byte(data), &last); err != nil {
				t.Fatalf("decoding last event %q: %v", data, err)
			}
			if got := string(last.Response.Output); got != "[]" {
				t.Errorf("%s output = %s, want []", last.Type, got)
			}
		})
	}
}
