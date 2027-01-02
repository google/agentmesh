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
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/agentmesh/api"
)

func TestResponsesStreamAnnouncesItsTextPart(t *testing.T) {
	// A Responses client builds the message from the events: the item, then a
	// content part inside it, then the text of that part. The OpenAI Python SDK
	// indexes into the parts it was told about, so a delta for a part that was
	// never added raises IndexError there.
	rec := httptest.NewRecorder()
	enc := NewStreamEncoder(rec, api.GatewayProtocolOpenAIResponses, "gpt-5")
	for _, ev := range []StreamEvent{
		{Type: EventMessageStart, ResponseID: "resp_1"},
		{Type: EventBlockStart, BlockIndex: 1, BlockType: ContentToolUse, ToolID: "call_1", ToolName: "fn"},
		{Type: EventDelta, TextDelta: "Hi "},
		{Type: EventDelta, TextDelta: "there"},
	} {
		if err := enc.WriteEvent(ev); err != nil {
			t.Fatalf("WriteEvent: %v", err)
		}
	}
	if err := enc.Finish(); err != nil {
		t.Fatalf("Finish: %v", err)
	}

	type event struct {
		Type           string         `json:"type"`
		SequenceNumber int            `json:"sequence_number"`
		ItemID         string         `json:"item_id"`
		OutputIndex    int            `json:"output_index"`
		ContentIndex   int            `json:"content_index"`
		Part           map[string]any `json:"part"`
	}
	var types []string
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		var ev event
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			t.Fatalf("decoding SSE event %q: %v", data, err)
		}
		if ev.SequenceNumber != len(types) {
			t.Errorf("%s sequence_number = %d, want %d", ev.Type, ev.SequenceNumber, len(types))
		}
		types = append(types, ev.Type)

		wantText, isPart := map[string]string{
			"response.content_part.added": "",
			"response.content_part.done":  "Hi there",
		}[ev.Type]
		if !isPart {
			continue
		}
		if ev.ItemID != "msg_resp_1" || ev.OutputIndex != 1 || ev.ContentIndex != 0 {
			t.Errorf("%s names item %q, output %d, content %d; want msg_resp_1, 1, 0", ev.Type, ev.ItemID, ev.OutputIndex, ev.ContentIndex)
		}
		wantPart := map[string]any{"type": "output_text", "text": wantText, "annotations": []any{}}
		if !reflect.DeepEqual(ev.Part, wantPart) {
			t.Errorf("%s part = %v, want %v", ev.Type, ev.Part, wantPart)
		}
	}

	want := []string{
		"response.created",
		"response.output_item.added", // the tool call
		"response.output_item.added", // the message
		"response.content_part.added",
		"response.output_text.delta",
		"response.output_text.delta",
		"response.output_text.done",
		"response.content_part.done",
		"response.output_item.done",
		"response.function_call_arguments.done",
		"response.output_item.done",
		"response.completed",
	}
	if !slices.Equal(types, want) {
		t.Errorf("event order:\n got %q\nwant %q", types, want)
	}
}
