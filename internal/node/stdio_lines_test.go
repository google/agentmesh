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

package node

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"
)

// readAllLines reads input with readBackendLine until it fails, rendering
// each line as itself and each oversized one as "<oversized N id=X>".
func readAllLines(t *testing.T, input string, limit, bufSize int) ([]string, error) {
	t.Helper()
	return readAllLinesFrom(t, strings.NewReader(input), limit, bufSize)
}

// readAllLinesFrom is readAllLines reading from src.
func readAllLinesFrom(t *testing.T, src io.Reader, limit, bufSize int) ([]string, error) {
	t.Helper()
	r := bufio.NewReaderSize(src, bufSize)
	var got []string
	var buf []byte
	for range 100 {
		line, oversized, id, hasID, err := readBackendLine(r, limit, buf)
		switch {
		case oversized > 0:
			label := "none"
			if hasID {
				label = strconv.FormatUint(id, 10)
			}
			got = append(got, fmt.Sprintf("<oversized %d id=%s>", oversized, label))
		case line != nil:
			got = append(got, string(line))
			buf = line
		}
		if err != nil {
			return got, err
		}
	}
	t.Fatal("readBackendLine did not reach the end of its input")
	return nil, nil
}

func TestReadBackendLine(t *testing.T) {
	// A 16-byte reader buffer makes every line longer than that arrive in
	// several reads, as a large reply does from the real 64 KiB buffer.
	const limit, bufSize = 20, 16
	longReply := `{"id":7,"result":"` + strings.Repeat("x", 100) + `"}`
	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{"short lines", "{\"id\":1}\n{\"id\":2}\n", []string{`{"id":1}`, `{"id":2}`}},
		{"CRLF endings are dropped", "abc\r\ndef\r\n", []string{"abc", "def"}},
		{"exactly the limit is kept", strings.Repeat("a", limit) + "\n", []string{strings.Repeat("a", limit)}},
		{"exactly the limit with CRLF is kept", strings.Repeat("a", limit) + "\r\n", []string{strings.Repeat("a", limit)}},
		{"one byte over is skipped", strings.Repeat("a", limit+1) + "\nnext\n", []string{"<oversized 21 id=none>", "next"}},
		{"one byte over with CRLF counts the payload only", strings.Repeat("a", limit+1) + "\r\nnext\n", []string{"<oversized 21 id=none>", "next"}},
		{
			"a long reply is skipped to its end and the next line is read whole",
			longReply + "\n" + `{"id":8}` + "\n",
			[]string{fmt.Sprintf("<oversized %d id=7>", len(longReply)), `{"id":8}`},
		},
		{
			"a long reply with CRLF straddling the buffer",
			longReply + "\r\n" + `{"id":8}` + "\r\n",
			[]string{fmt.Sprintf("<oversized %d id=7>", len(longReply)), `{"id":8}`},
		},
		{"a final line without a line ending is returned", "abc\nlast", []string{"abc", "last"}},
		{"a final oversized line without a line ending is skipped", strings.Repeat("a", limit+1), []string{"<oversized 21 id=none>"}},
		{"empty lines are returned empty", "\n\nabc\n", []string{"", "", "abc"}},
		{"a final line of exactly the buffer size without a line ending", "abc\n" + strings.Repeat("b", bufSize), []string{"abc", strings.Repeat("b", bufSize)}},
		{"a final oversized line of twice the buffer size without a line ending", strings.Repeat("c", 2*bufSize), []string{"<oversized 32 id=none>"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := readAllLines(t, c.input, limit, bufSize)
			if !errors.Is(err, io.EOF) {
				t.Fatalf("readBackendLine ended with %v, want io.EOF", err)
			}
			if strings.Join(got, "|") != strings.Join(c.want, "|") {
				t.Errorf("lines = %q, want %q", got, c.want)
			}
		})
	}
}

// erroringReader returns data, then err on every read after it.
type erroringReader struct {
	data string
	err  error
}

func (r *erroringReader) Read(p []byte) (int, error) {
	if r.data == "" {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

// A read error other than EOF ends the reading with that error, wherever it
// comes in a line: it is not taken for the end of the line.
func TestReadBackendLineReturnsReadErrors(t *testing.T) {
	const limit, bufSize = 20, 16
	errBroken := errors.New("broken pipe")
	cases := []struct {
		name string
		data string
		want []string
	}{
		{"after a full buffer of a line", "abc\n" + strings.Repeat("d", bufSize), []string{"abc"}},
		{"after an oversized line's bytes", strings.Repeat("e", 2*bufSize), nil},
		{"at a line boundary", "abc\n", []string{"abc"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := readAllLinesFrom(t, &erroringReader{data: c.data, err: errBroken}, limit, bufSize)
			if !errors.Is(err, errBroken) {
				t.Fatalf("readBackendLine ended with %v, want the read error", err)
			}
			if strings.Join(got, "|") != strings.Join(c.want, "|") {
				t.Errorf("lines = %q, want %q", got, c.want)
			}
		})
	}
}

func TestTopLevelID(t *testing.T) {
	cases := []struct {
		name   string
		json   string
		want   uint64
		wantOK bool
	}{
		{"id first, as the Go and Python SDKs write it", `{"jsonrpc":"2.0","id":42,"result":{"content":[]}}`, 42, true},
		{"id last, as the TypeScript SDK writes it", `{"result":{"content":[]},"jsonrpc":"2.0","id":42}`, 42, true},
		{"spaces around the value", `{ "id" : 42 , "result" : 1 }`, 42, true},
		{"an id inside the result is not the message's", `{"result":{"id":99},"id":42}`, 42, true},
		{"an id inside an array is not the message's", `{"result":[{"id":99}],"id":42}`, 42, true},
		{"an id inside a string is not the message's", `{"result":"\"id\":99","id":42}`, 42, true},
		{"escaped quotes and backslashes in a string", `{"result":"a\\\"id\":99\\","id":42}`, 42, true},
		{"a member named like id is not id", `{"idx":99,"xid":98,"i":97,"id":42}`, 42, true},
		{"an escaped member name is not taken for id", `{"\u0069d":99}`, 0, false},
		{"only a nested id", `{"result":{"id":99}}`, 0, false},
		{"a notification has no id", `{"jsonrpc":"2.0","method":"notifications/progress","params":{"id":99}}`, 0, false},
		{"a string id is not a bridge id", `{"id":"42","result":1}`, 0, false},
		{"a null id is not a bridge id", `{"id":null,"result":1}`, 0, false},
		{"a fraction is not a bridge id", `{"id":4.2,"result":1}`, 0, false},
		{"an exponent is not a bridge id", `{"id":4e2,"result":1}`, 0, false},
		{"a negative number is not a bridge id", `{"id":-42,"result":1}`, 0, false},
		{"the largest uint64", `{"id":18446744073709551615}`, 18446744073709551615, true},
		{"beyond uint64", `{"id":18446744073709551616}`, 0, false},
		{"far too many digits", `{"id":` + strings.Repeat("9", 40) + `}`, 0, false},
		{"a top-level array is not a message", `["id",42]`, 0, false},
		{"not JSON", `traceback: id 42`, 0, false},
		{"zero is a bridge id", `{"id":0}`, 0, true},
		{"text before the object", `WARN {"id":1,"result":"..."}`, 0, false},
		{"cut off in the id", `{"result":"...","id":4`, 0, false},
		{"cut off after the id", `{"id":4,"result":"..."`, 0, false},
		{"text after the object", `{"id":42} trailing`, 0, false},
		{"whitespace around the object", " \t{\"id\":42}\r\n ", 42, true},
		{"a later id that is not a bridge id", `{"id":42,"id":null}`, 0, false},
		{"the later of two ids counts", `{"id":42,"id":43}`, 43, true},
		{"a leading zero", `{"id":007}`, 0, false},
		{"bytes after the id", `{"id": 42 bogus}`, 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var s topLevelID
			s.feed([]byte(c.json))
			got, ok := s.ID()
			if got != c.want || ok != c.wantOK {
				t.Errorf("ID() of %s = %d, %v; want %d, %v", c.json, got, ok, c.want, c.wantOK)
			}
		})
	}
}

// The scanner sees a reply in the pieces the reader returns it in; where the
// pieces split must not matter.
func TestTopLevelIDFedInPieces(t *testing.T) {
	const text = `{"result":{"id":99,"text":"a \"quoted\" id"},"jsonrpc":"2.0","id":4242}`
	for size := 1; size <= len(text); size++ {
		var s topLevelID
		for i := 0; i < len(text); i += size {
			s.feed([]byte(text[i:min(i+size, len(text))]))
		}
		if got, ok := s.ID(); got != 4242 || !ok {
			t.Fatalf("fed in %d-byte pieces: ID() = %d, %v; want 4242, true", size, got, ok)
		}
	}
}

// Scanning a reply for its id allocates nothing, however long the reply.
func TestTopLevelIDDoesNotAllocate(t *testing.T) {
	text := []byte(`{"result":{"id":99,"text":"` + strings.Repeat("x", 4096) + `"},"jsonrpc":"2.0","id":4242}`)
	allocs := testing.AllocsPerRun(10, func() {
		var s topLevelID
		s.feed(text)
		if id, ok := s.ID(); id != 4242 || !ok {
			t.Fatalf("ID() = %d, %v; want 4242, true", id, ok)
		}
	})
	if allocs != 0 {
		t.Errorf("scanning allocated %v times, want 0", allocs)
	}
}
