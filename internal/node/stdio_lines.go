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
	"bytes"
	"errors"
	"strconv"
)

// oversizedLine describes a backend line that was longer than the limit and
// so was read through to its end without being kept.
type oversizedLine struct {
	// size is the number of bytes the line held, its line ending included.
	size int
	// id is the line's top-level JSON-RPC "id", collected as it went by.
	id topLevelID
}

// readBackendLine returns the next line from r without its line ending,
// reusing buf. A stdio MCP message is one line and carries no line break of
// its own, so a line longer than limit is skipped to its end and reported as
// oversized instead of returned: the stream stays in step and the bytes kept
// never exceed limit plus one read of r's buffer. A final line with no line
// ending is returned with a nil error; the call after it reports the error.
func readBackendLine(r *bufio.Reader, limit int, buf []byte) ([]byte, *oversizedLine, error) {
	line := buf[:0]
	var over *oversizedLine
	for {
		chunk, err := r.ReadSlice('\n')
		if over != nil {
			over.size += len(chunk)
			over.id.feed(chunk)
		} else {
			line = append(line, chunk...)
			// Mid-line, one byte beyond the limit may still be a '\r' that
			// belongs to the line ending.
			tooLong := len(line) > limit+1
			if !errors.Is(err, bufio.ErrBufferFull) {
				tooLong = len(trimLineEnding(line)) > limit
			}
			if tooLong {
				over = &oversizedLine{size: len(line)}
				over.id.feed(line)
				line = line[:0]
			}
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case over != nil:
			return nil, over, err
		case err == nil, len(line) > 0:
			return trimLineEnding(line), nil, nil
		default:
			return nil, nil, err
		}
	}
}

// trimLineEnding drops a trailing "\n" or "\r\n".
func trimLineEnding(line []byte) []byte {
	line = bytes.TrimSuffix(line, []byte{'\n'})
	return bytes.TrimSuffix(line, []byte{'\r'})
}

// maxIDDigits is the length of the largest uint64, the type of the ids the
// bridge assigns.
const maxIDDigits = 20

// topLevelID finds the "id" member of the top-level object in a JSON text
// fed to it in pieces, holding only the id itself. It follows strings,
// escapes and nesting, so an "id" inside a result, an error or a string is
// not taken for the message's own, wherever the members come in the object.
// Only an unsigned integer id, the kind the bridge assigns, is recognized.
type topLevelID struct {
	depth     int
	inObject  bool // the top-level value is an object
	inString  bool
	escaped   bool
	expectKey bool // the next string at depth 1 is a member name
	inKey     bool
	key       []byte // the member name so far, kept while it can still be "id"
	keyIsID   bool   // the last member name read at depth 1 was "id"
	inValue   bool   // reading the value of an "id" member
	value     []byte
	id        []byte // the last complete "id" value
}

func (s *topLevelID) feed(p []byte) {
	for _, c := range p {
		s.step(c)
	}
}

func (s *topLevelID) step(c byte) {
	if s.inString {
		s.stepString(c)
		return
	}
	if s.inValue {
		switch {
		case c >= '0' && c <= '9':
			if len(s.value) <= maxIDDigits {
				s.value = append(s.value, c)
			}
			return
		case isJSONSpace(c) && len(s.value) == 0:
			return
		}
		s.endValue(isJSONSpace(c) || c == ',' || c == '}')
	}
	switch c {
	case '"':
		s.inString = true
		if s.depth == 1 && s.expectKey {
			s.inKey, s.expectKey = true, false
			s.key = s.key[:0]
		}
	case '{', '[':
		s.depth++
		if s.depth == 1 {
			s.inObject = c == '{'
		}
		s.expectKey = s.depth == 1 && s.inObject
	case '}', ']':
		s.depth--
	case ',':
		s.expectKey = s.depth == 1 && s.inObject
	case ':':
		if s.depth == 1 {
			s.inValue = s.keyIsID
			s.value = s.value[:0]
			s.keyIsID = false
		}
	}
}

func (s *topLevelID) stepString(c byte) {
	switch {
	case s.escaped:
		s.escaped = false
		s.spoilKey()
	case c == '\\':
		s.escaped = true
	case c == '"':
		s.inString = false
		if s.inKey {
			s.inKey = false
			s.keyIsID = string(s.key) == "id"
		}
	case s.inKey:
		if len(s.key) < len("id") {
			s.key = append(s.key, c)
		} else {
			s.spoilKey()
		}
	}
}

// spoilKey marks the member name being read as not "id".
func (s *topLevelID) spoilKey() {
	if s.inKey {
		s.key = append(s.key[:0], "not id"...)
	}
}

// endValue closes the "id" value being read; clean reports whether the byte
// after it can end a number. A value that is not a plain unsigned integer (a
// string, null, a fraction, an exponent, a sign) is not kept.
func (s *topLevelID) endValue(clean bool) {
	s.inValue = false
	if clean && len(s.value) > 0 && len(s.value) <= maxIDDigits {
		s.id = append(s.id[:0], s.value...)
	}
}

func isJSONSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

// ID returns the bridge id the text carried, if it carried one.
func (s *topLevelID) ID() (uint64, bool) {
	if s.inValue {
		s.endValue(true)
	}
	if len(s.id) == 0 {
		return 0, false
	}
	id, err := strconv.ParseUint(string(s.id), 10, 64)
	if err != nil {
		return 0, false
	}
	return id, true
}
