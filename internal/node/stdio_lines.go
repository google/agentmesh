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
	"io"
	"math"
)

// readBackendLine returns the next line from r without its line ending,
// reusing buf. A stdio MCP message is one line and carries no line break of
// its own, so a line longer than limit is skipped to its end instead of
// returned: oversized is its length, and bridgeID and hasID are its
// top-level JSON-RPC "id", read as the bytes went by. The stream stays in
// step, and the bytes kept never exceed limit.
//
// A final line with no line ending is returned with a nil error, and the
// call after it returns io.EOF. Any other read error is returned as it is,
// with nothing else: bufio.Reader.ReadLine hands back the bytes that came
// with an error as a line and the error itself on the next call, so the
// error is still reported, just one call later.
func readBackendLine(r *bufio.Reader, limit int, buf []byte) (line []byte, oversized int, bridgeID uint64, hasID bool, err error) {
	line = buf[:0]
	if line == nil {
		line = []byte{}
	}
	var id topLevelID
	over, read := false, false
	for {
		chunk, isPrefix, rerr := r.ReadLine()
		if rerr != nil {
			switch {
			case !errors.Is(rerr, io.EOF):
				return nil, 0, 0, false, rerr
			case over:
				// The last line ended at a multiple of r's buffer size.
				bridgeID, hasID = id.ID()
				return nil, oversized, bridgeID, hasID, nil
			case read:
				return line, 0, 0, false, nil
			default:
				return nil, 0, 0, false, rerr
			}
		}
		read = true
		if !over && len(line)+len(chunk) > limit {
			over = true
			oversized = len(line)
			id.feed(line)
			line = line[:0]
		}
		if over {
			oversized += len(chunk)
			id.feed(chunk)
		} else {
			line = append(line, chunk...)
		}
		if !isPrefix {
			if over {
				bridgeID, hasID = id.ID()
				return nil, oversized, bridgeID, hasID, nil
			}
			return line, 0, 0, false, nil
		}
	}
}

// keyState tracks whether the top-level member name being read is "id".
type keyState uint8

const (
	keyStart   keyState = iota
	keyI                // read "i"
	keyD                // read "id"; a match if the name ends here
	keySpoiled          // anything else
)

// valState tracks the value of a top-level "id" member being read.
type valState uint8

const (
	valNone   valState = iota // not reading an "id" value
	valStart                  // after the ':', before the value
	valZero                   // read "0", which no digit may follow
	valDigits                 // read a non-zero digit and maybe more
	valAfter                  // read whitespace after the digits
)

// topLevelID finds the "id" member of the top-level object in a JSON text
// fed to it in pieces, without allocating. It follows strings, escapes and
// nesting, so an "id" inside a result, an error or a string is not taken for
// the message's own, wherever the members come in the object. Only an
// unsigned integer id, the kind the bridge assigns, is recognized, and only
// in a text that is one object: one with anything before or after it, or
// cut off before it closes, carries no id.
type topLevelID struct {
	started   bool // read the opening '{'
	done      bool // the top-level object closed
	invalid   bool // the text is not one JSON object
	depth     int
	inString  bool
	escaped   bool
	expectKey bool // the next string at depth 1 is a member name
	inKey     bool
	key       keyState
	keyIsID   bool // the last member name read at depth 1 was "id"
	val       valState
	num       uint64 // the digits of the "id" value read so far
	id        uint64 // the last complete "id" value
	hasID     bool   // the last top-level "id" member held a bridge id
}

func (s *topLevelID) feed(p []byte) {
	for _, c := range p {
		s.step(c)
	}
}

func (s *topLevelID) step(c byte) {
	switch {
	case s.invalid:
		return
	case s.done:
		if !isJSONSpace(c) {
			s.invalid = true
		}
		return
	case !s.started:
		if isJSONSpace(c) {
			return
		}
		if c != '{' {
			s.invalid = true
			return
		}
		s.started, s.depth, s.expectKey = true, 1, true
		return
	case s.inString:
		s.stepString(c)
		return
	case s.val != valNone && s.stepValue(c):
		return
	}
	switch c {
	case '"':
		s.inString = true
		if s.depth == 1 && s.expectKey {
			s.inKey, s.expectKey, s.key = true, false, keyStart
		}
	case '{', '[':
		s.depth++
	case '}', ']':
		s.depth--
		if s.depth == 0 {
			s.done = true
		}
	case ',':
		s.expectKey = s.depth == 1
	case ':':
		if s.depth == 1 {
			if s.keyIsID {
				// Of several "id" members the last counts, as it does for
				// encoding/json, so each one starts over.
				s.hasID, s.val, s.num = false, valStart, 0
			}
			s.keyIsID = false
		}
	}
}

// stepValue reads c as part of an "id" value and reports whether it was
// consumed; one that ends the value is not, and is read as structure. A
// value that is not a plain unsigned integer (a string, null, a fraction, an
// exponent, a sign, a leading zero, trailing bytes, more than a uint64
// holds) leaves no id.
func (s *topLevelID) stepValue(c byte) bool {
	digit := c >= '0' && c <= '9'
	switch s.val {
	case valStart:
		switch {
		case isJSONSpace(c):
			return true
		case c == '0':
			s.val = valZero
			return true
		case digit:
			s.val, s.num = valDigits, uint64(c-'0')
			return true
		}
	case valZero, valDigits:
		switch {
		case digit && s.val == valDigits:
			d := uint64(c - '0')
			if s.num > (math.MaxUint64-d)/10 {
				break
			}
			s.num = s.num*10 + d
			return true
		case isJSONSpace(c):
			s.val = valAfter
			return true
		case c == ',' || c == '}':
			s.id, s.hasID = s.num, true
		}
	case valAfter:
		switch {
		case isJSONSpace(c):
			return true
		case c == ',' || c == '}':
			s.id, s.hasID = s.num, true
		}
	}
	s.val = valNone
	return false
}

func (s *topLevelID) stepString(c byte) {
	switch {
	case s.escaped:
		s.escaped = false
		if s.inKey {
			s.key = keySpoiled
		}
	case c == '\\':
		s.escaped = true
	case c == '"':
		s.inString = false
		if s.inKey {
			s.inKey = false
			s.keyIsID = s.key == keyD
		}
	case s.inKey:
		switch {
		case s.key == keyStart && c == 'i':
			s.key = keyI
		case s.key == keyI && c == 'd':
			s.key = keyD
		default:
			s.key = keySpoiled
		}
	}
}

func isJSONSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

// ID returns the bridge id the text carried, if it was one complete object
// whose last top-level "id" member held one.
func (s *topLevelID) ID() (uint64, bool) {
	if s.invalid || !s.done || !s.hasID {
		return 0, false
	}
	return s.id, true
}
