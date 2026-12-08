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

package p2plimits

import (
	"errors"
	"io"
	"net"
	"sync/atomic"
)

type resettableConn interface {
	Reset() error
}

type closeWriteConn interface {
	CloseWrite() error
}

// resetOnCloseConn wraps a gostream net.Conn so closing it before reaching
// io.EOF calls network.Stream.Reset() (sending yamux flagRST) instead of a
// write-only half-close (flagFIN). Without Reset, a remote HTTP handler
// writing >256 KiB past the yamux receive window blocks indefinitely after the
// caller cancels or closes the response body early.
type resetOnCloseConn struct {
	net.Conn
	readEOF atomic.Bool
}

// WrapResetOnClose wraps conn so closing before io.EOF resets the underlying
// stream when it implements Reset() error.
func WrapResetOnClose(conn net.Conn) net.Conn {
	if conn == nil {
		return nil
	}
	return &resetOnCloseConn{Conn: conn}
}

func (c *resetOnCloseConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, io.EOF) {
		c.readEOF.Store(true)
	}
	return n, err
}

func (c *resetOnCloseConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriteConn); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

func (c *resetOnCloseConn) Close() error {
	if !c.readEOF.Load() {
		if r, ok := c.Conn.(resettableConn); ok {
			return r.Reset()
		}
	}
	return c.Conn.Close()
}
