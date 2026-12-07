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

package router

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/agentmesh/internal/logging"
	golog "github.com/ipfs/go-log/v2"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// A router forgets a peer when its last connection closes. For a peer that
// had authenticated, the operator reads that in the log, with how long the
// connection lasted; a peer that never authenticated leaves no line.
func TestRouterLogsWhenAnAuthenticatedPeerDisconnects(t *testing.T) {
	prev := golog.GetConfig()
	logging.Setup(logging.Options{RingBuffer: true})
	t.Cleanup(func() { golog.SetupLogging(prev) })

	r, _ := newGatedRouter(t)
	closed := make(chan peer.ID, 4)
	r.Host.Network().Notify(&network.NotifyBundle{
		DisconnectedF: func(_ network.Network, c network.Conn) {
			r.connectionClosed(c)
			closed <- c.RemotePeer()
		},
	})
	member := newClient(t, r)
	stranger := newClient(t, r)
	r.authenticatedPeers.Store(member.ID(), time.Now().Add(time.Hour))

	for _, c := range []host.Host{member, stranger} {
		if err := c.Close(); err != nil {
			t.Fatalf("closing %s: %v", c.ID(), err)
		}
	}
	pending := map[peer.ID]bool{member.ID(): true, stranger.ID(): true}
	deadline := time.After(5 * time.Second)
	for len(pending) > 0 {
		select {
		case p := <-closed:
			delete(pending, p)
		case <-deadline:
			t.Fatalf("the router never saw these peers disconnect: %v", pending)
		}
	}

	if _, admitted := r.AdmittedUntil(member.ID()); admitted {
		t.Errorf("the disconnected member %s is still admitted", member.ID())
	}
	var memberLines, strangerLines int
	for _, line := range logging.RecentLogs() {
		if !strings.Contains(line, "disconnected: its last connection closed") {
			continue
		}
		if strings.Contains(line, member.ID().String()) {
			memberLines++
		}
		if strings.Contains(line, stranger.ID().String()) {
			strangerLines++
		}
	}
	if memberLines != 1 || strangerLines != 0 {
		t.Fatalf("disconnect log lines: got %d for the member and %d for the stranger, want 1 and 0; recent logs:\n%s",
			memberLines, strangerLines, strings.Join(logging.RecentLogs(), "\n"))
	}
}

// libp2p sends each connection's close notification from its own goroutine,
// so a peer whose connections close together reaches connectionClosed once
// per connection with none left. The operator still reads one line.
func TestRouterLogsOneDisconnectWhenCloseNotificationsRace(t *testing.T) {
	prev := golog.GetConfig()
	logging.Setup(logging.Options{RingBuffer: true})
	t.Cleanup(func() { golog.SetupLogging(prev) })

	r, _ := newGatedRouter(t)
	member := newClient(t, r)
	conns := r.Host.Network().ConnsToPeer(member.ID())
	if len(conns) == 0 {
		t.Fatalf("the router holds no connection to %s", member.ID())
	}
	r.authenticatedPeers.Store(member.ID(), time.Now().Add(time.Hour))
	if err := member.Close(); err != nil {
		t.Fatalf("closing %s: %v", member.ID(), err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(r.Host.Network().ConnsToPeer(member.ID())) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the router still holds a connection to %s", member.ID())
		}
		time.Sleep(10 * time.Millisecond)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			<-start
			r.connectionClosed(conns[0])
		})
	}
	close(start)
	wg.Wait()

	var lines int
	for _, line := range logging.RecentLogs() {
		if strings.Contains(line, "disconnected: its last connection closed") && strings.Contains(line, member.ID().String()) {
			lines++
		}
	}
	if lines != 1 {
		t.Fatalf("disconnect log lines for %s: got %d, want 1", member.ID(), lines)
	}
}
