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
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/proto"
)

const (
	// acpCommandSessionLimit caps concurrent command-backed ACP subprocesses
	// per service, matching MCPService.commandSessionLimit so an authorized peer
	// cannot fork-bomb the host node.
	acpCommandSessionLimit  = 16
	acpChildCloseGraceTime  = 500 * time.Millisecond
	acpRevocationPollPeriod = 10 * time.Second
)

// ACPService is a thin, protocol-agnostic pass-through service for Agent Client
// Protocol (ACP) endpoints inside the mesh, mirroring MCPService and A2AService:
//   - URL backends (target_url) reverse-proxy HTTP/SSE traffic over /libp2p-http
//     (for example to a standalone agentmesh-acp supervisor or ACP daemon).
//   - Command backends (command) spawn a bounded subprocess per authenticated
//     /mesh/acp/1.0.0 stream and pipe raw stdin/stdout bytes bidirectionally
//     without absorbing ACP protocol state into agentmesh-node.
type ACPService struct {
	baseService

	sessionsOnce sync.Once
	sessions     chan struct{}
}

var (
	_ Service          = (*ACPService)(nil)
	_ acpStreamHandler = (*ACPService)(nil)
)

// ExternalIngressAllowed enforces redundant defense-in-depth refusing external
// router HTTP ingress exposure for ACP services.
func (s *ACPService) ExternalIngressAllowed() bool { return false }

func (s *ACPService) sessionSlots() chan struct{} {
	s.sessionsOnce.Do(func() {
		if s.sessions == nil {
			s.sessions = make(chan struct{}, acpCommandSessionLimit)
		}
	})
	return s.sessions
}

// Init configures the ingress handler for the ACP backend.
func (s *ACPService) Init(_ context.Context) error {
	switch x := s.backend.(type) {
	case *api.RegisterServiceRequest_TargetUrl:
		p, err := newReverseProxy(x.TargetUrl)
		if err != nil {
			return err
		}
		// Flush SSE chunks immediately for ACP HTTP+SSE backends.
		p.FlushInterval = -1
		s.handler = p
		return nil
	case *api.RegisterServiceRequest_Command:
		if x.Command == nil || len(x.Command.Command) == 0 {
			return fmt.Errorf("missing command for command-backed ACP service %q", s.info.GetName())
		}
		s.handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "command-backed ACP services use /mesh/acp/1.0.0 streams", http.StatusMethodNotAllowed)
		})
		return nil
	default:
		return fmt.Errorf("unsupported backend type %T for ACPService", s.backend)
	}
}

// HandleStreamPassThrough spawns the configured ACP command backend and pipes
// raw stdin/stdout bytes bidirectionally over an authenticated /mesh/acp/1.0.0
// stream until either side closes, the caller's credential expires, or the peer
// is revoked.
func (s *ACPService) HandleStreamPassThrough(stream network.Stream, reqCtx RequestContext, checkRevoked func() error) {
	defer func() {
		if err := stream.Close(); err != nil {
			logger.Debugf("[ACPService] Failed closing stream for %s: %v", s.info.GetName(), err)
		}
	}()

	cmdBackend, ok := s.backend.(*api.RegisterServiceRequest_Command)
	if !ok || cmdBackend.Command == nil || len(cmdBackend.Command.Command) == 0 {
		logger.Warnf("[ACPService] Refusing /mesh/acp/1.0.0 stream for URL-backed service %q from %s (use /libp2p-http)",
			s.info.GetName(), reqCtx.PeerID)
		_ = stream.Reset()
		return
	}

	slots := s.sessionSlots()
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		logger.Warnf("[ACPService] Refusing /mesh/acp/1.0.0 stream for %q from %s: max concurrent command sessions (%d) reached",
			s.info.GetName(), reqCtx.PeerID, cap(slots))
		_ = stream.Reset()
		return
	}

	cmdSpec := cmdBackend.Command
	cmd := exec.Command(cmdSpec.Command[0], cmdSpec.Command[1:]...) // #nosec G204 -- operator-configured command backend
	cmd.Env = backendEnv(cmdSpec.Env)
	configureACPChildProcess(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		logger.Errorf("[ACPService] %s: stdin pipe: %v", s.info.GetName(), err)
		_ = stream.Reset()
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		logger.Errorf("[ACPService] %s: stdout pipe: %v", s.info.GetName(), err)
		_ = stream.Reset()
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		logger.Errorf("[ACPService] %s: stderr pipe: %v", s.info.GetName(), err)
		_ = stream.Reset()
		return
	}

	if err := cmd.Start(); err != nil {
		logger.Errorf("[ACPService] %s: start command %q: %v", s.info.GetName(), cmdSpec.Command[0], err)
		_ = stream.Reset()
		return
	}

	logger.Infow("ACP pass-through stream started",
		"service", s.info.GetName(),
		"peer_id", reqCtx.PeerID.String(),
		"pid", cmd.Process.Pid,
	)

	// Drain stderr so child logging never blocks the pipe.
	var stderrWG sync.WaitGroup
	stderrWG.Add(1)
	go func() {
		defer stderrWG.Done()
		_, _ = io.Copy(io.Discard, stderr)
	}()

	doneWatch := make(chan struct{})
	var stopWatchOnce sync.Once
	stopWatch := func() { stopWatchOnce.Do(func() { close(doneWatch) }) }
	defer stopWatch()

	// Enforce live Biscuit/TAR expiration and peer revocation during long-lived streams.
	if !reqCtx.EffectiveExp.IsZero() || checkRevoked != nil {
		go func() {
			var expC <-chan time.Time
			if !reqCtx.EffectiveExp.IsZero() {
				d := time.Until(reqCtx.EffectiveExp)
				if d <= 0 {
					logger.Warnw("ACP pass-through stream closed: caller credential expired",
						"service", s.info.GetName(), "peer_id", reqCtx.PeerID.String())
					_ = stream.Reset()
					return
				}
				timer := time.NewTimer(d)
				defer timer.Stop()
				expC = timer.C
			}
			var revTicker *time.Ticker
			var revC <-chan time.Time
			if checkRevoked != nil {
				revTicker = time.NewTicker(acpRevocationPollPeriod)
				defer revTicker.Stop()
				revC = revTicker.C
			}
			for {
				select {
				case <-doneWatch:
					return
				case <-expC:
					logger.Warnw("ACP pass-through stream closed: caller credential expired",
						"service", s.info.GetName(), "peer_id", reqCtx.PeerID.String())
					_ = stream.Reset()
					return
				case <-revC:
					if err := checkRevoked(); err != nil {
						logger.Warnw("ACP pass-through stream closed: caller revoked",
							"service", s.info.GetName(), "peer_id", reqCtx.PeerID.String(), "error", err.Error())
						_ = stream.Reset()
						return
					}
				}
			}
		}()
	}

	inDone := make(chan error, 1)
	outDone := make(chan error, 1)

	go func() {
		_, err := io.Copy(stdin, stream)
		_ = stdin.Close()
		inDone <- err
	}()
	go func() {
		_, err := io.Copy(stream, stdout)
		_ = stream.CloseWrite()
		outDone <- err
	}()

	// Wait for either direction to finish, then tear down the remaining leg cleanly.
	select {
	case <-inDone:
		// Client closed write side; give child a brief grace period to flush final stdout.
		select {
		case <-outDone:
		case <-time.After(acpChildCloseGraceTime):
			signalACPChildGroup(cmd, false)
			select {
			case <-outDone:
			case <-time.After(acpChildCloseGraceTime):
				signalACPChildGroup(cmd, true)
				<-outDone
			}
		}
	case <-outDone:
		// Child closed stdout; close stream so the inbound copier exits promptly.
		_ = stream.Close()
		<-inDone
	}

	stopWatch()
	waitDone := make(chan error, 1)
	go func() {
		stderrWG.Wait()
		waitDone <- cmd.Wait()
	}()
	select {
	case err := <-waitDone:
		if err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				logger.Debugf("[ACPService] %s wait error: %v", s.info.GetName(), err)
			}
		}
	case <-time.After(acpChildCloseGraceTime):
		signalACPChildGroup(cmd, true)
		<-waitDone
	}
}

// DialACPStream verifies targetPeer's identity, publish grant, and required
// labels, opens a raw /mesh/acp/1.0.0 bidirectional stream, completes the
// AuthFrame/AuthResponse handshake, and returns the authenticated stream ready
// for line-delimited ACP JSON-RPC pass-through.
func (n *AgentMeshNode) DialACPStream(ctx context.Context, targetPeer peer.ID, targetService string, requiredLabels map[string]string) (network.Stream, error) {
	if err := n.VerifyProvider(ctx, targetPeer, requiredLabels, targetService); err != nil {
		return nil, err
	}

	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	dialCtx = network.WithAllowLimitedConn(dialCtx, "acp")
	defer cancel()

	s, err := n.Host.NewStream(dialCtx, targetPeer, api.ACPProtocolID)
	if err != nil {
		return nil, fmt.Errorf("opening ACP stream to %s: %w", targetPeer, err)
	}

	biscuitBytes := n.GetRequestIdentity(ctx)
	if len(biscuitBytes) == 0 && n.Store != nil {
		biscuitBytes, err = n.Store.LoadIdentity()
		if err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("loading identity biscuit: %w", err)
		}
	}
	if len(biscuitBytes) == 0 {
		_ = s.Close()
		return nil, fmt.Errorf("empty identity biscuit")
	}

	authBytes, err := proto.Marshal(&api.AuthFrame{
		Biscuit:       biscuitBytes,
		TargetService: targetService,
	})
	if err != nil {
		_ = s.Close()
		return nil, err
	}

	_ = s.SetDeadline(time.Now().Add(10 * time.Second))
	writer := msgio.NewVarintWriter(s)
	if err := writer.WriteMsg(authBytes); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("writing ACP auth frame: %w", err)
	}

	reader := msgio.NewVarintReaderSize(s, 64*1024)
	msg, err := reader.ReadMsg()
	if err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("reading ACP auth response: %w", err)
	}
	var resp api.AuthResponse
	uErr := proto.Unmarshal(msg, &resp)
	reader.ReleaseMsg(msg)
	if uErr != nil {
		_ = s.Close()
		return nil, fmt.Errorf("decoding ACP auth response: %w", uErr)
	}
	if !resp.Success {
		_ = s.Close()
		return nil, fmt.Errorf("%w: %s", ErrAuthRejected, resp.Error)
	}
	_ = s.SetDeadline(time.Time{})
	return s, nil
}

// InProcessACPService wraps an in-process HTTP/SSE ACP handler (such as
// internal/acp.Supervisor) as a private mesh-internal Service without coupling
// internal/node to ACP supervisor internals. Teardown is a no-op so live coding
// agent processes survive DetachMesh/HotAttach; Close permanently shuts it down.
type InProcessACPService struct {
	info    *api.ServiceInfo
	handler http.Handler
	closeFn func() error
}

var (
	_ Service             = (*InProcessACPService)(nil)
	_ ExternalIngressGate = (*InProcessACPService)(nil)
)

// NewInProcessACPService creates a private mesh-internal ACP service backed by
// an in-process http.Handler.
func NewInProcessACPService(name, description string, handler http.Handler, closeFn func() error) *InProcessACPService {
	if description == "" {
		description = "Agent Client Protocol (ACP) service"
	}
	return &InProcessACPService{
		info: &api.ServiceInfo{
			Type:        api.ServiceType_SERVICE_TYPE_ACP,
			Name:        name,
			Description: description,
		},
		handler: handler,
		closeFn: closeFn,
	}
}

func (s *InProcessACPService) Info() *api.ServiceInfo       { return s.info }
func (s *InProcessACPService) Init(context.Context) error   { return nil }
func (s *InProcessACPService) Handler() http.Handler        { return s.handler }
func (s *InProcessACPService) ExternalIngressAllowed() bool { return false }
func (s *InProcessACPService) Teardown() error              { return nil }
func (s *InProcessACPService) Close() error {
	if s.closeFn != nil {
		return s.closeFn()
	}
	return nil
}

// ACPController is an optional operator-plane controller registered onto
// GatewayRuntime by cmd/agentmesh-node so internal/node never imports internal/acp.
type ACPController interface {
	Status(ctx context.Context) *api.ACPStatusResponse
	Serve(ctx context.Context, req *api.ACPServeRequest) (*api.ACPServeResponse, error)
	HasService(name string) bool
	Unregister(ctx context.Context, name string) error
	Pair(ctx context.Context, req *api.ACPPairRequest) (*api.ACPPairResponse, error)
	AttachToNode(n *AgentMeshNode)
	Close() error
}
