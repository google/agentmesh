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
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/identity"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/proto"
)

const (
	// acpCommandSessionLimit caps concurrent command-backed ACP subprocesses
	// per service, matching MCPService.commandSessionLimit so an authorized peer
	// cannot fork-bomb the host node.
	acpCommandSessionLimit   = 16
	acpChildCloseGraceTime   = 500 * time.Millisecond
	acpPostExitPipeDrainTime = 250 * time.Millisecond
	acpRevocationPollPeriod  = 10 * time.Second
)

// acpStreamDrainTimeout bounds how long HandleStreamPassThrough waits after
// closing our write half (FIN) for the remote client to read the final bytes
// and close its write half before closing the yamux stream. A var so tests can
// tighten it.
var acpStreamDrainTimeout = 1 * time.Second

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

	stopOnce sync.Once
	stopCh   chan struct{}
	stopMu   sync.Mutex
	stopped  bool
	activeWG sync.WaitGroup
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

func (s *ACPService) stopChan() <-chan struct{} {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	if s.stopCh == nil {
		s.stopCh = make(chan struct{})
		if s.stopped {
			close(s.stopCh)
		}
	}
	return s.stopCh
}

// Teardown signals all active command-backed /mesh/acp/1.0.0 streams to
// terminate their child process groups and release session slots promptly.
func (s *ACPService) Teardown() error {
	s.stopMu.Lock()
	s.stopped = true
	if s.stopCh == nil {
		s.stopCh = make(chan struct{})
	}
	ch := s.stopCh
	s.stopMu.Unlock()
	s.stopOnce.Do(func() { close(ch) })

	done := make(chan struct{})
	go func() {
		s.activeWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		logger.Warnw("[ACPService] Timed out waiting for active streams during Teardown", "service", s.info.GetName())
	}
	return s.baseService.Teardown()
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

	s.stopMu.Lock()
	if s.stopped {
		s.stopMu.Unlock()
		_ = stream.Reset()
		return
	}
	slots := s.sessionSlots()
	select {
	case slots <- struct{}{}:
	default:
		s.stopMu.Unlock()
		logger.Warnf("[ACPService] Refusing /mesh/acp/1.0.0 stream for %q from %s: max concurrent command sessions (%d) reached",
			s.info.GetName(), reqCtx.PeerID, cap(slots))
		_ = stream.Reset()
		return
	}
	s.activeWG.Add(1)
	s.stopMu.Unlock()
	defer func() {
		<-slots
		s.activeWG.Done()
	}()

	cmdSpec := cmdBackend.Command
	cmd := exec.Command(cmdSpec.Command[0], cmdSpec.Command[1:]...) // #nosec G204 -- operator-configured command backend
	cmd.Env = backendEnv(cmdSpec.Env)
	configureACPChildProcess(cmd)

	// Allocate explicit os.Pipe pairs so cmd.Wait() returns as soon as the
	// direct child exits and a setsid()-detached grandchild holding stdout or
	// stderr cannot pin one of the 16 command session slots indefinitely.
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		logger.Errorf("[ACPService] %s: stdin pipe: %v", s.info.GetName(), err)
		_ = stream.Reset()
		return
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		logger.Errorf("[ACPService] %s: stdout pipe: %v", s.info.GetName(), err)
		_ = stream.Reset()
		return
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		logger.Errorf("[ACPService] %s: stderr pipe: %v", s.info.GetName(), err)
		_ = stream.Reset()
		return
	}
	cmd.Stdin = stdinR
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW

	startErr := cmd.Start()
	_ = stdinR.Close()
	_ = stdoutW.Close()
	_ = stderrW.Close()
	if startErr != nil {
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stderrR.Close()
		logger.Errorf("[ACPService] %s: start command %q: %v", s.info.GetName(), cmdSpec.Command[0], startErr)
		_ = stream.Reset()
		return
	}

	logger.Infow("ACP pass-through stream started",
		"service", s.info.GetName(),
		"peer_id", reqCtx.PeerID.String(),
		"pid", cmd.Process.Pid,
	)

	// Wait on the direct child process immediately so exit detection does not
	// depend on detached grandchildren closing inherited pipe descriptors.
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	// Drain stderr so child logging never blocks the pipe.
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		_, _ = io.Copy(io.Discard, stderrR)
	}()

	doneWatch := make(chan struct{})
	var stopWatchOnce sync.Once
	stopWatch := func() { stopWatchOnce.Do(func() { close(doneWatch) }) }
	defer stopWatch()

	// Enforce live Biscuit/TAR expiration, peer/token revocation, and service
	// Teardown during long-lived streams.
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
			case <-s.stopChan():
				logger.Infow("ACP pass-through stream closed: service tearing down",
					"service", s.info.GetName(), "peer_id", reqCtx.PeerID.String())
				_ = stream.Reset()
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

	inDone := make(chan error, 1)
	outDone := make(chan struct{})

	go func() {
		_, err := io.Copy(stdinW, stream)
		_ = stdinW.Close()
		inDone <- err
	}()
	go func() {
		defer close(outDone)
		_, _ = io.Copy(stream, stdoutR)
		_ = stream.CloseWrite()
	}()

	waitForChildExit := func(alreadyExited bool) {
		defer reapACPChildGroup(cmd)
		if alreadyExited {
			return
		}
		select {
		case err := <-waitDone:
			logACPWaitErr(s.info.GetName(), err)
			return
		case <-time.After(acpChildCloseGraceTime):
		}
		signalACPChildGroup(cmd, false)
		select {
		case err := <-waitDone:
			logACPWaitErr(s.info.GetName(), err)
			return
		case <-time.After(acpChildCloseGraceTime):
		}
		signalACPChildGroup(cmd, true)
		logACPWaitErr(s.info.GetName(), <-waitDone)
	}

	drainPipesAfterExit := func() {
		select {
		case <-outDone:
		case <-s.stopChan():
			_ = stdoutR.Close()
			_ = stream.Reset()
		case <-time.After(acpPostExitPipeDrainTime):
			logger.Warnw("[ACPService] Child exited but stdout drain stalled (detached grandchild or full stream window); resetting stream and closing pipe",
				"service", s.info.GetName(), "peer_id", reqCtx.PeerID.String())
			_ = stdoutR.Close()
			_ = stream.Reset()
		}
		_ = stdoutR.Close()
		<-outDone

		select {
		case <-stderrDone:
		case <-time.After(acpPostExitPipeDrainTime):
		}
		_ = stderrR.Close()
		<-stderrDone
	}

	drainStreamForClient := func() {
		// After stream.CloseWrite() sends FIN, give the client a brief window
		// to finish reading final yamux frames and close its write half before
		// resetting the stream and closing stdinW so a stalled client or full
		// child stdin pipe cannot pin a command session slot indefinitely.
		select {
		case <-inDone:
			return
		case <-s.stopChan():
			_ = stream.Reset()
			_ = stdinW.Close()
		case <-time.After(acpStreamDrainTimeout):
			_ = stream.Reset()
			_ = stdinW.Close()
		}
		<-inDone
	}

	// Wait for client close, child exit, stdout EOF, or service teardown.
	select {
	case <-inDone:
		waitForChildExit(false)
		drainPipesAfterExit()
	case err := <-waitDone:
		logACPWaitErr(s.info.GetName(), err)
		drainPipesAfterExit()
		drainStreamForClient()
	case <-outDone:
		drainStreamForClient()
		waitForChildExit(false)
		drainPipesAfterExit()
	case <-s.stopChan():
		_ = stream.Reset()
		_ = stdinW.Close()
		waitForChildExit(false)
		drainPipesAfterExit()
		<-inDone
	}

	stopWatch()
}

func logACPWaitErr(serviceName string, err error) {
	if err == nil {
		return
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		logger.Debugf("[ACPService] %s wait error: %v", serviceName, err)
	}
}

type trackedACPStream struct {
	network.Stream
	unregister func()
}

func (s *trackedACPStream) Close() error {
	if s.unregister != nil {
		s.unregister()
	}
	return s.Stream.Close()
}

func (s *trackedACPStream) Reset() error {
	if s.unregister != nil {
		s.unregister()
	}
	return s.Stream.Reset()
}

// DialACPStream verifies targetPeer's identity, publish grant, and required
// labels, opens a raw /mesh/acp/1.0.0 bidirectional stream, completes the
// AuthFrame/AuthResponse handshake, and returns the authenticated stream ready
// for line-delimited ACP JSON-RPC pass-through.
func (n *AgentMeshNode) DialACPStream(ctx context.Context, targetPeer peer.ID, targetService string, requiredLabels map[string]string) (network.Stream, error) {
	if n.IsRestoreFrozen() {
		return nil, ErrRestoreGateFrozen
	}
	if err := n.VerifyProvider(ctx, targetPeer, requiredLabels, targetService); err != nil {
		return nil, err
	}

	canonicalSvc := api.CanonicalServiceKey(targetService)
	var flowRoles []api.FlowRole
	var taintLabels []string
	var allowedScopes []string
	if canonicalSvc != "" {
		allowedScopes = []string{canonicalSvc + "@" + targetPeer.String(), canonicalSvc}
		if attr, ok := CallerAttributionFromContext(ctx); ok && attr.TaintDomainID != 0 {
			var mErr error
			flowRoles, taintLabels, mErr = n.ensureRemoteServiceFlowMetadata(ctx, targetPeer, api.ServiceTypeStringACP, canonicalSvc)
			if mErr != nil {
				return nil, fmt.Errorf("resolving remote ACP flow metadata: %w", mErr)
			}
		} else {
			flowRoles, taintLabels = n.GetServiceFlowMetadataForPeer(targetPeer, canonicalSvc)
		}
	}

	biscuitBytes, domainID, hasLocalDomain, idErr := n.outboundBiscuitForTarget(ctx, canonicalSvc, flowRoles, allowedScopes, nil)
	if idErr != nil {
		if errors.Is(idErr, identity.ErrNotABiscuit) {
			biscuitBytes = n.GetOutboundRequestIdentity(ctx)
		} else {
			return nil, fmt.Errorf("preparing ACP outbound biscuit: %w", idErr)
		}
	}
	if len(biscuitBytes) == 0 {
		return nil, fmt.Errorf("empty identity biscuit")
	}
	if hasLocalDomain && len(flowRoles) > 0 {
		if err := n.taintCtrl.CheckOutboundFlow(domainID, flowRoles); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrAuthRejected, err)
		}
	}
	authStartedAt := time.Now()
	streamTags, tagErr := n.streamTagsForBiscuit(biscuitBytes, targetPeer)
	if tagErr != nil {
		if errors.Is(tagErr, identity.ErrNotABiscuit) {
			streamTags = tokenCacheTags{PeerIDs: []string{targetPeer.String()}}
		} else {
			return nil, fmt.Errorf("verifying outbound ACP biscuit tags: %w", tagErr)
		}
	}

	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	dialCtx = network.WithAllowLimitedConn(dialCtx, "acp")
	defer cancel()

	s, err := n.Host.NewStream(dialCtx, targetPeer, api.ACPProtocolID)
	if err != nil {
		return nil, fmt.Errorf("opening ACP stream to %s: %w", targetPeer, err)
	}

	var unreg func()
	if hasLocalDomain && len(flowRoles) > 0 {
		var regErr error
		unreg, regErr = n.taintCtrl.BeginOutboundFlow(domainID, flowRoles, &n.activeStreams, streamTags, func() {
			_ = s.Reset()
		})
		if regErr != nil {
			_ = s.Reset()
			return nil, fmt.Errorf("%w: %w", ErrAuthRejected, regErr)
		}
	} else {
		unreg = n.activeStreams.Register(streamTags, func() {
			_ = s.Reset()
		})
	}
	failStream := func(retErr error) (network.Stream, error) {
		if unreg != nil {
			unreg()
		}
		_ = s.Reset()
		return nil, retErr
	}

	if n.IsRestoreFrozen() {
		return failStream(ErrRestoreGateFrozen)
	}
	if n.isTokenCacheTagsRevoked(streamTags, authStartedAt, time.Now()) {
		return failStream(fmt.Errorf("%w: credential revoked or downgraded", ErrAuthRejected))
	}

	authBytes, err := proto.Marshal(&api.AuthFrame{
		Biscuit:        biscuitBytes,
		TargetService:  targetService,
		QuorumMinEpoch: n.quorumMinEpoch.Load(),
	})
	if err != nil {
		return failStream(err)
	}

	_ = s.SetDeadline(time.Now().Add(10 * time.Second))
	writer := msgio.NewVarintWriter(s)
	writeAuth := func() error { return writer.WriteMsg(authBytes) }
	if hasLocalDomain && len(flowRoles) > 0 {
		err = n.taintCtrl.GuardedOutboundWrite(domainID, flowRoles, writeAuth)
	} else {
		err = writeAuth()
	}
	if err != nil {
		return failStream(fmt.Errorf("writing ACP auth frame: %w", err))
	}

	reader := msgio.NewVarintReaderSize(s, 64*1024)
	msg, err := reader.ReadMsg()
	if err != nil {
		return failStream(fmt.Errorf("reading ACP auth response: %w", err))
	}
	var resp api.AuthResponse
	uErr := proto.Unmarshal(msg, &resp)
	reader.ReleaseMsg(msg)
	if uErr != nil {
		return failStream(fmt.Errorf("decoding ACP auth response: %w", uErr))
	}
	if !resp.Success {
		return failStream(fmt.Errorf("%w: %s", ErrAuthRejected, resp.Error))
	}
	if err := n.checkPeerQuorumMinEpoch(resp.GetQuorumMinEpoch()); err != nil {
		return failStream(fmt.Errorf("%w: %v", ErrAuthRejected, err))
	}
	_ = s.SetDeadline(time.Time{})
	if hasLocalDomain && len(flowRoles) > 0 {
		return &taintGuardedStream{
			Stream:      s,
			ctrl:        &n.taintCtrl,
			streams:     &n.activeStreams,
			domainID:    domainID,
			flowRoles:   flowRoles,
			taintLabels: taintLabels,
			opts:        n.inboundVerifyOptions(),
			unregister:  unreg,
		}, nil
	}
	return &trackedACPStream{Stream: s, unregister: unreg}, nil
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
