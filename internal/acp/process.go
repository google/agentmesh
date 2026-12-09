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

package acp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/version"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const (
	maxJSONRPCLineBytes      = 8 * 1024 * 1024 // 8 MiB to accommodate large file diffs
	maxStderrLineBytes       = 8 * 1024
	maxStderrEvents          = 200
	initHandshakeTimeout     = 30 * time.Second
	subscriberBufferSize     = 256
	maxSubscribersPerSession = 32
	maxPendingPermissions    = 32
	stdinWriteQueueSize      = 64
	defaultCloseGraceTime    = 2 * time.Second
	postExitPipeDrainTimeout = 250 * time.Millisecond
)

var (
	// ErrMethodNotAllowed indicates a client tried to invoke a forbidden or
	// lifecycle-bypassing JSON-RPC method (such as session/new or initialize)
	// directly through SendRPC.
	ErrMethodNotAllowed = errors.New("ACP RPC method not allowed")

	// allowedSessionRPCMethods strictly confines client JSON-RPC calls to
	// in-session steering methods; session creation, loading, and capability
	// negotiation happen exclusively through the supervisor's validated API.
	allowedSessionRPCMethods = map[string]bool{
		"session/prompt":            true,
		"session/cancel":            true,
		"session/set_mode":          true,
		"session/set_model":         true,
		"session/set_config_option": true,
	}

	acpEventsDroppedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "agentmesh_acp_events_dropped_total",
		Help: "Total live ACP events dropped because a remote subscriber fell behind (replayable via after_seq).",
	}, []string{"reason"})
)

// GatewaySession holds ephemeral capability-scoped local gateway credentials
// minted for one supervised ACP child process.
type GatewaySession struct {
	WrapSessionID string
	LLMToken      string
	ProxyToken    string
	GatewayURL    string
	EffectiveMode api.GatewayMode
}

// GatewayHook decouples internal/acp from internal/node so the supervisor can
// mint wrap sessions, bind child PIDs to the operator.sock guard, switch routes
// mid-session, query usage stats, and revoke credentials on child exit without
// import cycles.
type GatewayHook interface {
	CreateSession(ctx context.Context, client, cwd string, mode api.GatewayMode, pinnedProvider, pinnedModel string, allowRemoteMCPTools bool) (*GatewaySession, error)
	BeginSpawn() func()
	BindPID(wrapSessionID string, pid int) error
	UpdateRoute(wrapSessionID string, mode api.GatewayMode, provider, model string, clearOverride bool) (api.GatewayMode, string, string, error)
	RevokeSession(wrapSessionID string)
	GatewayInfo(ctx context.Context) (mode api.GatewayMode, providers []string, meshModels []string)
	GatewayUsage(ctx context.Context, window string) (*api.GatewayStatsResponse, error)
	BuildEnv(baseEnv []string, client, gwURL, wrapSessionID, llmToken, proxyToken string) []string
}

type pendingPermission struct {
	id        string
	rawRPCID  json.RawMessage
	perm      *PendingPermission
	createdAt time.Time
}

type inflightCall struct {
	ch       chan json.RawMessage
	origID   json.RawMessage
	isPrompt bool
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

type stdinWriteReq struct {
	line []byte
	err  chan error
}

// SupervisedSession manages one live coding-agent subprocess speaking ACP
// JSON-RPC 2.0 over stdin/stdout pipes, decoupled from remote client connections.
type SupervisedSession struct {
	sessionID   string
	serviceName string
	agent       ResolvedAgent
	cwd         string
	store       *Store
	notifier    *Notifier
	gateway     GatewayHook
	onChange    func()       // optional metrics/state refresh callback
	onExit      func(string) // optional callback when process exits

	cmd            *exec.Cmd
	stdin          io.WriteCloser
	stdinCh        chan stdinWriteReq
	stdinStop      chan struct{}
	stdinStopOnce  sync.Once
	stdinCloseOnce sync.Once
	stdinDone      chan struct{}

	notifyCtx    context.Context
	notifyCancel context.CancelFunc

	mu              sync.RWMutex
	acpSessionID    string
	title           string
	status          SessionStatus
	gatewayMode     api.GatewayMode
	activeProvider  string
	activeModel     string
	wrapSessionID   string
	lastSeq         uint64
	exitCode        int32
	errorMessage    string
	createdAt       time.Time
	updatedAt       time.Time
	supportsHTTPMCP bool
	initResultJSON  string
	newResultJSON   string
	closed          bool
	closingByUser   bool
	stderrCount     int

	nextWireID   int64
	inflight     map[string]*inflightCall
	pendingPerms map[string]*pendingPermission

	// eventMu serializes SQLite seq assignment with live subscriber fan-out so
	// subscribers never observe out-of-order sequence numbers.
	eventMu sync.Mutex

	subMu       sync.Mutex
	subscribers map[uint64]chan *Event
	nextSubID   uint64
	subsClosed  bool

	doneCh chan struct{}
}

type spawnParams struct {
	sessionID           string
	serviceName         string
	agent               ResolvedAgent
	cwd                 string
	title               string
	gatewayMode         api.GatewayMode
	pinnedProvider      string
	pinnedModel         string
	allowRemoteMCPTools bool
	store               *Store
	notifier            *Notifier
	gateway             GatewayHook
	onChange            func()
	onExit              func(string)
}

func spawnSupervisedSession(ctx context.Context, p spawnParams) (*SupervisedSession, error) {
	now := time.Now().UTC()
	if p.sessionID == "" {
		p.sessionID = randomPrefixedID("acp_")
	}
	if p.title == "" {
		p.title = p.agent.Name + " · " + shortPathTail(p.cwd)
	}

	var gwSess *GatewaySession
	if p.gateway != nil {
		var err error
		gwSess, err = p.gateway.CreateSession(ctx, p.agent.Client, p.cwd, p.gatewayMode, p.pinnedProvider, p.pinnedModel, p.allowRemoteMCPTools)
		if err != nil {
			return nil, fmt.Errorf("creating gateway wrap session: %w", err)
		}
	}

	cleanupWrap := func() {
		if p.gateway != nil && gwSess != nil && gwSess.WrapSessionID != "" {
			p.gateway.RevokeSession(gwSess.WrapSessionID)
		}
	}

	bin := p.agent.Command
	if p.agent.Resolved != "" {
		bin = p.agent.Resolved
	}
	cmd := exec.Command(bin, p.agent.Args...) // #nosec G204 -- operator-configured or detected ACP agent binary
	cmd.Dir = p.cwd
	configureChildProcess(cmd)

	baseEnv := os.Environ()
	if p.gateway != nil && gwSess != nil {
		baseEnv = p.gateway.BuildEnv(baseEnv, p.agent.Client, gwSess.GatewayURL, gwSess.WrapSessionID, gwSess.LLMToken, gwSess.ProxyToken)
	} else {
		baseEnv = scrubFallbackChildEnv(baseEnv)
	}
	baseEnv = mergeAgentEnv(baseEnv, p.agent.Env)
	cmd.Env = baseEnv

	// Allocate explicit os.Pipe pairs instead of cmd.StdoutPipe/StderrPipe so
	// cmd.Wait() returns as soon as the direct child exits and cannot hang on a
	// setsid()-detached grandchild that inherited stdout/stderr descriptors.
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		cleanupWrap()
		return nil, fmt.Errorf("creating stdin pipe: %w", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		cleanupWrap()
		return nil, fmt.Errorf("creating stdout pipe: %w", err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		cleanupWrap()
		return nil, fmt.Errorf("creating stderr pipe: %w", err)
	}
	cmd.Stdin = stdinR
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW

	closeParentPipes := func() {
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stderrR.Close()
	}

	// Gate operator.sock while the child starts so there is zero window between
	// cmd.Start() and BindPID() where a child can reach operator.sock.
	var endSpawn func()
	if p.gateway != nil {
		endSpawn = p.gateway.BeginSpawn()
	}
	startErr := cmd.Start()
	// Always close child-side pipe descriptors in the parent once Start returns.
	_ = stdinR.Close()
	_ = stdoutW.Close()
	_ = stderrW.Close()
	if startErr != nil {
		if endSpawn != nil {
			endSpawn()
		}
		closeParentPipes()
		cleanupWrap()
		return nil, fmt.Errorf("starting ACP agent %q: %w", p.agent.ID, startErr)
	}

	// Fail closed: bind child PID to operator.sock guard BEFORE releasing the
	// spawn gate or sending any prompt/handshake.
	if p.gateway != nil && gwSess != nil && gwSess.WrapSessionID != "" {
		if err := p.gateway.BindPID(gwSess.WrapSessionID, cmd.Process.Pid); err != nil {
			if endSpawn != nil {
				endSpawn()
			}
			closeParentPipes()
			signalChildGroup(cmd, true)
			_ = cmd.Wait()
			cleanupWrap()
			return nil, fmt.Errorf("binding ACP child PID %d to operator guard: %w", cmd.Process.Pid, err)
		}
	}
	if endSpawn != nil {
		endSpawn()
	}

	effMode := p.gatewayMode
	wrapID := ""
	if gwSess != nil {
		effMode = gwSess.EffectiveMode
		wrapID = gwSess.WrapSessionID
	}

	notifyCtx, notifyCancel := context.WithCancel(context.Background())

	s := &SupervisedSession{
		sessionID:      p.sessionID,
		serviceName:    p.serviceName,
		agent:          p.agent,
		cwd:            p.cwd,
		store:          p.store,
		notifier:       p.notifier,
		gateway:        p.gateway,
		onChange:       p.onChange,
		onExit:         p.onExit,
		cmd:            cmd,
		stdin:          stdinW,
		stdinCh:        make(chan stdinWriteReq, stdinWriteQueueSize),
		stdinStop:      make(chan struct{}),
		stdinDone:      make(chan struct{}),
		notifyCtx:      notifyCtx,
		notifyCancel:   notifyCancel,
		title:          p.title,
		status:         SessionStatusStarting,
		gatewayMode:    effMode,
		activeProvider: p.pinnedProvider,
		activeModel:    p.pinnedModel,
		wrapSessionID:  wrapID,
		createdAt:      now,
		updatedAt:      now,
		inflight:       make(map[string]*inflightCall),
		pendingPerms:   make(map[string]*pendingPermission),
		subscribers:    make(map[uint64]chan *Event),
		doneCh:         make(chan struct{}),
	}

	if err := s.persistMetadata(); err != nil {
		notifyCancel()
		closeParentPipes()
		signalChildGroup(cmd, true)
		_ = cmd.Wait()
		cleanupWrap()
		return nil, fmt.Errorf("persisting initial ACP session: %w", err)
	}

	// Dedicated stdin writer goroutine owns s.stdin exclusively so a blocked
	// pipe write can never stall readStdoutLoop or Close().
	go s.stdinWriterLoop()

	// Start stdout/stderr readers and reaper goroutine. Waiting on cmd.Wait()
	// first and bounding post-exit pipe draining ensures a detached setsid()
	// grandchild inheriting stdout/stderr cannot hang Close() indefinitely.
	var ioWG sync.WaitGroup
	ioWG.Add(2)
	go func() {
		defer ioWG.Done()
		s.readStdoutLoop(stdoutR)
	}()
	go func() {
		defer ioWG.Done()
		s.readStderrLoop(stderrR)
	}()
	go func() {
		s.reapProcess(&ioWG, stdoutR, stderrR)
	}()

	// Run ACP initialize (+ optional authenticate) + session/new handshakes.
	initCtx, initCancel := context.WithTimeout(ctx, initHandshakeTimeout)
	defer initCancel()
	if err := s.performHandshake(initCtx, gwSess); err != nil {
		_ = s.Close()
		return nil, err
	}

	s.setStatus(SessionStatusIdle, "")
	return s, nil
}

func scrubFallbackChildEnv(baseEnv []string) []string {
	out := make([]string, 0, len(baseEnv))
	for _, kv := range baseEnv {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(k), "AGENTMESH_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func mergeAgentEnv(baseEnv []string, overrides map[string]string) []string {
	if len(overrides) == 0 {
		return baseEnv
	}
	out := make([]string, 0, len(baseEnv)+len(overrides))
	for _, kv := range baseEnv {
		k, _, ok := strings.Cut(kv, "=")
		if ok {
			if _, replaced := overrides[k]; replaced {
				continue
			}
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		if strings.TrimSpace(k) != "" {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func (s *SupervisedSession) performHandshake(ctx context.Context, gwSess *GatewaySession) error {
	// 1. ACP initialize: advertise fs=false and terminal=false so the agent
	// operates directly inside the allowed workspace on the remote box rather
	// than trying to issue callbacks back to a mobile PWA.
	clientCaps := map[string]any{
		"fs": map[string]any{
			"readTextFile":  false,
			"writeTextFile": false,
		},
		"terminal": false,
	}
	if gwSess != nil && gwSess.GatewayURL != "" {
		clientCaps["auth"] = map[string]any{
			"_meta": map[string]any{
				"gateway": true,
			},
		}
	}

	initReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      "init-1",
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion":    1,
			"clientCapabilities": clientCaps,
			"clientInfo": map[string]any{
				"name":    "agentmesh-node",
				"version": version.String(),
			},
		},
	}
	initBytes, _ := json.Marshal(initReq)
	initRespRaw, err := s.callChild(ctx, initBytes, false)
	if err != nil {
		return fmt.Errorf("ACP initialize failed: %w", err)
	}
	var initEnv rpcEnvelope
	if err := json.Unmarshal(initRespRaw, &initEnv); err != nil {
		return fmt.Errorf("parsing ACP initialize response: %w", err)
	}
	if len(initEnv.Error) > 0 && string(initEnv.Error) != "null" {
		return fmt.Errorf("ACP initialize error: %s", string(initEnv.Error))
	}

	var initResult struct {
		AgentCapabilities struct {
			MCPCapabilities struct {
				HTTP bool `json:"http"`
			} `json:"mcpCapabilities"`
		} `json:"agentCapabilities"`
		AuthMethods []struct {
			ID string `json:"id"`
		} `json:"authMethods"`
	}
	if len(initEnv.Result) > 0 {
		_ = json.Unmarshal(initEnv.Result, &initResult)
	}

	// 2. ACP session/new: always pass cwd and mcpServers array; inject the local
	// Agent Mesh HTTP MCP server when the agent advertises HTTP MCP support and
	// gateway credentials are available.
	mcpServers := make([]map[string]any, 0, 1)
	if initResult.AgentCapabilities.MCPCapabilities.HTTP && gwSess != nil && gwSess.GatewayURL != "" && gwSess.LLMToken != "" {
		mcpServers = append(mcpServers, map[string]any{
			"type": "http",
			"name": "agentmesh",
			"url":  strings.TrimRight(gwSess.GatewayURL, "/") + "/mcp",
			"headers": []map[string]string{
				{
					"name":  api.HeaderMeshAuthentication,
					"value": "Bearer " + gwSess.LLMToken,
				},
			},
		})
	}

	callSessionNew := func(id string) (*rpcEnvelope, error) {
		newReq := map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "session/new",
			"params": map[string]any{
				"cwd":        s.cwd,
				"mcpServers": mcpServers,
			},
		}
		newBytes, _ := json.Marshal(newReq)
		newRespRaw, err := s.callChild(ctx, newBytes, false)
		if err != nil {
			return nil, fmt.Errorf("ACP session/new failed: %w", err)
		}
		var newEnv rpcEnvelope
		if err := json.Unmarshal(newRespRaw, &newEnv); err != nil {
			return nil, fmt.Errorf("parsing ACP session/new response: %w", err)
		}
		return &newEnv, nil
	}

	// When gateway auth is advertised explicitly (e.g. agy acp), authenticate up front
	// so prior interactive CLI login state does not bypass the local gateway.
	methodIDs := make([]string, 0, len(initResult.AuthMethods))
	for _, am := range initResult.AuthMethods {
		if id := strings.TrimSpace(am.ID); id != "" {
			methodIDs = append(methodIDs, id)
		}
	}
	didAuth := false
	if gwSess != nil && gwSess.GatewayURL != "" {
		if gwAuthID := selectPreferredGatewayAuthMethod(methodIDs); gwAuthID != "" {
			if err := s.callAuthenticate(ctx, gwAuthID); err != nil {
				logger.Debugw("ACP upfront gateway authenticate skipped", "session_id", s.sessionID, "method_id", gwAuthID, "error", err.Error())
			} else {
				didAuth = true
			}
		}
	}

	newEnv, err := callSessionNew("new-1")
	if err != nil {
		return err
	}
	if len(newEnv.Error) > 0 && string(newEnv.Error) != "null" {
		if !didAuth && isAuthRequiredRPCError(newEnv.Error) {
			if fallbackID := selectFallbackAPIKeyAuthMethod(methodIDs); fallbackID != "" {
				if authErr := s.callAuthenticate(ctx, fallbackID); authErr == nil {
					newEnv, err = callSessionNew("new-2")
					if err != nil {
						return err
					}
				}
			}
		}
	}
	if len(newEnv.Error) > 0 && string(newEnv.Error) != "null" {
		return fmt.Errorf("ACP session/new error: %s", string(newEnv.Error))
	}

	var newResult struct {
		SessionID string `json:"sessionId"`
	}
	if len(newEnv.Result) > 0 {
		_ = json.Unmarshal(newEnv.Result, &newResult)
	}
	if strings.TrimSpace(newResult.SessionID) == "" {
		return fmt.Errorf("ACP session/new returned empty sessionId")
	}

	s.mu.Lock()
	s.acpSessionID = newResult.SessionID
	s.supportsHTTPMCP = initResult.AgentCapabilities.MCPCapabilities.HTTP
	s.initResultJSON = string(initEnv.Result)
	s.newResultJSON = string(newEnv.Result)
	s.updatedAt = time.Now().UTC()
	s.mu.Unlock()

	if err := s.persistMetadata(); err != nil {
		return err
	}
	if s.store != nil {
		_ = s.store.UpdateSessionHandshake(s.sessionID, string(initEnv.Result), string(newEnv.Result))
	}
	return nil
}

func (s *SupervisedSession) callAuthenticate(ctx context.Context, methodID string) error {
	authReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      "auth-1",
		"method":  "authenticate",
		"params": map[string]any{
			"methodId": methodID,
		},
	})
	respRaw, err := s.callChild(ctx, authReq, false)
	if err != nil {
		return err
	}
	var env rpcEnvelope
	if err := json.Unmarshal(respRaw, &env); err != nil {
		return err
	}
	if len(env.Error) > 0 && string(env.Error) != "null" {
		return fmt.Errorf("authenticate(%s) error: %s", methodID, string(env.Error))
	}
	return nil
}

func selectPreferredGatewayAuthMethod(methods []string) string {
	for _, m := range methods {
		if strings.EqualFold(m, "gateway") {
			return m
		}
	}
	return ""
}

func selectFallbackAPIKeyAuthMethod(methods []string) string {
	preferred := []string{"gateway", "gemini-api-key", "openai-api-key", "codex-api-key", "anthropic-api-key", "api-key"}
	for _, want := range preferred {
		for _, m := range methods {
			if strings.EqualFold(m, want) {
				return m
			}
		}
	}
	return ""
}

func isAuthRequiredRPCError(raw json.RawMessage) bool {
	var e struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return false
	}
	return e.Code == -32000
}

// Summary returns a snapshot of the session's current state and held permissions.
func (s *SupervisedSession) Summary() *SessionSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()

	perms := make([]*PendingPermission, 0, len(s.pendingPerms))
	for _, pp := range s.pendingPerms {
		perms = append(perms, pp.perm.Clone())
	}
	return &SessionSummary{
		SessionID:          s.sessionID,
		ServiceName:        s.serviceName,
		ACPSessionID:       s.acpSessionID,
		AgentID:            s.agent.ID,
		CWD:                s.cwd,
		Title:              s.title,
		Status:             s.status,
		GatewayMode:        s.gatewayMode,
		ActiveProvider:     s.activeProvider,
		ActiveModel:        s.activeModel,
		LastSeq:            s.lastSeq,
		PendingPermissions: perms,
		CreateTime:         s.createdAt,
		UpdateTime:         s.updatedAt,
		ExitCode:           s.exitCode,
		ErrorMessage:       s.errorMessage,
		WrapSessionID:      s.wrapSessionID,
	}
}

// HasPendingPermission reports whether permissionID is currently held open by this session.
func (s *SupervisedSession) HasPendingPermission(permissionID string) bool {
	s.mu.RLock()
	_, ok := s.pendingPerms[permissionID]
	s.mu.RUnlock()
	return ok
}

// HandshakeJSON returns the cached initialize and session/new result JSON.
func (s *SupervisedSession) HandshakeJSON() (initJSON, newJSON string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.initResultJSON, s.newResultJSON
}

// SupportsHTTPMCP reports whether the child agent advertised mcpCapabilities.http.
func (s *SupervisedSession) SupportsHTTPMCP() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.supportsHTTPMCP
}

// PendingPermissionCount returns how many permission requests are currently held open.
func (s *SupervisedSession) PendingPermissionCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.pendingPerms)
}

// SubscriberCount returns the number of live attached remote subscribers.
func (s *SupervisedSession) SubscriberCount() int {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	return len(s.subscribers)
}

// Subscribe registers a live event subscriber BEFORE reading durable SQLite
// replay events so no event can slip through the gap between replay and live
// streaming. The caller should skip live events with seq <= lastReplayedSeq.
// If the session has already exited, liveCh is nil so replay finishes cleanly.
func (s *SupervisedSession) Subscribe(afterSeq uint64, replayLimit int) ([]*Event, bool, <-chan *Event, func(), error) {
	s.subMu.Lock()
	var ch chan *Event
	var id uint64
	registered := false
	if !s.subsClosed {
		if len(s.subscribers) >= maxSubscribersPerSession {
			s.subMu.Unlock()
			return nil, false, nil, nil, fmt.Errorf("maximum concurrent ACP subscribers (%d) reached for session %q", maxSubscribersPerSession, s.sessionID)
		}
		ch = make(chan *Event, subscriberBufferSize)
		id = s.nextSubID
		s.nextSubID++
		s.subscribers[id] = ch
		registered = true
	}
	s.subMu.Unlock()

	if registered && s.onChange != nil {
		s.onChange()
	}

	var unsubOnce sync.Once
	unsub := func() {
		if !registered {
			return
		}
		unsubOnce.Do(func() {
			s.subMu.Lock()
			delete(s.subscribers, id)
			s.subMu.Unlock()
			if s.onChange != nil {
				s.onChange()
			}
		})
	}

	var (
		replayed []*Event
		hasMore  bool
	)
	if s.store != nil {
		var err error
		replayed, hasMore, err = s.store.EventsAfterPage(s.sessionID, afterSeq, replayLimit)
		if err != nil {
			unsub()
			return nil, false, nil, nil, err
		}
	}
	return replayed, hasMore, ch, unsub, nil
}

// SendRPC forwards an allowlisted client JSON-RPC 2.0 message to the child agent.
// For session/prompt, execution is decoupled from ctx: if the remote caller
// disconnects mid-turn, the child process continues uninterrupted, buffers all
// updates to SQLite, and records the final prompt result when done.
func (s *SupervisedSession) SendRPC(ctx context.Context, rawPayload []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(rawPayload)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty jsonrpc payload")
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return nil, fmt.Errorf("invalid JSON-RPC object: %w", err)
	}

	var method string
	if mRaw, ok := rawMap["method"]; ok {
		_ = json.Unmarshal(mRaw, &method)
	}
	if !allowedSessionRPCMethods[method] {
		logger.Warnw("ACP SendRPC refused disallowed method", "session_id", s.sessionID, "method", method)
		return nil, fmt.Errorf("%w: %q", ErrMethodNotAllowed, method)
	}

	s.mu.RLock()
	acpSessID := s.acpSessionID
	closed := s.closed
	s.mu.RUnlock()
	if closed {
		return nil, fmt.Errorf("ACP session %q is no longer running", s.sessionID)
	}

	// Route session/cancel through CancelTurn so held permissions are also cancelled.
	if method == "session/cancel" {
		if err := s.CancelTurn(); err != nil {
			return nil, err
		}
		if idRaw, hasID := rawMap["id"]; hasID && len(idRaw) > 0 {
			resp, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      idRaw,
				"result":  map[string]any{},
			})
			return resp, nil
		}
		return nil, nil
	}

	// Unconditionally bind params.sessionId to this supervised session's
	// acpSessionID so a caller can never address a different session.
	if acpSessID != "" && strings.HasPrefix(method, "session/") {
		pMap := make(map[string]json.RawMessage)
		if pRaw, ok := rawMap["params"]; ok && len(pRaw) > 0 && string(bytes.TrimSpace(pRaw)) != "null" {
			if err := json.Unmarshal(pRaw, &pMap); err != nil || pMap == nil {
				return nil, fmt.Errorf("ACP %s params must be a JSON object", method)
			}
		}
		enc, _ := json.Marshal(acpSessID)
		pMap["sessionId"] = enc
		updatedParams, err := json.Marshal(pMap)
		if err != nil {
			return nil, err
		}
		rawMap["params"] = updatedParams
	}

	rawMap["jsonrpc"] = json.RawMessage(`"2.0"`)

	normalized, err := json.Marshal(rawMap)
	if err != nil {
		return nil, err
	}

	_, hasID := rawMap["id"]
	isPrompt := method == "session/prompt"
	if isPrompt && !hasID {
		return nil, fmt.Errorf("ACP session/prompt requires a JSON-RPC id")
	}

	if isPrompt {
		s.recordEvent(&Event{
			SessionID:      s.sessionID,
			Kind:           EventKindUserPrompt,
			JSONRPCPayload: normalized,
		})
		s.setStatus(SessionStatusRunning, "")
	}

	// Notification (no id): write directly and return immediately.
	if !hasID {
		if err := s.writeLine(ctx, normalized); err != nil {
			return nil, err
		}
		return nil, nil
	}

	return s.callChild(ctx, normalized, isPrompt)
}

// CancelTurn sends an ACP session/cancel notification to the child process and
// cancels any held permission prompts so the agent unblocks cleanly.
func (s *SupervisedSession) CancelTurn() error {
	s.mu.RLock()
	acpSessID := s.acpSessionID
	closed := s.closed
	var heldIDs []string
	for id := range s.pendingPerms {
		heldIDs = append(heldIDs, id)
	}
	s.mu.RUnlock()

	if closed {
		return fmt.Errorf("ACP session %q is no longer running", s.sessionID)
	}
	for _, permID := range heldIDs {
		_ = s.ResolvePermission(permID, "", true)
	}
	msg, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  "session/cancel",
		"params": map[string]string{
			"sessionId": acpSessID,
		},
	})
	wctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.writeLine(wctx, msg)
}

// ResolvePermission completes a held agent->client session/request_permission
// call by writing the ACP RequestPermissionResponse back to child stdin.
func (s *SupervisedSession) ResolvePermission(permissionID, optionID string, cancelled bool) error {
	s.mu.Lock()
	pp, ok := s.pendingPerms[permissionID]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("pending permission %q not found (already resolved or expired)", permissionID)
	}
	delete(s.pendingPerms, permissionID)
	remaining := len(s.pendingPerms)
	activePrompt := s.hasActivePromptLocked()
	s.mu.Unlock()

	var outcome map[string]any
	if cancelled || strings.TrimSpace(optionID) == "" {
		cancelled = true
		outcome = map[string]any{"outcome": "cancelled"}
	} else {
		outcome = map[string]any{
			"outcome":  "selected",
			"optionId": optionID,
		}
	}

	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      pp.rawRPCID,
		"result": map[string]any{
			"outcome": outcome,
		},
	}
	respBytes, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.writeLine(wctx, respBytes); err != nil {
		return fmt.Errorf("writing permission response to agent: %w", err)
	}

	s.recordEvent(&Event{
		SessionID:         s.sessionID,
		Kind:              EventKindPermissionResolved,
		Permission:        pp.perm.Clone(),
		ResolvedOptionID:  optionID,
		ResolvedCancelled: cancelled,
	})
	if remaining == 0 {
		if activePrompt {
			s.setStatus(SessionStatusRunning, "")
		} else {
			s.setStatus(SessionStatusIdle, "")
		}
	} else if s.onChange != nil {
		s.onChange()
	}
	return nil
}

func (s *SupervisedSession) hasActivePromptLocked() bool {
	for _, call := range s.inflight {
		if call.isPrompt {
			return true
		}
	}
	return false
}

// UpdateRoute updates the local LLM gateway routing mode/provider/model for
// this session's ephemeral wrap session while enforcing gateway policy locks.
func (s *SupervisedSession) UpdateRoute(mode api.GatewayMode, provider, model string, clearOverride bool) (*SessionSummary, error) {
	s.mu.RLock()
	wrapID := s.wrapSessionID
	s.mu.RUnlock()

	if s.gateway != nil && wrapID != "" {
		effMode, effProv, effModel, err := s.gateway.UpdateRoute(wrapID, mode, provider, model, clearOverride)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.gatewayMode = effMode
		s.activeProvider = effProv
		s.activeModel = effModel
		s.updatedAt = time.Now().UTC()
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		if mode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
			s.gatewayMode = mode
		}
		if clearOverride {
			s.activeProvider = ""
			s.activeModel = ""
		} else {
			if provider != "" {
				s.activeProvider = provider
			}
			if model != "" {
				s.activeModel = model
			}
		}
		s.updatedAt = time.Now().UTC()
		s.mu.Unlock()
	}

	_ = s.persistMetadata()
	summary := s.Summary()
	s.recordEvent(&Event{
		SessionID: s.sessionID,
		Kind:      EventKindStatusChanged,
		Status:    summary.Status,
	})
	return summary, nil
}

// Close terminates the child process group gracefully and revokes its wrap session.
func (s *SupervisedSession) Close() error {
	s.mu.Lock()
	alreadyClosed := s.closed
	s.closed = true
	s.closingByUser = true
	s.mu.Unlock()
	if s.notifyCancel != nil {
		s.notifyCancel()
	}
	if alreadyClosed {
		<-s.doneCh
		return nil
	}

	// Signal the stdin writer goroutine to close stdin without blocking Close()
	// if a large write is currently stalled on a full pipe; terminating the
	// child process group breaks any blocked write via EPIPE.
	s.stopStdin()

	if s.cmd != nil && s.cmd.Process != nil {
		signalChildGroup(s.cmd, false)
		select {
		case <-s.doneCh:
		case <-time.After(defaultCloseGraceTime):
			signalChildGroup(s.cmd, true)
			<-s.doneCh
		}
	} else {
		<-s.doneCh
	}
	return nil
}

func (s *SupervisedSession) callChild(ctx context.Context, raw []byte, isPrompt bool) ([]byte, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	origID := m["id"]

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, fmt.Errorf("ACP session %q is closed", s.sessionID)
	}
	s.nextWireID++
	wireID := fmt.Sprintf("am_%d", s.nextWireID)
	call := &inflightCall{
		ch:       make(chan json.RawMessage, 1),
		origID:   origID,
		isPrompt: isPrompt,
	}
	s.inflight[wireID] = call
	s.mu.Unlock()

	encWireID, _ := json.Marshal(wireID)
	m["id"] = encWireID
	wireBytes, err := json.Marshal(m)
	if err != nil {
		s.mu.Lock()
		delete(s.inflight, wireID)
		s.mu.Unlock()
		return nil, err
	}

	if enqueued, err := s.writeLineTracked(ctx, wireBytes); err != nil {
		// If a session/prompt frame was already enqueued for the child and the
		// caller's context expired before write completion acked, leave the
		// inflight entry intact so handleChildResponse still records
		// EventKindPromptResult and returns the session to IDLE once the child
		// finishes its turn.
		keepInflight := isPrompt && enqueued && ctx.Err() != nil && errors.Is(err, ctx.Err())
		if !keepInflight {
			s.mu.Lock()
			delete(s.inflight, wireID)
			s.mu.Unlock()
		}
		return nil, err
	}

	select {
	case resp, ok := <-call.ch:
		if !ok {
			return nil, fmt.Errorf("ACP agent exited before responding")
		}
		return resp, nil
	case <-s.doneCh:
		return nil, fmt.Errorf("ACP agent exited before responding")
	case <-ctx.Done():
		// For session/prompt, leave the inflight entry intact so the stdout
		// reader still records ACP_EVENT_KIND_PROMPT_RESULT and sets IDLE when
		// the agent finishes its turn after the phone disconnects!
		if !isPrompt {
			s.mu.Lock()
			delete(s.inflight, wireID)
			s.mu.Unlock()
		}
		return nil, ctx.Err()
	}
}

func (s *SupervisedSession) stopStdin() {
	s.stdinStopOnce.Do(func() {
		close(s.stdinStop)
	})
}

func (s *SupervisedSession) closeStdin() {
	s.stdinCloseOnce.Do(func() {
		if s.stdin != nil {
			_ = s.stdin.Close()
		}
	})
}

func (s *SupervisedSession) stdinWriterLoop() {
	defer close(s.stdinDone)
	defer s.closeStdin()
	for {
		select {
		case <-s.stdinStop:
			return
		case req := <-s.stdinCh:
			_, err := s.stdin.Write(req.line)
			if req.err != nil {
				req.err <- err
			}
			if err != nil {
				logger.Debugw("ACP stdin write failed", "session_id", s.sessionID, "error", err.Error())
			}
		}
	}
}

func (s *SupervisedSession) writeLine(ctx context.Context, payload []byte) error {
	_, err := s.writeLineTracked(ctx, payload)
	return err
}

// writeLineTracked enqueues payload for stdinWriterLoop and waits for the write
// result. enqueued reports whether the frame was handed to stdinWriterLoop
// before returning, so callers (e.g. decoupled session/prompt RPCs) can tell
// whether the child may still execute and reply to the frame after ctx expires.
func (s *SupervisedSession) writeLineTracked(ctx context.Context, payload []byte) (enqueued bool, err error) {
	line := make([]byte, len(payload)+1)
	copy(line, payload)
	line[len(payload)] = '\n'
	errCh := make(chan error, 1)
	req := stdinWriteReq{line: line, err: errCh}
	select {
	case <-s.stdinStop:
		return false, fmt.Errorf("ACP session %q stdin closed", s.sessionID)
	case <-s.doneCh:
		return false, fmt.Errorf("ACP session %q exited", s.sessionID)
	case <-ctx.Done():
		return false, ctx.Err()
	case s.stdinCh <- req:
	}
	select {
	case err := <-errCh:
		return true, err
	case <-s.stdinStop:
		return true, fmt.Errorf("ACP session %q stdin closed", s.sessionID)
	case <-s.doneCh:
		return true, fmt.Errorf("ACP session %q exited", s.sessionID)
	case <-ctx.Done():
		return true, ctx.Err()
	}
}

// enqueueLineNonBlocking queues a fire-and-forget JSON-RPC error response from
// readStdoutLoop without ever blocking stdout draining.
func (s *SupervisedSession) enqueueLineNonBlocking(payload []byte) {
	line := make([]byte, len(payload)+1)
	copy(line, payload)
	line[len(payload)] = '\n'
	select {
	case <-s.stdinStop:
		return
	case <-s.doneCh:
		return
	case s.stdinCh <- stdinWriteReq{line: line}:
	default:
		acpEventsDroppedTotal.WithLabelValues("stdin_queue_full").Inc()
		logger.Warnw("ACP stdin write queue full; dropping child callback reply to keep stdout draining",
			"session_id", s.sessionID)
	}
}

func (s *SupervisedSession) readStdoutLoop(r io.Reader) {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, truncated, err := readBoundedLine(br, maxJSONRPCLineBytes)
		if truncated {
			acpEventsDroppedTotal.WithLabelValues("oversized_stdout_line").Inc()
			logger.Warnw("ACP agent emitted stdout JSON-RPC frame exceeding limit; dropping truncated line",
				"session_id", s.sessionID, "limit_bytes", maxJSONRPCLineBytes)
		} else if len(line) > 0 {
			s.handleStdoutLine(line)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				logger.Warnw("ACP stdout read error", "session_id", s.sessionID, "error", err.Error())
			}
			return
		}
	}
}

func (s *SupervisedSession) handleStdoutLine(line []byte) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return
	}
	var env rpcEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		// Non-JSON chatter on stdout: record at debug level instead of crashing.
		logger.Debugw("ACP non-JSON stdout line", "session_id", s.sessionID, "line", truncateLine(string(trimmed), 256))
		return
	}

	hasID := len(env.ID) > 0 && string(bytes.TrimSpace(env.ID)) != "null"
	hasMethod := env.Method != ""

	switch {
	case !hasMethod && hasID:
		s.handleChildResponse(env.ID, trimmed)
	case hasMethod && !hasID:
		s.handleChildNotification(env.Method, trimmed)
	case hasMethod && hasID:
		s.handleChildRequest(env)
	}
}

func (s *SupervisedSession) handleChildResponse(rawID json.RawMessage, fullPayload []byte) {
	var wireID string
	if err := json.Unmarshal(rawID, &wireID); err != nil {
		return
	}
	s.mu.Lock()
	call, ok := s.inflight[wireID]
	if ok {
		delete(s.inflight, wireID)
	}
	s.mu.Unlock()
	if !ok {
		logger.Warnw("ACP child response had no matching inflight request",
			"session_id", s.sessionID, "wire_id", wireID)
		return
	}

	// Restore caller's original JSON-RPC id.
	out := fullPayload
	var m map[string]json.RawMessage
	if err := json.Unmarshal(fullPayload, &m); err == nil {
		if len(call.origID) > 0 {
			m["id"] = call.origID
		} else {
			delete(m, "id")
		}
		if rewritten, err := json.Marshal(m); err == nil {
			out = rewritten
		}
	}

	if call.isPrompt {
		s.recordEvent(&Event{
			SessionID:      s.sessionID,
			Kind:           EventKindPromptResult,
			JSONRPCPayload: out,
		})
		s.mu.RLock()
		hasPending := len(s.pendingPerms) > 0
		s.mu.RUnlock()
		if !hasPending {
			s.setStatus(SessionStatusIdle, "")
		}
	}

	select {
	case call.ch <- out:
	default:
	}
}

func (s *SupervisedSession) handleChildNotification(_ string, fullPayload []byte) {
	s.recordEvent(&Event{
		SessionID:      s.sessionID,
		Kind:           EventKindSessionUpdate,
		JSONRPCPayload: fullPayload,
	})
}

func (s *SupervisedSession) handleChildRequest(env rpcEnvelope) {
	if env.Method == "session/request_permission" {
		s.handlePermissionRequest(env)
		return
	}

	// Refuse fs/* and terminal/* (or unknown callbacks) cleanly so the child
	// agent never blocks waiting on a remote mobile client.
	errResp, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      env.ID,
		"error": map[string]any{
			"code":    -32601,
			"message": fmt.Sprintf("method %q is not supported by agentmesh ACP supervisor (execute locally inside workspace)", env.Method),
		},
	})
	s.enqueueLineNonBlocking(errResp)
}

func (s *SupervisedSession) handlePermissionRequest(env rpcEnvelope) {
	s.mu.RLock()
	tooMany := len(s.pendingPerms) >= maxPendingPermissions
	s.mu.RUnlock()
	if tooMany {
		logger.Warnw("ACP pending permission queue full; rejecting request",
			"session_id", s.sessionID, "max", maxPendingPermissions)
		errResp, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      env.ID,
			"error": map[string]any{
				"code":    -32000,
				"message": "too many concurrent pending permission requests",
			},
		})
		s.enqueueLineNonBlocking(errResp)
		return
	}

	var params struct {
		Title    string          `json:"title"`
		ToolCall json.RawMessage `json:"toolCall"`
		Options  json.RawMessage `json:"options"`
	}
	if len(env.Params) > 0 {
		_ = json.Unmarshal(env.Params, &params)
	}
	title := strings.TrimSpace(params.Title)
	if title == "" && len(params.ToolCall) > 0 {
		var tc struct {
			Title string `json:"title"`
			Kind  string `json:"kind"`
		}
		if err := json.Unmarshal(params.ToolCall, &tc); err == nil {
			title = strings.TrimSpace(tc.Title)
			if title == "" {
				title = strings.TrimSpace(tc.Kind)
			}
		}
	}
	if title == "" {
		title = "Approval requested"
	}

	now := time.Now().UTC()
	permID := randomPrefixedID("perm_")
	permObj := &PendingPermission{
		PermissionID:  permID,
		SessionID:     s.sessionID,
		Title:         title,
		ToolCallJSON:  string(params.ToolCall),
		OptionsJSON:   string(params.Options),
		CreateTime:    now,
		RawParamsJSON: string(env.Params),
	}

	s.mu.Lock()
	s.pendingPerms[permID] = &pendingPermission{
		id:        permID,
		rawRPCID:  append(json.RawMessage(nil), env.ID...),
		perm:      permObj,
		createdAt: now,
	}
	s.status = SessionStatusWaitingPermission
	s.updatedAt = now
	s.mu.Unlock()

	_ = s.persistMetadata()

	rawReq, _ := json.Marshal(env)
	s.recordEvent(&Event{
		SessionID:      s.sessionID,
		Kind:           EventKindPermissionRequested,
		EventTime:      now,
		JSONRPCPayload: rawReq,
		Permission:     permObj.Clone(),
		Status:         SessionStatusWaitingPermission,
	})

	if s.onChange != nil {
		s.onChange()
	}

	if s.notifier != nil {
		go s.notifier.NotifyPermissionRequested(s.notifyCtx, s.sessionID, permID)
	}
}

func (s *SupervisedSession) readStderrLoop(r io.Reader) {
	br := bufio.NewReaderSize(r, 8*1024)
	for {
		line, _, err := readBoundedLine(br, maxStderrLineBytes)
		if len(line) > 0 {
			text := strings.TrimRight(string(line), "\r\n")
			if text != "" {
				logger.Debugw("ACP agent stderr", "session_id", s.sessionID, "agent", s.agent.ID, "line", truncateLine(text, 512))
				s.mu.Lock()
				record := s.stderrCount < maxStderrEvents
				if record {
					s.stderrCount++
				}
				s.mu.Unlock()
				if record {
					s.recordEvent(&Event{
						SessionID:  s.sessionID,
						Kind:       EventKindStderr,
						StderrLine: truncateLine(text, 2048),
					})
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *SupervisedSession) reapProcess(ioWG *sync.WaitGroup, stdoutR, stderrR io.Closer) {
	waitErr := s.cmd.Wait()
	reapChildGroup(s.cmd)
	s.stopStdin()
	// Close s.stdin so a blocked stdinWriterLoop write wakes up promptly even if
	// a detached setsid() grandchild inherited fd 0.
	s.closeStdin()
	select {
	case <-s.stdinDone:
	case <-time.After(postExitPipeDrainTimeout):
		logger.Warnw("ACP stdin writer loop did not exit promptly after stdin close",
			"session_id", s.sessionID)
	}
	if s.notifyCancel != nil {
		s.notifyCancel()
	}

	// Give stdout/stderr loops a bounded window to drain any remaining buffered
	// child output; if a detached setsid() grandchild still holds the write ends,
	// close the parent read ends so readers terminate promptly.
	ioDone := make(chan struct{})
	go func() {
		ioWG.Wait()
		close(ioDone)
	}()
	select {
	case <-ioDone:
		_ = stdoutR.Close()
		_ = stderrR.Close()
	case <-time.After(postExitPipeDrainTimeout):
		logger.Warnw("ACP child exited but stdout/stderr pipes remained open (detached grandchild); closing read ends",
			"session_id", s.sessionID)
		_ = stdoutR.Close()
		_ = stderrR.Close()
		<-ioDone
	}

	var exitCode int32
	var errMsg string
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = int32(exitErr.ExitCode())
			errMsg = fmt.Sprintf("agent exited with code %d", exitCode)
		} else {
			exitCode = -1
			errMsg = waitErr.Error()
		}
	}

	s.mu.Lock()
	closingByUser := s.closingByUser
	s.closed = true
	if closingByUser {
		s.exitCode = 0
		s.errorMessage = ""
		s.status = SessionStatusExited
	} else if exitCode != 0 && errMsg != "" {
		s.exitCode = exitCode
		s.errorMessage = errMsg
		s.status = SessionStatusError
	} else {
		s.exitCode = 0
		s.status = SessionStatusExited
	}
	s.updatedAt = time.Now().UTC()
	wrapID := s.wrapSessionID
	finalStatus := s.status
	for k, call := range s.inflight {
		close(call.ch)
		delete(s.inflight, k)
	}
	for k := range s.pendingPerms {
		delete(s.pendingPerms, k)
	}
	s.mu.Unlock()

	if s.gateway != nil && wrapID != "" {
		s.gateway.RevokeSession(wrapID)
	}

	_ = s.persistMetadata()
	s.recordEvent(&Event{
		SessionID: s.sessionID,
		Kind:      EventKindStatusChanged,
		Status:    finalStatus,
	})

	// Close all live subscriber channels so SSE handlers and stream pumps exit
	// cleanly after observing the terminal status event.
	s.eventMu.Lock()
	s.subMu.Lock()
	s.subsClosed = true
	for id, ch := range s.subscribers {
		close(ch)
		delete(s.subscribers, id)
	}
	s.subMu.Unlock()
	s.eventMu.Unlock()

	close(s.doneCh)
	if s.onExit != nil {
		s.onExit(s.sessionID)
	}
	if s.onChange != nil {
		s.onChange()
	}
}

func (s *SupervisedSession) IsExited() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.closed || s.status == SessionStatusExited || s.status == SessionStatusError
}

func (s *SupervisedSession) setStatus(st SessionStatus, errMsg string) {
	s.mu.Lock()
	if s.closed || s.status == SessionStatusExited || s.status == SessionStatusError {
		s.mu.Unlock()
		return
	}
	changed := s.status != st || (errMsg != "" && s.errorMessage != errMsg)
	s.status = st
	if errMsg != "" {
		s.errorMessage = errMsg
	}
	s.updatedAt = time.Now().UTC()
	s.mu.Unlock()

	if !changed {
		return
	}
	_ = s.persistMetadata()
	s.recordEvent(&Event{
		SessionID: s.sessionID,
		Kind:      EventKindStatusChanged,
		Status:    st,
	})
	if s.onChange != nil {
		s.onChange()
	}
}

func (s *SupervisedSession) persistMetadata() error {
	if s.store == nil {
		return nil
	}
	return s.store.UpsertSession(s.Summary())
}

func (s *SupervisedSession) recordEvent(ev *Event) {
	if ev == nil {
		return
	}
	if ev.EventTime.IsZero() {
		ev.EventTime = time.Now().UTC()
	}

	s.eventMu.Lock()
	defer s.eventMu.Unlock()

	var seq uint64
	if s.store != nil {
		var err error
		seq, err = s.store.AppendEvent(ev)
		if err != nil {
			logger.Warnw("ACP failed to persist event", "session_id", s.sessionID, "error", err.Error())
		}
	}
	s.mu.Lock()
	if seq == 0 {
		s.lastSeq++
		seq = s.lastSeq
		ev.Seq = seq
	} else if seq > s.lastSeq {
		s.lastSeq = seq
	}
	s.updatedAt = ev.EventTime
	s.mu.Unlock()

	// Fan out cloned events in strict seq order to live subscribers (non-blocking;
	// slow subscribers are closed and removed so the SSE client reconnects with
	// afterSeq and fills any gap from durable SQLite without losing events).
	s.subMu.Lock()
	for id, ch := range s.subscribers {
		cloned := ev.Clone()
		select {
		case ch <- cloned:
		default:
			acpEventsDroppedTotal.WithLabelValues("slow_subscriber").Inc()
			logger.Warnw("ACP subscriber buffer full; closing live stream so client replays via afterSeq",
				"session_id", s.sessionID, "seq", ev.Seq, "subscriber_id", id)
			close(ch)
			delete(s.subscribers, id)
		}
	}
	s.subMu.Unlock()
}

func readBoundedLine(br *bufio.Reader, limit int) (line []byte, truncated bool, err error) {
	var buf []byte
	for {
		frag, rErr := br.ReadSlice('\n')
		if len(buf)+len(frag) <= limit {
			buf = append(buf, frag...)
		} else {
			remain := limit - len(buf)
			if remain > 0 {
				buf = append(buf, frag[:remain]...)
			}
			// Drain remainder of overlong line until newline or EOF.
			for errors.Is(rErr, bufio.ErrBufferFull) {
				_, rErr = br.ReadSlice('\n')
			}
			return buf, true, rErr
		}
		if !errors.Is(rErr, bufio.ErrBufferFull) {
			return buf, false, rErr
		}
	}
}

func randomPrefixedID(prefix string) string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s%d", prefix, time.Now().UnixNano())
	}
	return prefix + hex.EncodeToString(b[:])
}

func shortPathTail(p string) string {
	trimmed := strings.TrimRight(p, "/")
	if idx := strings.LastIndexByte(trimmed, '/'); idx >= 0 && idx+1 < len(trimmed) {
		return trimmed[idx+1:]
	}
	return trimmed
}

func truncateLine(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
