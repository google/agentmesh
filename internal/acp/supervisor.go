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
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/ratelimit"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	defaultPairCodeTTL  = 10 * time.Minute
	maxPairCodeTTL      = 1 * time.Hour
	pairedPeerGrantTTL  = 24 * time.Hour
	maxPairCodes        = 64
	authFailWindow      = 1 * time.Minute
	maxAuthFailsPerMin  = 10
	maxTrackedAuthPeers = 512
)

var (
	// ErrUnauthorized indicates the caller's identity or pairing code was refused.
	ErrUnauthorized = errors.New("ACP caller unauthorized")
	// ErrSessionNotFound indicates the requested ACP session does not exist.
	ErrSessionNotFound = errors.New("ACP session not found")
	// ErrAgentNotFound indicates the requested ACP agent ID is unknown or not installed.
	ErrAgentNotFound = errors.New("ACP agent not available")

	acpSessionsActiveGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "agentmesh_acp_sessions_active",
		Help: "Current number of live supervised ACP coding-agent child processes.",
	}, []string{"service"})

	acpPendingPermissionsGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "agentmesh_acp_pending_permissions",
		Help: "Current number of held ACP session/request_permission prompts awaiting approval.",
	}, []string{"service"})

	acpSubscribersGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "agentmesh_acp_subscribers",
		Help: "Current number of attached remote ACP event stream subscribers.",
	}, []string{"service"})

	acpAuthDecisionsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "agentmesh_acp_auth_decisions_total",
		Help: "Total ACP supervisor authorization decisions by decision and reason.",
	}, []string{"decision", "reason"})
)

// CallerIdentity carries the cryptographically verified mesh caller attributes
// extracted from the peer's Biscuit by the libp2p transport layer.
// PeerID is the libp2p transport peer ID; NodePeerID is populated strictly from
// the Biscuit authority block's node(<peer>) fact (empty for delegated user
// Biscuits riding a shared gateway/proxy peer).
type CallerIdentity struct {
	PeerID       string
	NodePeerID   string
	User         string
	Email        string
	Roles        []string
	Claims       map[string][]string
	ExpiresAt    time.Time
	CheckRevoked func() error
}

func canonicalPairingPrincipal(caller CallerIdentity) string {
	if email := strings.ToLower(strings.TrimSpace(caller.Email)); email != "" {
		return api.FactEmail + ":" + email
	}
	if user := strings.TrimSpace(caller.User); user != "" {
		return api.FactUser + ":" + user
	}
	if nodeID := strings.TrimSpace(caller.NodePeerID); nodeID != "" {
		return api.FactNode + ":" + nodeID
	}
	return ""
}

type pairCodeEntry struct {
	code      string
	expiresAt time.Time
	sessionID string // optional scoping
	used      bool
}

type authFailureState struct {
	windowStart time.Time
	count       int
}

// SupervisorOptions configures NewSupervisor.
type SupervisorOptions struct {
	ServiceName     string
	PeerID          string
	Hostname        string
	HomeDir         string
	DataDir         string
	Config          api.ACPConfig
	OwnerEmail      string
	OwnerUser       string
	OwnerPeerID     string
	Gateway         GatewayHook
	LookPath        func(string) (string, error)
	AgentFilter     []string                                   // optional subset of agent IDs (e.g. ad-hoc --agent claude)
	Store           *Store                                     // optional shared store (if nil, opens DataDir/acp.db)
	CallerExtractor func(*http.Request) (CallerIdentity, bool) // optional verified-caller extractor from transport context
}

// Supervisor owns the local ACP coding-agent catalog, workspace jail, durable
// SQLite event log, active child processes, pairing codes, and push notifier.
type Supervisor struct {
	serviceName        string
	hostname           string
	homeDir            string
	cfg                api.ACPConfig
	defaultGatewayMode api.GatewayMode
	pinnedRoots        []string
	gateway            GatewayHook
	notifier           *Notifier
	store              *Store
	ownsStore          bool
	callerExtractor    func(*http.Request) (CallerIdentity, bool)

	ctx    context.Context
	cancel context.CancelFunc

	agents   []ResolvedAgent
	agentMap map[string]ResolvedAgent

	mu               sync.RWMutex
	peerID           string
	ownerEmail       string
	ownerUser        string
	ownerPeerID      string
	sessions         map[string]*SupervisedSession
	startingSessions int
	pairCodes        map[string]*pairCodeEntry
	authFails        *ratelimit.TTLCache[string, *authFailureState]
	closed           bool
	createWG         sync.WaitGroup
}

// NewSupervisor initializes an ACP supervisor with safe defaults.
func NewSupervisor(opts SupervisorOptions) (*Supervisor, error) {
	if opts.HomeDir == "" {
		opts.HomeDir, _ = os.UserHomeDir()
	}
	if opts.Hostname == "" {
		opts.Hostname, _ = os.Hostname()
	}
	svcName := strings.TrimSpace(opts.ServiceName)
	if svcName == "" {
		svcName = strings.TrimSpace(opts.Config.ServiceName)
	}
	if svcName == "" {
		svcName = api.SanitizeACPServiceName(opts.Hostname)
	}
	if opts.Config.MaxSessions <= 0 {
		opts.Config.MaxSessions = api.DefaultACPMaxSessions
	}
	if opts.Config.MaxEventsPerSession <= 0 {
		opts.Config.MaxEventsPerSession = api.DefaultACPMaxEventsPerSession
	}

	var defaultGWMode api.GatewayMode
	if raw := strings.TrimSpace(opts.Config.DefaultGatewayMode); raw != "" {
		parsed, err := api.ParseGatewayMode(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid acp.default_gateway_mode: %w", err)
		}
		defaultGWMode = parsed
	}

	store := opts.Store
	ownsStore := false
	if store == nil {
		var err error
		store, err = OpenStore(opts.DataDir, opts.Config.MaxEventsPerSession)
		if err != nil {
			return nil, fmt.Errorf("opening ACP store: %w", err)
		}
		ownsStore = true
		if err := store.MarkActiveSessionsExited(); err != nil {
			logger.Warnw("ACP failed to reconcile stale sessions on startup", "error", err.Error())
		}
	}

	detected := FilterAgents(DetectAgents(opts.Config, opts.LookPath), opts.AgentFilter)
	agentMap := make(map[string]ResolvedAgent, len(detected))
	for _, a := range detected {
		agentMap[a.ID] = a
	}

	// Resolve and pin allowed_roots once at startup so a writable parent cannot
	// later retarget a symlinked root.
	pinnedRoots := CanonicalAllowedRoots(opts.HomeDir, opts.Config.AllowedRoots)

	ctx, cancel := context.WithCancel(context.Background())

	sup := &Supervisor{
		serviceName:        svcName,
		peerID:             opts.PeerID,
		hostname:           opts.Hostname,
		homeDir:            opts.HomeDir,
		cfg:                opts.Config,
		defaultGatewayMode: defaultGWMode,
		pinnedRoots:        pinnedRoots,
		ownerEmail:         strings.TrimSpace(opts.OwnerEmail),
		ownerUser:          strings.TrimSpace(opts.OwnerUser),
		ownerPeerID:        strings.TrimSpace(opts.OwnerPeerID),
		gateway:            opts.Gateway,
		notifier:           NewNotifier(opts.HomeDir, opts.Config.WebAppURL, opts.Config.Notifications),
		store:              store,
		ownsStore:          ownsStore,
		callerExtractor:    opts.CallerExtractor,
		ctx:                ctx,
		cancel:             cancel,
		agents:             detected,
		agentMap:           agentMap,
		sessions:           make(map[string]*SupervisedSession),
		pairCodes:          make(map[string]*pairCodeEntry),
		authFails:          mustNewAuthFailCache(),
	}
	sup.refreshMetrics()
	return sup, nil
}

// ServiceName returns the advertised acp://<name> service name.
func (s *Supervisor) ServiceName() string { return s.serviceName }

// PeerID returns the hosting node's canonical peer ID.
func (s *Supervisor) PeerID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.peerID
}

// SetPeerID updates the peer ID once the libp2p host is initialized.
func (s *Supervisor) SetPeerID(peerID string) {
	s.mu.Lock()
	s.peerID = peerID
	if s.ownerPeerID == "" {
		s.ownerPeerID = peerID
	}
	s.mu.Unlock()
}

// SetOwner updates the hosting node's attested owner claims (email/user)
// extracted from its own Biscuit identity for default same-owner binding.
func (s *Supervisor) SetOwner(email, user string) {
	s.mu.Lock()
	s.ownerEmail = strings.TrimSpace(email)
	s.ownerUser = strings.TrimSpace(user)
	s.mu.Unlock()
}

// AuthorizeCaller enforces credential liveness/revocation, same-owner identity
// binding (or explicit acp.allowed_principals, fail-closed on node-only hosts),
// rate-limited brute-force protection, and peer-bound pairing grants.
//
// targetSessionID names the session being accessed (empty for service-level
// calls). When requireUnscoped is true (e.g. CreateSession), a session-scoped
// pairing code or grant is refused.
func (s *Supervisor) AuthorizeCaller(caller CallerIdentity, pairCode, targetSessionID string, requireUnscoped bool) error {
	if !caller.ExpiresAt.IsZero() && time.Now().UTC().After(caller.ExpiresAt) {
		acpAuthDecisionsTotal.WithLabelValues("deny", "credential_expired").Inc()
		logger.Warnw("ACP caller denied: credential expired", "service", s.serviceName, "peer_id", caller.PeerID)
		return fmt.Errorf("%w: credential expired", ErrUnauthorized)
	}
	if caller.CheckRevoked != nil {
		if err := caller.CheckRevoked(); err != nil {
			acpAuthDecisionsTotal.WithLabelValues("deny", "credential_revoked").Inc()
			logger.Warnw("ACP caller denied: credential revoked", "service", s.serviceName, "peer_id", caller.PeerID, "error", err.Error())
			return fmt.Errorf("%w: %v", ErrUnauthorized, err)
		}
	}

	failKey := authFailureKey(caller)
	if s.isAuthRateLimited(failKey) {
		acpAuthDecisionsTotal.WithLabelValues("deny", "rate_limited").Inc()
		logger.Warnw("ACP caller denied: auth rate limit exceeded", "service", s.serviceName, "peer_id", caller.PeerID)
		return fmt.Errorf("%w: too many failed authentication attempts", ErrUnauthorized)
	}

	s.mu.RLock()
	allowedPrincipals := s.cfg.AllowedPrincipals
	ownerEmail := s.ownerEmail
	ownerUser := s.ownerUser
	ownerPeerID := s.ownerPeerID
	requirePairCode := s.cfg.RequirePairCode
	s.mu.RUnlock()

	isSelf := ownerPeerID != "" && caller.NodePeerID != "" && caller.NodePeerID == ownerPeerID
	claims := buildCallerClaimsMap(caller)

	if len(allowedPrincipals) > 0 {
		if !api.MatchIngressAllow(allowedPrincipals, claims) {
			s.recordAuthFailure(failKey)
			acpAuthDecisionsTotal.WithLabelValues("deny", "principal_not_allowed").Inc()
			logger.Warnw("ACP caller denied: not in allowed_principals",
				"service", s.serviceName, "peer_id", caller.PeerID, "email", caller.Email, "user", caller.User)
			return fmt.Errorf("%w: caller is not in acp.allowed_principals", ErrUnauthorized)
		}
	} else if ownerEmail != "" {
		// When host has an attested email, require exact email match (or self);
		// do not fall back to non-globally-unique user/sub claims across issuers.
		if !isSelf && (caller.Email == "" || !strings.EqualFold(caller.Email, ownerEmail)) {
			s.recordAuthFailure(failKey)
			acpAuthDecisionsTotal.WithLabelValues("deny", "owner_mismatch").Inc()
			logger.Warnw("ACP caller denied: owner email mismatch",
				"service", s.serviceName, "peer_id", caller.PeerID, "caller_email", caller.Email)
			return fmt.Errorf("%w: caller principal does not match host owner (configure acp.allowed_principals to share access)", ErrUnauthorized)
		}
	} else if ownerUser != "" {
		if !isSelf && (caller.User == "" || caller.User != ownerUser) {
			s.recordAuthFailure(failKey)
			acpAuthDecisionsTotal.WithLabelValues("deny", "owner_mismatch").Inc()
			logger.Warnw("ACP caller denied: owner user mismatch",
				"service", s.serviceName, "peer_id", caller.PeerID, "caller_user", caller.User)
			return fmt.Errorf("%w: caller principal does not match host owner (configure acp.allowed_principals to share access)", ErrUnauthorized)
		}
	} else {
		// Fail closed on bootstrap-enrolled / node-only hosts with no attested
		// user/email and empty acp.allowed_principals: admit only self.
		if !isSelf {
			s.recordAuthFailure(failKey)
			acpAuthDecisionsTotal.WithLabelValues("deny", "no_owner_identity").Inc()
			logger.Warnw("ACP caller denied: host has no attested owner identity and acp.allowed_principals is empty",
				"service", s.serviceName, "peer_id", caller.PeerID)
			return fmt.Errorf("%w: host node has no owner identity; enroll via OIDC or configure acp.allowed_principals", ErrUnauthorized)
		}
	}

	if requirePairCode && !isSelf {
		principal := canonicalPairingPrincipal(caller)
		if err := s.authorizePairGrant(caller.PeerID, principal, pairCode, targetSessionID, requireUnscoped); err != nil {
			s.recordAuthFailure(failKey)
			acpAuthDecisionsTotal.WithLabelValues("deny", "pair_code_invalid").Inc()
			logger.Warnw("ACP caller denied: pairing check failed",
				"service", s.serviceName, "peer_id", caller.PeerID, "principal", principal, "session_id", targetSessionID, "error", err.Error())
			return fmt.Errorf("%w: %v", ErrUnauthorized, err)
		}
	}

	acpAuthDecisionsTotal.WithLabelValues("allow", "ok").Inc()
	return nil
}

func (s *Supervisor) authorizePairGrant(peerID, principal, pairCode, targetSessionID string, requireUnscoped bool) error {
	if peerID == "" {
		return fmt.Errorf("verified peer_id is required when require_pair_code is enabled")
	}
	if principal == "" {
		return fmt.Errorf("verified caller principal is required when require_pair_code is enabled")
	}

	// 1. Check whether (peerID, principal) already holds a persisted non-expired grant for this scope.
	if s.store != nil {
		if requireUnscoped {
			if s.store.IsPeerPaired(s.serviceName, peerID, principal, "") {
				return nil
			}
		} else if targetSessionID != "" {
			if s.store.IsPeerPaired(s.serviceName, peerID, principal, targetSessionID) {
				return nil
			}
		} else {
			// Read-only service info / ping: any valid grant (service-wide or session-scoped) suffices.
			if s.store.IsPeerPaired(s.serviceName, peerID, principal, "") {
				return nil
			}
			// If caller passes no pairCode, check if they have any active session-scoped grant.
			if strings.TrimSpace(pairCode) == "" && s.store.HasAnyPairedGrant(s.serviceName, peerID, principal) {
				return nil
			}
		}
	}

	// 2. Otherwise redeem a valid single-use pairing code and bind the grant to (peerID, principal).
	// Try redeeming pairCode first so a fresh code for a second session (multi-session QR pairing)
	// is always consumed; if that fails on a service-level call, fall back to an existing
	// session-scoped grant so clients that re-send a used pairCode header are not locked out.
	scopedSession, err := s.ConsumePairCode(pairCode, targetSessionID, requireUnscoped)
	if err != nil {
		if targetSessionID == "" && !requireUnscoped && s.store != nil && s.store.HasAnyPairedGrant(s.serviceName, peerID, principal) {
			return nil
		}
		return err
	}
	if s.store != nil {
		if err := s.store.RecordPairedPeer(s.serviceName, peerID, principal, scopedSession, time.Now().UTC().Add(pairedPeerGrantTTL)); err != nil {
			logger.Warnw("ACP failed to persist paired peer grant", "service", s.serviceName, "peer_id", peerID, "principal", principal, "error", err.Error())
		}
	}
	return nil
}

func authFailureKey(caller CallerIdentity) string {
	if caller.PeerID == "" {
		return ""
	}
	if p := canonicalPairingPrincipal(caller); p != "" {
		return caller.PeerID + "|" + p
	}
	return caller.PeerID
}

func mustNewAuthFailCache() *ratelimit.TTLCache[string, *authFailureState] {
	c, err := ratelimit.NewTTLCache[string, *authFailureState](maxTrackedAuthPeers, authFailWindow, nil)
	if err != nil {
		panic(fmt.Sprintf("acp: invalid auth failure cache config: %v", err))
	}
	return c
}

func (s *Supervisor) isAuthRateLimited(key string) bool {
	if key == "" {
		return false
	}
	now := time.Now().UTC()
	s.mu.RLock()
	cache := s.authFails
	if cache == nil {
		s.mu.RUnlock()
		return false
	}
	st, ok := cache.GetAt(key, now)
	limited := ok && st != nil && now.Sub(st.windowStart) < authFailWindow && st.count >= maxAuthFailsPerMin
	s.mu.RUnlock()
	return limited
}

func (s *Supervisor) recordAuthFailure(key string) {
	if key == "" {
		return
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.authFails == nil {
		s.authFails = mustNewAuthFailCache()
	}
	if st, ok := s.authFails.GetAt(key, now); ok && st != nil && now.Sub(st.windowStart) < authFailWindow {
		st.count++
		return
	}
	s.authFails.AddAt(key, &authFailureState{windowStart: now, count: 1}, now)
}

// MintPairCode generates a short-lived one-time pairing code for QR/deep-link pairing.
func (s *Supervisor) MintPairCode(sessionID string, ttl time.Duration) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = defaultPairCodeTTL
	}
	if ttl > maxPairCodeTTL {
		ttl = maxPairCodeTTL
	}
	var raw [15]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", time.Time{}, fmt.Errorf("generating pair code: %w", err)
	}
	code := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
	exp := time.Now().UTC().Add(ttl)

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for k, e := range s.pairCodes {
		if e.used || now.After(e.expiresAt) {
			delete(s.pairCodes, k)
		}
	}
	if len(s.pairCodes) >= maxPairCodes {
		return "", time.Time{}, fmt.Errorf("too many active pairing codes")
	}
	s.pairCodes[code] = &pairCodeEntry{
		code:      code,
		expiresAt: exp,
		sessionID: strings.TrimSpace(sessionID),
	}
	return code, exp, nil
}

// ConsumePairCode verifies a single-use pairing code in constant time, enforces
// optional session_id scoping, marks it spent, and returns its scope session_id
// (empty for a service-wide code).
func (s *Supervisor) ConsumePairCode(candidate, targetSessionID string, requireUnscoped bool) (string, error) {
	trimmed := strings.TrimSpace(candidate)
	if trimmed == "" {
		return "", fmt.Errorf("pair_code is required")
	}
	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	var matchedKey string
	var matchedEntry *pairCodeEntry
	for k, e := range s.pairCodes {
		if e.used || now.After(e.expiresAt) {
			delete(s.pairCodes, k)
			continue
		}
		if subtle.ConstantTimeCompare([]byte(e.code), []byte(trimmed)) == 1 {
			matchedKey = k
			matchedEntry = e
		}
	}
	if matchedEntry == nil {
		return "", fmt.Errorf("pair_code is invalid or expired")
	}
	if matchedEntry.sessionID != "" {
		if requireUnscoped {
			return "", fmt.Errorf("session-scoped pair_code cannot authorize this action")
		}
		if targetSessionID != "" && targetSessionID != matchedEntry.sessionID {
			return "", fmt.Errorf("pair_code is scoped to a different session")
		}
	}
	matchedEntry.used = true
	delete(s.pairCodes, matchedKey)
	return matchedEntry.sessionID, nil
}

// ServiceInfo returns the complete capabilities, roots, discoverable workspaces,
// detected agents, sessions, and gateway status for this ACP supervisor.
func (s *Supervisor) ServiceInfo(ctx context.Context) *ServiceInfo {
	s.mu.RLock()
	peerID := s.peerID
	agents := make([]AgentSummary, 0, len(s.agents))
	for _, a := range s.agents {
		agents = append(agents, a.Summary())
	}
	roots := slices.Clone(s.pinnedRoots)
	reqPair := s.cfg.RequirePairCode
	defaultMode := s.defaultGatewayMode
	s.mu.RUnlock()

	var gwMode api.GatewayMode
	var providers, meshModels []string
	if s.gateway != nil {
		gwMode, providers, meshModels = s.gateway.GatewayInfo(ctx)
	}
	if defaultMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		gwMode = defaultMode
	}

	return &ServiceInfo{
		ServiceName:      s.serviceName,
		PeerID:           peerID,
		Hostname:         s.hostname,
		Agents:           agents,
		AllowedRoots:     roots,
		Workspaces:       DiscoverWorkspaces(roots, defaultWorkspaceDiscoveryLimit),
		Sessions:         s.ListSessions(),
		GatewayMode:      api.GatewayModeString(gwMode),
		GatewayProviders: providers,
		MeshModels:       meshModels,
		PairCodeRequired: reqPair,
	}
}

// OperatorServiceInfo builds the compact local operator-socket summary for CLI status/serve.
func (s *Supervisor) OperatorServiceInfo() *api.ACPOperatorServiceInfo {
	s.mu.RLock()
	peerID := s.peerID
	roots := slices.Clone(s.pinnedRoots)
	detected := make([]string, 0, len(s.agents))
	for _, a := range s.agents {
		if a.Detected {
			detected = append(detected, a.ID)
		}
	}
	s.mu.RUnlock()

	allSessions := s.ListSessions()
	outSessions := make([]*api.ACPOperatorSessionSummary, 0, len(allSessions))
	for _, sess := range allSessions {
		outSessions = append(outSessions, &api.ACPOperatorSessionSummary{
			SessionId:          sess.SessionID,
			AgentId:            sess.AgentID,
			Cwd:                sess.CWD,
			Status:             sess.Status.String(),
			PendingPermissions: int32(len(sess.PendingPermissions)),
			LastSeq:            sess.LastSeq,
		})
	}
	return &api.ACPOperatorServiceInfo{
		ServiceName:    s.serviceName,
		PeerId:         peerID,
		AllowedRoots:   roots,
		DetectedAgents: detected,
		Sessions:       outSessions,
	}
}

// GatewayUsage returns local LLM gateway usage stats for the requested window.
func (s *Supervisor) GatewayUsage(ctx context.Context, window string) (*api.GatewayStatsResponse, error) {
	if s.gateway == nil {
		return &api.GatewayStatsResponse{}, nil
	}
	return s.gateway.GatewayUsage(ctx, window)
}

// ListSessions merges live supervised sessions with persisted historical sessions.
func (s *Supervisor) ListSessions() []*SessionSummary {
	liveByID := make(map[string]*SessionSummary)
	s.mu.RLock()
	for id, sess := range s.sessions {
		liveByID[id] = sess.Summary()
	}
	s.mu.RUnlock()

	var out []*SessionSummary
	seen := make(map[string]bool)
	if s.store != nil {
		if persisted, err := s.store.ListSessionsForService(s.serviceName, 100); err == nil {
			for _, p := range persisted {
				if live, ok := liveByID[p.SessionID]; ok {
					out = append(out, live)
				} else {
					out = append(out, p)
				}
				seen[p.SessionID] = true
			}
		}
	}
	for id, live := range liveByID {
		if !seen[id] {
			out = append(out, live)
		}
	}
	return out
}

// ListSessionsForCaller returns all sessions visible to caller, filtering to
// paired sessions when require_pair_code is enabled and caller holds only
// session-scoped grants.
func (s *Supervisor) ListSessionsForCaller(caller CallerIdentity) []*SessionSummary {
	all := s.ListSessions()
	s.mu.RLock()
	reqPair := s.cfg.RequirePairCode
	ownerPeerID := s.ownerPeerID
	s.mu.RUnlock()
	isSelf := ownerPeerID != "" && caller.NodePeerID != "" && caller.NodePeerID == ownerPeerID
	if !reqPair || isSelf || s.store == nil {
		return all
	}
	principal := canonicalPairingPrincipal(caller)
	if s.store.IsPeerPaired(s.serviceName, caller.PeerID, principal, "") {
		return all
	}
	filtered := make([]*SessionSummary, 0, len(all))
	for _, sess := range all {
		if s.store.IsPeerPaired(s.serviceName, caller.PeerID, principal, sess.SessionID) {
			filtered = append(filtered, sess)
		}
	}
	return filtered
}

// CreateSession validates the requested agent and workspace directory, spawns
// the supervised ACP child process, completes initialize + session/new, and
// registers it for remote steering.
func (s *Supervisor) CreateSession(ctx context.Context, req CreateSessionParams) (*CreateSessionResult, error) {
	agentID := strings.ToLower(strings.TrimSpace(req.AgentID))
	if agentID == "" {
		for _, a := range s.agents {
			if a.Detected {
				agentID = a.ID
				break
			}
		}
	}
	agent, ok := s.agentMap[agentID]
	if !ok {
		return nil, fmt.Errorf("%w: unknown agent %q", ErrAgentNotFound, agentID)
	}
	if !agent.Detected {
		return nil, fmt.Errorf("%w: agent %q (%s) is not installed on PATH", ErrAgentNotFound, agent.ID, agent.Command)
	}

	cwdReq := strings.TrimSpace(req.CWD)
	if cwdReq == "" && len(s.pinnedRoots) == 1 {
		cwdReq = s.pinnedRoots[0]
	}
	validatedCWD, err := ValidateWorkspaceCWDWithPinnedRoots(cwdReq, s.homeDir, s.pinnedRoots)
	if err != nil {
		logger.Warnw("ACP session rejected: workspace denied",
			"service", s.serviceName, "detail", formatWorkspaceDeniedForLog(req.CWD))
		return nil, err
	}

	// Enforce supervisor-level default/ceiling gateway mode (e.g. acp serve --mode mesh).
	reqMode := req.GatewayMode
	if s.defaultGatewayMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if reqMode == api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
			reqMode = s.defaultGatewayMode
		} else if !api.ModeAllowedByLock(reqMode, s.defaultGatewayMode) {
			return nil, fmt.Errorf("requested gateway mode %s is forbidden by ACP supervisor mode %s",
				api.GatewayModeString(reqMode), api.GatewayModeString(s.defaultGatewayMode))
		}
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, fmt.Errorf("ACP supervisor is shutting down")
	}
	liveCount := s.startingSessions
	for _, existing := range s.sessions {
		st := existing.Summary().Status
		if st != SessionStatusExited && st != SessionStatusError {
			liveCount++
		}
	}
	if liveCount >= s.cfg.MaxSessions {
		s.mu.Unlock()
		return nil, fmt.Errorf("maximum concurrent ACP sessions (%d) reached", s.cfg.MaxSessions)
	}
	s.startingSessions++
	s.createWG.Add(1)
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.startingSessions--
		s.mu.Unlock()
		s.createWG.Done()
	}()

	spawnCtx, spawnCancel := context.WithCancel(s.ctx)
	stopCancel := context.AfterFunc(ctx, spawnCancel)
	defer stopCancel()
	defer spawnCancel()

	sess, err := spawnSupervisedSession(spawnCtx, spawnParams{
		serviceName:         s.serviceName,
		agent:               agent,
		cwd:                 validatedCWD,
		title:               strings.TrimSpace(req.Title),
		gatewayMode:         reqMode,
		pinnedProvider:      strings.TrimSpace(req.PinnedProvider),
		pinnedModel:         strings.TrimSpace(req.PinnedModel),
		allowRemoteMCPTools: s.cfg.AllowRemoteMCPTools,
		store:               s.store,
		notifier:            s.notifier,
		gateway:             s.gateway,
		onChange:            s.refreshMetrics,
		onExit:              s.handleSessionExited,
	})
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = sess.Close()
		return nil, fmt.Errorf("ACP supervisor is shutting down")
	}
	if !sess.IsExited() {
		s.sessions[sess.sessionID] = sess
	}
	s.mu.Unlock()

	s.refreshMetrics()
	initJSON, newJSON := sess.HandshakeJSON()
	logger.Infow("ACP session started",
		"service", s.serviceName,
		"session_id", sess.sessionID,
		"agent", agent.ID,
		"cwd", validatedCWD,
		"supports_http_mcp", sess.SupportsHTTPMCP(),
	)
	return &CreateSessionResult{
		Session:              sess.Summary(),
		InitializeResultJSON: initJSON,
		SessionNewResultJSON: newJSON,
	}, nil
}

func (s *Supervisor) handleSessionExited(sessionID string) {
	s.mu.Lock()
	delete(s.sessions, sessionID)
	s.mu.Unlock()
	s.refreshMetrics()
}

// GetLiveSession returns a live supervised session by supervisor session_id.
func (s *Supervisor) GetLiveSession(sessionID string) (*SupervisedSession, error) {
	s.mu.RLock()
	sess, ok := s.sessions[sessionID]
	s.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrSessionNotFound, sessionID)
	}
	return sess, nil
}

// FindSessionForPermission returns the live session currently holding permissionID.
func (s *Supervisor) FindSessionForPermission(permissionID string) (string, *SupervisedSession, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for id, sess := range s.sessions {
		if sess.HasPendingPermission(permissionID) {
			return id, sess, true
		}
	}
	return "", nil, false
}

// GetSessionSummary returns the summary for either a live or persisted session.
func (s *Supervisor) GetSessionSummary(sessionID string) (*SessionSummary, error) {
	s.mu.RLock()
	sess, ok := s.sessions[sessionID]
	s.mu.RUnlock()
	if ok {
		return sess.Summary(), nil
	}
	if s.store != nil {
		persisted, err := s.store.GetSessionForService(s.serviceName, sessionID)
		if err == nil {
			return persisted, nil
		}
	}
	return nil, fmt.Errorf("%w: %q", ErrSessionNotFound, sessionID)
}

// GetSessionHandshake returns cached initialize and session/new JSON for a live or persisted session.
func (s *Supervisor) GetSessionHandshake(sessionID string) (initJSON, newJSON string, err error) {
	s.mu.RLock()
	sess, ok := s.sessions[sessionID]
	s.mu.RUnlock()
	if ok {
		initJSON, newJSON = sess.HandshakeJSON()
		return initJSON, newJSON, nil
	}
	if s.store != nil {
		return s.store.GetSessionHandshakeForService(s.serviceName, sessionID)
	}
	return "", "", fmt.Errorf("%w: %q", ErrSessionNotFound, sessionID)
}

// UpdateSessionRoute validates the supervisor ceiling mode and updates the
// live session's gateway routing mode/provider/model.
func (s *Supervisor) UpdateSessionRoute(sessionID string, mode api.GatewayMode, provider, model string, clearOverride bool) (*SessionSummary, error) {
	if mode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED && s.defaultGatewayMode != api.GatewayMode_GATEWAY_MODE_UNSPECIFIED {
		if !api.ModeAllowedByLock(mode, s.defaultGatewayMode) {
			return nil, fmt.Errorf("requested gateway mode %s is forbidden by ACP supervisor mode %s",
				api.GatewayModeString(mode), api.GatewayModeString(s.defaultGatewayMode))
		}
	}
	sess, err := s.GetLiveSession(sessionID)
	if err != nil {
		return nil, err
	}
	return sess.UpdateRoute(mode, provider, model, clearOverride)
}

// SubscribeResult holds the initial replay page and live channel for an attached session.
type SubscribeResult struct {
	Summary              *SessionSummary
	InitializeResultJSON string
	SessionNewResultJSON string
	Replayed             []*Event
	HasMore              bool
	LiveCh               <-chan *Event
	Unsub                func()
}

// Subscribe attaches to a live or historical session, replaying events after afterSeq.
// For historical (exited) sessions, LiveCh is nil and Unsub is a no-op.
func (s *Supervisor) Subscribe(sessionID string, afterSeq uint64) (*SubscribeResult, error) {
	s.mu.RLock()
	live, ok := s.sessions[sessionID]
	s.mu.RUnlock()
	if ok {
		replayed, hasMore, liveCh, unsub, err := live.Subscribe(afterSeq, defaultReplayLimit)
		if err != nil {
			return nil, err
		}
		initJSON, newJSON := live.HandshakeJSON()
		return &SubscribeResult{
			Summary:              live.Summary(),
			InitializeResultJSON: initJSON,
			SessionNewResultJSON: newJSON,
			Replayed:             replayed,
			HasMore:              hasMore,
			LiveCh:               liveCh,
			Unsub:                unsub,
		}, nil
	}
	if s.store != nil {
		persisted, err := s.store.GetSessionForService(s.serviceName, sessionID)
		if err == nil {
			replayed, hasMore, err := s.store.EventsAfterPageForService(s.serviceName, sessionID, afterSeq, defaultReplayLimit)
			if err != nil {
				return nil, err
			}
			initJSON, newJSON, _ := s.store.GetSessionHandshakeForService(s.serviceName, sessionID)
			return &SubscribeResult{
				Summary:              persisted,
				InitializeResultJSON: initJSON,
				SessionNewResultJSON: newJSON,
				Replayed:             replayed,
				HasMore:              hasMore,
				LiveCh:               nil,
				Unsub:                func() {},
			}, nil
		}
	}
	return nil, fmt.Errorf("%w: %q", ErrSessionNotFound, sessionID)
}

// CloseSession terminates and removes a live session (its SQLite history remains readable).
func (s *Supervisor) CloseSession(sessionID string) error {
	s.mu.Lock()
	sess, ok := s.sessions[sessionID]
	if ok {
		delete(s.sessions, sessionID)
	}
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: %q", ErrSessionNotFound, sessionID)
	}
	err := sess.Close()
	s.refreshMetrics()
	return err
}

// Close shuts down all active streams, supervised child processes, and the SQLite store if owned.
func (s *Supervisor) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	sessions := make([]*SupervisedSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.sessions = make(map[string]*SupervisedSession)
	s.mu.Unlock()

	s.cancel()

	for _, sess := range sessions {
		_ = sess.Close()
	}
	s.createWG.Wait()
	s.refreshMetrics()
	if s.ownsStore && s.store != nil {
		return s.store.Close()
	}
	return nil
}

func (s *Supervisor) refreshMetrics() {
	s.mu.RLock()
	active := 0
	pending := 0
	subs := 0
	for _, sess := range s.sessions {
		st := sess.Summary().Status
		if st != SessionStatusExited && st != SessionStatusError {
			active++
		}
		pending += sess.PendingPermissionCount()
		subs += sess.SubscriberCount()
	}
	s.mu.RUnlock()

	acpSessionsActiveGauge.WithLabelValues(s.serviceName).Set(float64(active))
	acpPendingPermissionsGauge.WithLabelValues(s.serviceName).Set(float64(pending))
	acpSubscribersGauge.WithLabelValues(s.serviceName).Set(float64(subs))
}

func buildCallerClaimsMap(caller CallerIdentity) map[string][]string {
	claims := make(map[string][]string)
	for k, vals := range caller.Claims {
		claims[k] = slices.Clone(vals)
	}
	// Only populate FactNode when the caller's Biscuit authority block actually
	// attested node(<peer>) — never from transport PeerID alone.
	if caller.NodePeerID != "" && !slices.Contains(claims[api.FactNode], caller.NodePeerID) {
		claims[api.FactNode] = append(claims[api.FactNode], caller.NodePeerID)
	}
	if caller.Email != "" && !slices.Contains(claims[api.FactEmail], caller.Email) {
		claims[api.FactEmail] = append(claims[api.FactEmail], caller.Email)
	}
	if caller.User != "" && !slices.Contains(claims[api.FactUser], caller.User) {
		claims[api.FactUser] = append(claims[api.FactUser], caller.User)
	}
	return claims
}

// BuildPairDeepLink constructs the fragment-based Agent Mesh Connect PWA deep
// link (#server=<cp>&acp=<peer>/<service>[&session=<id>][&pair_code=<code>]).
// All pairing parameters sit in the URL fragment so they never reach an HTTP server.
// When webappURL is omitted, defaults to <controlPlaneURL>/node/ matching standard
// Agent Mesh Connect deployments.
func BuildPairDeepLink(webappURL, controlPlaneURL, peerID, serviceName, sessionID, pairCode string) string {
	base := strings.TrimRight(strings.TrimSpace(webappURL), "/")
	if base == "" {
		if cp := strings.TrimRight(strings.TrimSpace(controlPlaneURL), "/"); cp != "" {
			base = cp + "/node"
		}
	}
	parts := make([]string, 0, 4)
	if cp := strings.TrimSpace(controlPlaneURL); cp != "" {
		parts = append(parts, "server="+urlFragmentEscape(cp))
	}
	if peerID != "" && serviceName != "" {
		parts = append(parts, "acp="+urlFragmentEscape(peerID+"/"+serviceName))
	}
	if sessionID != "" {
		parts = append(parts, "session="+urlFragmentEscape(sessionID))
	}
	if pairCode != "" {
		parts = append(parts, "pair_code="+urlFragmentEscape(pairCode))
	}
	if base == "" {
		return "#" + strings.Join(parts, "&")
	}
	return base + "/#" + strings.Join(parts, "&")
}

func urlFragmentEscape(s string) string {
	replacer := strings.NewReplacer(
		"%", "%25",
		"&", "%26",
		"=", "%3D",
		"#", "%23",
		"+", "%2B",
		" ", "%20",
	)
	return replacer.Replace(s)
}

// FormatPairResponse builds a proto ACPPairResponse for operator.sock / CLI QR printing.
func (s *Supervisor) FormatPairResponse(req *api.ACPPairRequest, controlPlaneURL string) (*api.ACPPairResponse, error) {
	s.mu.RLock()
	peerID := s.peerID
	reqPair := s.cfg.RequirePairCode
	cfgWebApp := s.cfg.WebAppURL
	s.mu.RUnlock()

	if req.GetRequirePairCode() && !reqPair {
		return nil, fmt.Errorf("supervisor %q does not enforce pairing codes; start with acp.require_pair_code: true or 'acp serve --require-pair-code'", s.serviceName)
	}

	var code string
	var exp time.Time
	if reqPair {
		ttl := time.Duration(req.GetTtlSeconds()) * time.Second
		var err error
		code, exp, err = s.MintPairCode(req.GetSessionId(), ttl)
		if err != nil {
			return nil, err
		}
	}
	webappURL := strings.TrimSpace(req.GetWebappUrl())
	if webappURL == "" {
		webappURL = cfgWebApp
	}
	deepLink := BuildPairDeepLink(webappURL, controlPlaneURL, peerID, s.serviceName, req.GetSessionId(), code)
	resp := &api.ACPPairResponse{
		ServiceName:     s.serviceName,
		PeerId:          peerID,
		ControlPlaneUrl: controlPlaneURL,
		SessionId:       req.GetSessionId(),
		PairCode:        code,
		DeepLinkUrl:     deepLink,
	}
	if !exp.IsZero() {
		resp.ExpireTime = timestamppb.New(exp)
	}
	return resp, nil
}
