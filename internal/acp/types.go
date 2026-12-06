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
	"slices"
	"time"

	"github.com/google/agentmesh/api"
)

// SessionStatus represents the lifecycle state of a supervised ACP coding-agent session.
type SessionStatus int32

const (
	SessionStatusUnspecified       SessionStatus = 0
	SessionStatusStarting          SessionStatus = 1
	SessionStatusIdle              SessionStatus = 2
	SessionStatusRunning           SessionStatus = 3
	SessionStatusWaitingPermission SessionStatus = 4
	SessionStatusExited            SessionStatus = 5
	SessionStatusError             SessionStatus = 6
)

// String returns the stable lowercase name used in JSON responses and operator status.
func (s SessionStatus) String() string {
	switch s {
	case SessionStatusStarting:
		return "starting"
	case SessionStatusIdle:
		return "idle"
	case SessionStatusRunning:
		return "running"
	case SessionStatusWaitingPermission:
		return "waiting_permission"
	case SessionStatusExited:
		return "exited"
	case SessionStatusError:
		return "error"
	default:
		return "unspecified"
	}
}

// EventKind categorizes events recorded in the per-session durable event log.
type EventKind int32

const (
	EventKindUnspecified         EventKind = 0
	EventKindSessionUpdate       EventKind = 1
	EventKindPermissionRequested EventKind = 2
	EventKindPermissionResolved  EventKind = 3
	EventKindStatusChanged       EventKind = 4
	EventKindStderr              EventKind = 5
	EventKindUserPrompt          EventKind = 6
	EventKindPromptResult        EventKind = 7
)

// AgentSummary describes one configured or auto-detected coding agent exposed by the supervisor.
type AgentSummary struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Command  string   `json:"command"`
	Args     []string `json:"args,omitempty"`
	Detected bool     `json:"detected"`
}

// PendingPermission describes a held agent->client session/request_permission RPC.
type PendingPermission struct {
	PermissionID  string    `json:"permissionId"`
	SessionID     string    `json:"sessionId"`
	Title         string    `json:"title"`
	ToolCallJSON  string    `json:"toolCallJson,omitempty"`
	OptionsJSON   string    `json:"optionsJson,omitempty"`
	RawParamsJSON string    `json:"rawParamsJson,omitempty"`
	CreateTime    time.Time `json:"createTime"`
}

// Clone returns a deep copy of PendingPermission.
func (p *PendingPermission) Clone() *PendingPermission {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

// SessionSummary describes a live or historical supervised ACP session.
type SessionSummary struct {
	SessionID          string               `json:"sessionId"`
	ServiceName        string               `json:"serviceName,omitempty"`
	ACPSessionID       string               `json:"acpSessionId,omitempty"`
	AgentID            string               `json:"agentId"`
	CWD                string               `json:"cwd"`
	Title              string               `json:"title,omitempty"`
	Status             SessionStatus        `json:"status"`
	GatewayMode        api.GatewayMode      `json:"gatewayMode,omitempty"`
	ActiveProvider     string               `json:"activeProvider,omitempty"`
	ActiveModel        string               `json:"activeModel,omitempty"`
	LastSeq            uint64               `json:"lastSeq"`
	PendingPermissions []*PendingPermission `json:"pendingPermissions,omitempty"`
	CreateTime         time.Time            `json:"createTime"`
	UpdateTime         time.Time            `json:"updateTime"`
	ExitCode           int32                `json:"exitCode,omitempty"`
	ErrorMessage       string               `json:"errorMessage,omitempty"`
	WrapSessionID      string               `json:"-"`
}

// Event is one ordered record stored in SQLite WAL and fanned out over SSE.
type Event struct {
	Seq               uint64
	SessionID         string
	Kind              EventKind
	EventTime         time.Time
	JSONRPCPayload    []byte
	Permission        *PendingPermission
	Status            SessionStatus
	StderrLine        string
	ResolvedOptionID  string
	ResolvedCancelled bool
}

// Clone returns a deep copy of Event safe for concurrent subscriber delivery.
func (e *Event) Clone() *Event {
	if e == nil {
		return nil
	}
	cp := *e
	cp.JSONRPCPayload = slices.Clone(e.JSONRPCPayload)
	cp.Permission = e.Permission.Clone()
	return &cp
}

// ServiceInfo describes the supervisor's capabilities, agents, workspaces, and gateway state.
type ServiceInfo struct {
	ServiceName      string            `json:"serviceName"`
	PeerID           string            `json:"peerId,omitempty"`
	Hostname         string            `json:"hostname,omitempty"`
	Agents           []AgentSummary    `json:"agents"`
	AllowedRoots     []string          `json:"allowedRoots"`
	Workspaces       []string          `json:"workspaces"`
	Sessions         []*SessionSummary `json:"sessions"`
	GatewayMode      string            `json:"gatewayMode,omitempty"`
	GatewayProviders []string          `json:"gatewayProviders,omitempty"`
	MeshModels       []string          `json:"meshModels,omitempty"`
	PairCodeRequired bool              `json:"pairCodeRequired"`
}

// CreateSessionParams specifies parameters for Supervisor.CreateSession.
type CreateSessionParams struct {
	AgentID        string
	CWD            string
	Title          string
	GatewayMode    api.GatewayMode
	PinnedProvider string
	PinnedModel    string
}

// CreateSessionResult holds the spawned session summary and cached child handshake JSON.
type CreateSessionResult struct {
	Session              *SessionSummary
	InitializeResultJSON string
	SessionNewResultJSON string
}
