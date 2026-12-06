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

// Package usage provides unified, zero-goroutine token/latency/cost metering,
// local SQLite persistence, Prometheus metrics, and privacy-firewalled
// private-zone OTLP export for Agent Mesh gateway and inference traffic.
package usage

import (
	"context"
	"errors"
	"math"
	"time"
)

// TokenUsage captures normalized token counts across OpenAI Chat, OpenAI
// Responses, Anthropic Messages, and Gemini GenAI.
type TokenUsage struct {
	InputTokens         int64
	OutputTokens        int64
	CacheReadTokens     int64
	CacheCreationTokens int64
	ReasoningTokens     int64
}

// Sanitize clamps any negative token counts to zero so malformed upstream
// responses cannot subtract from totals or poison metering sinks.
func (u *TokenUsage) Sanitize() {
	if u == nil {
		return
	}
	if u.InputTokens < 0 {
		u.InputTokens = 0
	}
	if u.OutputTokens < 0 {
		u.OutputTokens = 0
	}
	if u.CacheReadTokens < 0 {
		u.CacheReadTokens = 0
	}
	if u.CacheCreationTokens < 0 {
		u.CacheCreationTokens = 0
	}
	if u.ReasoningTokens < 0 {
		u.ReasoningTokens = 0
	}
}

// Total returns total billed/accounted tokens across all categories.
func (u TokenUsage) Total() int64 {
	u.Sanitize()
	return u.InputTokens + u.OutputTokens + u.CacheReadTokens + u.CacheCreationTokens + u.ReasoningTokens
}

// Sanitize clamps negative token/duration counts and non-finite/negative USD
// estimates to zero so SQLite batches and Prometheus counters stay valid.
func (r *Record) Sanitize() {
	if r == nil {
		return
	}
	r.Usage.Sanitize()
	if math.IsNaN(r.EstimatedCostUSD) || math.IsInf(r.EstimatedCostUSD, 0) || r.EstimatedCostUSD < 0 {
		r.EstimatedCostUSD = 0
	}
	if math.IsNaN(r.EstimatedSavedUSD) || math.IsInf(r.EstimatedSavedUSD, 0) || r.EstimatedSavedUSD < 0 {
		r.EstimatedSavedUSD = 0
	}
	if r.TTFTMs < 0 {
		r.TTFTMs = 0
	}
	if r.DurationMs < 0 {
		r.DurationMs = 0
	}
	if r.Failovers < 0 {
		r.Failovers = 0
	}
}

// Record holds non-sensitive metadata and token/cost telemetry for one gateway
// request. Prompt and completion bodies are never stored.
type Record struct {
	EventTime         time.Time
	RequestID         string
	SessionID         string
	Client            string
	Principal         string
	ActorNode         string
	MeshRoles         []string
	MeshTask          string
	TrustZone         string // private | public | on-device
	RouteKind         string // local-provider | mesh-peer | inbound-served | egress
	Provider          string
	RequestedModel    string
	ServedModel       string
	IngressProtocol   string
	UpstreamProtocol  string
	Translated        bool
	Failovers         int
	Usage             TokenUsage
	EstimatedCostUSD  float64
	EstimatedSavedUSD float64
	TTFTMs            int64
	DurationMs        int64
	HTTPStatus        int
	Decision          string // allow | deny | error
	ErrorCode         string
}

// Sink consumes immutable usage records.
type Sink interface {
	Record(rec Record)
	Close(ctx context.Context) error
}

// MultiSink fans out records to every non-nil child sink.
type MultiSink struct {
	sinks []Sink
}

// NewMultiSink builds a fan-out sink ignoring nil entries.
func NewMultiSink(sinks ...Sink) *MultiSink {
	out := make([]Sink, 0, len(sinks))
	for _, s := range sinks {
		if s != nil {
			out = append(out, s)
		}
	}
	return &MultiSink{sinks: out}
}

func (m *MultiSink) Record(rec Record) {
	if m == nil {
		return
	}
	for _, s := range m.sinks {
		s.Record(rec)
	}
}

func (m *MultiSink) Close(ctx context.Context) error {
	if m == nil {
		return nil
	}
	var errs []error
	for _, s := range m.sinks {
		if err := s.Close(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
