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

package usage

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/agentmesh/api"
	golog "github.com/ipfs/go-log/v2"
)

var logger = golog.Logger("agentmesh-usage")

const otlpAttemptTimeout = 10 * time.Second

// OTLPSink pushes OpenTelemetry GenAI semantic-convention metrics over
// OTLP/HTTP JSON (POST <endpoint>/v1/metrics).
//
// HARD PRIVACY FIREWALL: OTLPSink strictly filters records to
// TrustZone == api.TrustZonePrivate. Public and on-device usage
// records are dropped before queuing and never leave the workstation.
type OTLPSink struct {
	endpoint    string
	logEndpoint string
	headers     map[string]string
	client      *http.Client

	exportCtx    context.Context
	exportCancel context.CancelFunc

	closeMu  sync.RWMutex
	closed   bool
	ch       chan Record
	done     chan struct{}
	dropped  atomic.Int64
	filtered atomic.Int64
}

// NewOTLPSink starts a background OTLP/HTTP JSON exporter. Passing an empty
// endpoint or an insecure non-loopback HTTP endpoint returns nil.
func NewOTLPSink(endpoint string, headers map[string]string, client *http.Client) *OTLPSink {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if endpoint == "" {
		return nil
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		logger.Warnf("[Usage/OTLP] ignoring invalid OTLP endpoint %q", endpoint)
		return nil
	}
	if u.Scheme == "http" && !api.IsLoopbackURL(endpoint) {
		logger.Warnf("[Usage/OTLP] refusing plaintext HTTP OTLP endpoint %s (require https:// for non-loopback hosts)", u.Host)
		return nil
	}
	if client == nil {
		client = &http.Client{
			Timeout: otlpAttemptTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	hdrs := make(map[string]string, len(headers))
	for k, v := range headers {
		hdrs[k] = v
	}
	exportCtx, exportCancel := context.WithCancel(context.Background())
	logEndpoint := u.Scheme + "://" + u.Host + u.Path
	s := &OTLPSink{
		endpoint:     endpoint,
		logEndpoint:  logEndpoint,
		headers:      hdrs,
		client:       client,
		exportCtx:    exportCtx,
		exportCancel: exportCancel,
		ch:           make(chan Record, 2048),
		done:         make(chan struct{}),
	}
	go s.run()
	return s
}

// Record queues a private-zone record for OTLP export. Public and on-device
// records are rejected unconditionally by the privacy firewall.
func (s *OTLPSink) Record(rec Record) {
	if s == nil {
		return
	}
	if rec.TrustZone != api.TrustZonePrivate {
		s.filtered.Add(1)
		return
	}
	s.closeMu.RLock()
	defer s.closeMu.RUnlock()
	if s.closed {
		s.dropped.Add(1)
		gatewayUsageDroppedTotal.WithLabelValues("otlp").Inc()
		return
	}
	select {
	case s.ch <- rec:
	default:
		s.dropped.Add(1)
		gatewayUsageDroppedTotal.WithLabelValues("otlp").Inc()
	}
}

// FilteredCount returns how many non-private records were withheld by the
// privacy firewall.
func (s *OTLPSink) FilteredCount() int64 {
	if s == nil {
		return 0
	}
	return s.filtered.Load()
}

// Close flushes queued private-zone records until ctx expires.
func (s *OTLPSink) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.closeMu.Lock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
	s.closeMu.Unlock()

	select {
	case <-s.done:
		s.exportCancel()
		return nil
	case <-ctx.Done():
		s.exportCancel()
		<-s.done
		return ctx.Err()
	}
}

func (s *OTLPSink) run() {
	defer close(s.done)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	batch := make([]Record, 0, 64)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		s.sendBatch(batch)
		batch = batch[:0]
	}

	for {
		select {
		case rec, ok := <-s.ch:
			if !ok {
				flush()
				return
			}
			batch = append(batch, rec)
			if len(batch) >= 64 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (s *OTLPSink) sendBatch(batch []Record) {
	payload, hasPoints := buildOTLPMetricsPayload(batch)
	if !hasPoints {
		return
	}
	body, err := json.Marshal(payload)
	if err != nil {
		logger.Warnf("[Usage/OTLP] failed to marshal OTLP batch: %v", err)
		return
	}
	targetURL := s.endpoint
	if !strings.HasSuffix(targetURL, "/v1/metrics") {
		targetURL += "/v1/metrics"
	}
	// Retry up to 3 times with short cancelable backoff.
	backoff := 200 * time.Millisecond
	var lastStatus int
	var lastErr error
	for attempt := range 3 {
		attemptCtx, cancel := context.WithTimeout(s.exportCtx, otlpAttemptTimeout)
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, targetURL, bytes.NewReader(body))
		if err != nil {
			cancel()
			logger.Warnf("[Usage/OTLP] failed to build OTLP request for %s: %v", s.logEndpoint, err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range s.headers {
			req.Header.Set(k, v)
		}
		resp, err := s.client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			cancel()
			lastStatus = resp.StatusCode
			lastErr = nil
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return
			}
			// Do not retry non-retryable 4xx responses (except 429).
			if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
				break
			}
		} else {
			cancel()
			lastErr = err
			if s.exportCtx.Err() != nil {
				return
			}
		}
		if attempt < 2 {
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-s.exportCtx.Done():
				timer.Stop()
				return
			}
			backoff *= 2
		}
	}
	logger.Warnf("[Usage/OTLP] failed to export %d private usage records to %s (status=%d err=%v)", len(batch), s.logEndpoint, lastStatus, lastErr)
}

func buildOTLPMetricsPayload(batch []Record) (map[string]any, bool) {
	var tokenPoints []map[string]any
	var durationPoints []map[string]any

	for _, rec := range batch {
		// Defense in depth: never serialize non-private records.
		if rec.TrustZone != api.TrustZonePrivate {
			continue
		}
		evTime := rec.EventTime.UTC()
		if evTime.IsZero() {
			evTime = time.Now().UTC()
		}
		tsNanoStr := strconv.FormatInt(evTime.UnixNano(), 10)
		baseAttrs := []map[string]any{
			otlpStrAttr("gen_ai.system", fallbackLabel(rec.Provider)),
			otlpStrAttr("gen_ai.request.model", fallbackLabel(rec.RequestedModel)),
			otlpStrAttr("gen_ai.response.model", fallbackLabel(firstNonEmpty(rec.ServedModel, rec.RequestedModel))),
			otlpStrAttr("agentmesh.trust_zone", rec.TrustZone),
			otlpStrAttr("agentmesh.client", fallbackLabel(rec.Client)),
			otlpStrAttr("agentmesh.decision", fallbackLabel(rec.Decision)),
		}
		if rec.Principal != "" {
			baseAttrs = append(baseAttrs, otlpStrAttr("agentmesh.principal", rec.Principal))
		}
		if rec.MeshTask != "" {
			baseAttrs = append(baseAttrs, otlpStrAttr("agentmesh.task", rec.MeshTask))
		}

		addTokens := func(tokenType string, n int64) {
			if n <= 0 {
				return
			}
			attrs := append(append([]map[string]any(nil), baseAttrs...), otlpStrAttr("gen_ai.token.type", tokenType))
			// OTLP/HTTP JSON (ProtoJSON) encodes 64-bit integer fields as decimal strings.
			tokenPoints = append(tokenPoints, map[string]any{
				"timeUnixNano": tsNanoStr,
				"asInt":        strconv.FormatInt(n, 10),
				"attributes":   attrs,
			})
		}
		addTokens("input", rec.Usage.InputTokens)
		addTokens("output", rec.Usage.OutputTokens)
		addTokens("cache_read", rec.Usage.CacheReadTokens)
		addTokens("cache_creation", rec.Usage.CacheCreationTokens)
		addTokens("reasoning", rec.Usage.ReasoningTokens)

		if rec.DurationMs > 0 {
			durationPoints = append(durationPoints, map[string]any{
				"timeUnixNano": tsNanoStr,
				"asDouble":     float64(rec.DurationMs) / 1000.0,
				"attributes":   baseAttrs,
			})
		}
	}

	if len(tokenPoints) == 0 && len(durationPoints) == 0 {
		return nil, false
	}

	metrics := []map[string]any{}
	if len(tokenPoints) > 0 {
		metrics = append(metrics, map[string]any{
			"name": "gen_ai.client.token.usage",
			"unit": "{token}",
			"sum": map[string]any{
				"aggregationTemporality": 1, // DELTA
				"isMonotonic":            true,
				"dataPoints":             tokenPoints,
			},
		})
	}
	if len(durationPoints) > 0 {
		metrics = append(metrics, map[string]any{
			"name": "gen_ai.client.operation.duration",
			"unit": "s",
			"gauge": map[string]any{
				"dataPoints": durationPoints,
			},
		})
	}

	return map[string]any{
		"resourceMetrics": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": []map[string]any{
						otlpStrAttr("service.name", "agentmesh-node"),
					},
				},
				"scopeMetrics": []map[string]any{
					{
						"scope":   map[string]any{"name": "github.com/google/agentmesh/internal/usage"},
						"metrics": metrics,
					},
				},
			},
		},
	}, true
}

func otlpStrAttr(k, v string) map[string]any {
	return map[string]any{
		"key":   k,
		"value": map[string]any{"stringValue": v},
	}
}
