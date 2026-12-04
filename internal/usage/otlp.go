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
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/agentmesh/api"
	golog "github.com/ipfs/go-log/v2"
)

var logger = golog.Logger("agentmesh-usage")

// OTLPSink pushes OpenTelemetry GenAI semantic-convention metrics over
// OTLP/HTTP JSON (POST <endpoint>/v1/metrics).
//
// HARD PRIVACY FIREWALL: OTLPSink strictly filters records to
// TrustZone == api.TrustZoneEnterprise. Personal public and on-device usage
// records are dropped before queuing and never leave the workstation.
type OTLPSink struct {
	endpoint string
	headers  map[string]string
	client   *http.Client

	ch        chan Record
	done      chan struct{}
	closeOnce sync.Once
	dropped   atomic.Int64
	filtered  atomic.Int64
}

// NewOTLPSink starts a background OTLP/HTTP JSON exporter. Passing an empty
// endpoint returns nil.
func NewOTLPSink(endpoint string, headers map[string]string, client *http.Client) *OTLPSink {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if endpoint == "" {
		return nil
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	hdrs := make(map[string]string, len(headers))
	for k, v := range headers {
		hdrs[k] = v
	}
	s := &OTLPSink{
		endpoint: endpoint,
		headers:  hdrs,
		client:   client,
		ch:       make(chan Record, 2048),
		done:     make(chan struct{}),
	}
	go s.run()
	return s
}

// Record queues an enterprise record for OTLP export. Non-enterprise records
// are rejected unconditionally by the privacy firewall.
func (s *OTLPSink) Record(rec Record) {
	if s == nil {
		return
	}
	if rec.TrustZone != api.TrustZoneEnterprise {
		s.filtered.Add(1)
		return
	}
	select {
	case s.ch <- rec:
	default:
		s.dropped.Add(1)
		gatewayUsageDroppedTotal.Inc()
	}
}

// FilteredCount returns how many non-enterprise records were withheld by the
// privacy firewall.
func (s *OTLPSink) FilteredCount() int64 {
	if s == nil {
		return 0
	}
	return s.filtered.Load()
}

// Close flushes queued enterprise records until ctx expires.
func (s *OTLPSink) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() { close(s.ch) })
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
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
	payload := buildOTLPMetricsPayload(batch)
	body, err := json.Marshal(payload)
	if err != nil {
		logger.Warnf("[Usage/OTLP] failed to marshal OTLP batch: %v", err)
		return
	}
	url := s.endpoint
	if !strings.HasSuffix(url, "/v1/metrics") {
		url += "/v1/metrics"
	}
	// Retry up to 3 times with short backoff.
	backoff := 200 * time.Millisecond
	for attempt := range 3 {
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range s.headers {
			req.Header.Set(k, v)
		}
		resp, err := s.client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return
			}
		}
		if attempt < 2 {
			time.Sleep(backoff)
			backoff *= 2
		}
	}
	logger.Warnf("[Usage/OTLP] failed to export %d enterprise usage records to %s", len(batch), url)
}

func buildOTLPMetricsPayload(batch []Record) map[string]any {
	var tokenPoints []map[string]any
	var durationPoints []map[string]any

	for _, rec := range batch {
		// Defense in depth: never serialize non-enterprise records.
		if rec.TrustZone != api.TrustZoneEnterprise {
			continue
		}
		tsNano := rec.EventTime.UTC().UnixNano()
		if tsNano <= 0 {
			tsNano = time.Now().UTC().UnixNano()
		}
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
			tokenPoints = append(tokenPoints, map[string]any{
				"timeUnixNano": tsNano,
				"asInt":        n,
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
				"timeUnixNano": tsNano,
				"asDouble":     float64(rec.DurationMs) / 1000.0,
				"attributes":   baseAttrs,
			})
		}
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
	}
}

func otlpStrAttr(k, v string) map[string]any {
	return map[string]any{
		"key":   k,
		"value": map[string]any{"stringValue": v},
	}
}
