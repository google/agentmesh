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
	"context"
	"strconv"
	"strings"
	"sync"

	"github.com/google/agentmesh/api"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	gatewayRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "agentmesh_gateway_requests_total",
			Help: "Total LLM gateway requests by trust zone, provider, model, protocol, status, and decision",
		},
		[]string{"trust_zone", "provider", "model", "ingress_protocol", "upstream_protocol", "status", "decision"},
	)

	gatewayTokensTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "agentmesh_gateway_tokens_total",
			Help: "Total tokens metered by the Agent Mesh gateway",
		},
		[]string{"trust_zone", "provider", "model", "client", "token_type"},
	)

	gatewayCostUSDTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "agentmesh_gateway_cost_usd_total",
			Help: "Estimated direct USD spend metered by the Agent Mesh gateway",
		},
		[]string{"trust_zone", "provider", "model"},
	)

	gatewaySavedUSDTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "agentmesh_gateway_saved_usd_total",
			Help: "Estimated public-cloud USD spend avoided via private mesh or on-device models",
		},
		[]string{"trust_zone", "provider", "model"},
	)

	gatewayTTFTSeconds = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "agentmesh_gateway_ttft_seconds",
			Help:    "Time to first generated token through the Agent Mesh gateway",
			Buckets: []float64{0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30},
		},
		[]string{"trust_zone", "provider"},
	)

	gatewayUsageDroppedTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "agentmesh_gateway_usage_dropped_total",
			Help: "Usage records dropped because an async telemetry queue was full or closed",
		},
		[]string{"sink"},
	)

	gatewayUsageUnparsedTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "agentmesh_gateway_usage_unparsed_total",
			Help: "Responses recorded with zero tokens because their usage could not be read, by protocol and reason",
		},
		[]string{"protocol", "reason"},
	)

	gatewayModeGauge = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "agentmesh_gateway_mode",
			Help: "Currently active default gateway mode (1 for active mode, 0 otherwise)",
		},
		[]string{"mode"},
	)
)

// SetGatewayModeMetric updates the active mode gauge across all known modes.
func SetGatewayModeMetric(active api.GatewayMode) {
	for _, m := range []api.GatewayMode{
		api.GatewayMode_GATEWAY_MODE_PUBLIC,
		api.GatewayMode_GATEWAY_MODE_MESH,
		api.GatewayMode_GATEWAY_MODE_BOTH,
		api.GatewayMode_GATEWAY_MODE_OFFLINE,
	} {
		v := 0.0
		if m == active {
			v = 1.0
		}
		gatewayModeGauge.WithLabelValues(api.GatewayModeString(m)).Set(v)
	}
}

const (
	maxTrackedGatewayModels = 128
	maxGatewayModelLabelLen = 64
)

// PrometheusSink records low-cardinality gateway telemetry into Prometheus.
type PrometheusSink struct {
	mu           sync.RWMutex
	trackedModel map[string]struct{}
	modelLimit   int
}

func NewPrometheusSink() *PrometheusSink {
	return &PrometheusSink{
		trackedModel: make(map[string]struct{}),
		modelLimit:   maxTrackedGatewayModels,
	}
}

func (p *PrometheusSink) Record(rec Record) {
	rec.Sanitize()
	zone := fallbackLabel(rec.TrustZone)
	provider := prometheusProviderLabel(rec)
	model := p.prometheusModelLabel(rec)
	client := fallbackLabel(rec.Client)
	inProto := fallbackLabel(rec.IngressProtocol)
	upProto := fallbackLabel(rec.UpstreamProtocol)
	decision := fallbackLabel(rec.Decision)
	status := strconv.Itoa(rec.HTTPStatus)

	gatewayRequestsTotal.WithLabelValues(zone, provider, model, inProto, upProto, status, decision).Inc()

	if rec.Usage.InputTokens > 0 {
		gatewayTokensTotal.WithLabelValues(zone, provider, model, client, "input").Add(float64(rec.Usage.InputTokens))
	}
	if rec.Usage.OutputTokens > 0 {
		gatewayTokensTotal.WithLabelValues(zone, provider, model, client, "output").Add(float64(rec.Usage.OutputTokens))
	}
	if rec.Usage.CacheReadTokens > 0 {
		gatewayTokensTotal.WithLabelValues(zone, provider, model, client, "cache_read").Add(float64(rec.Usage.CacheReadTokens))
	}
	if rec.Usage.CacheCreationTokens > 0 {
		gatewayTokensTotal.WithLabelValues(zone, provider, model, client, "cache_creation").Add(float64(rec.Usage.CacheCreationTokens))
	}
	if rec.Usage.ReasoningTokens > 0 {
		gatewayTokensTotal.WithLabelValues(zone, provider, model, client, "reasoning").Add(float64(rec.Usage.ReasoningTokens))
	}
	if rec.EstimatedCostUSD > 0 {
		gatewayCostUSDTotal.WithLabelValues(zone, provider, model).Add(rec.EstimatedCostUSD)
	}
	if rec.EstimatedSavedUSD > 0 {
		gatewaySavedUSDTotal.WithLabelValues(zone, provider, model).Add(rec.EstimatedSavedUSD)
	}
	if rec.TTFTMs > 0 {
		gatewayTTFTSeconds.WithLabelValues(zone, provider).Observe(float64(rec.TTFTMs) / 1000.0)
	}
}

func (p *PrometheusSink) Close(context.Context) error { return nil }

func fallbackLabel(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// prometheusProviderLabel prevents arbitrary CONNECT/HTTP proxy target hosts
// from creating unbounded Prometheus series on egress proxy records.
func prometheusProviderLabel(rec Record) string {
	if rec.RouteKind == "egress" {
		if rec.Decision == "deny" {
			return "egress_denied"
		}
		return "egress"
	}
	return fallbackLabel(rec.Provider)
}

// prometheusModelLabel prevents unbounded time-series cardinality from arbitrary
// client-supplied model strings on denied, unserved, or overflow requests.
func (p *PrometheusSink) prometheusModelLabel(rec Record) string {
	if rec.ServedModel != "" {
		return p.boundModelLabel(rec.ServedModel)
	}
	if rec.Decision == "deny" || rec.HTTPStatus == 400 || rec.HTTPStatus == 401 || rec.HTTPStatus == 403 || rec.HTTPStatus == 404 {
		return "denied"
	}
	return "unknown"
}

func (p *PrometheusSink) boundModelLabel(model string) string {
	model = strings.ToValidUTF8(model, "\uFFFD")
	if len(model) > maxGatewayModelLabelLen {
		cut := 0
		for i := range model {
			if i > maxGatewayModelLabelLen {
				break
			}
			cut = i
		}
		model = model[:cut]
	}
	limit := p.modelLimit
	if limit <= 0 {
		limit = maxTrackedGatewayModels
	}
	p.mu.RLock()
	_, ok := p.trackedModel[model]
	p.mu.RUnlock()
	if ok {
		return model
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.trackedModel == nil {
		p.trackedModel = make(map[string]struct{})
	}
	if _, ok := p.trackedModel[model]; ok {
		return model
	}
	if len(p.trackedModel) >= limit {
		return "other"
	}
	p.trackedModel[model] = struct{}{}
	return model
}
