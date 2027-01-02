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
	"fmt"
	"math"
	"strings"

	"github.com/google/agentmesh/api"
)

// ValidateModelPricing rejects negative, NaN, or infinite USD per-million rates.
func ValidateModelPricing(rate api.GatewayModelPricing) error {
	for _, field := range []struct {
		name string
		val  float64
	}{
		{"input_per_million", rate.InputPerMillion},
		{"output_per_million", rate.OutputPerMillion},
		{"cache_read_per_million", rate.CacheReadPerMillion},
		{"cache_write_per_million", rate.CacheWritePerMillion},
	} {
		if math.IsNaN(field.val) || math.IsInf(field.val, 0) || field.val < 0 {
			return fmt.Errorf("%s must be a finite non-negative number", field.name)
		}
	}
	return nil
}

// Pricer computes estimated USD spend and avoided cloud spend from token usage.
type Pricer struct {
	rates map[string]api.GatewayModelPricing
}

// defaultModelRates provides approximate per-1M-token USD reference rates for
// common public models so developers get immediate cost and savings estimates
// without writing YAML. Operators can override any model in gateway.usage.pricing.
//
// A key also matches longer IDs that start with it, so a release whose price
// differs from the shorter ID needs its own row. Long-context surcharges are not
// modeled. Sources:
//   - https://platform.claude.com/docs/en/about-claude/pricing
//   - https://developers.openai.com/api/docs/pricing
//   - https://ai.google.dev/gemini-api/docs/pricing
var defaultModelRates = map[string]api.GatewayModelPricing{
	// Anthropic Claude
	"claude-fable-5-2":  {InputPerMillion: 8.0, OutputPerMillion: 40.0, CacheReadPerMillion: 0.20, CacheWritePerMillion: 10.0},
	"claude-fable-5-1":  {InputPerMillion: 10.0, OutputPerMillion: 50.0, CacheReadPerMillion: 0.25, CacheWritePerMillion: 12.5},
	"claude-fable-5":    {InputPerMillion: 10.0, OutputPerMillion: 50.0, CacheReadPerMillion: 1.0, CacheWritePerMillion: 12.5},
	"claude-opus-5-6":   {InputPerMillion: 4.0, OutputPerMillion: 20.0, CacheReadPerMillion: 0.20, CacheWritePerMillion: 5.0},
	"claude-opus-5-5":   {InputPerMillion: 4.0, OutputPerMillion: 20.0, CacheReadPerMillion: 0.20, CacheWritePerMillion: 5.0},
	"claude-opus-5":     {InputPerMillion: 5.0, OutputPerMillion: 25.0, CacheReadPerMillion: 0.50, CacheWritePerMillion: 6.25},
	"claude-opus-4-8":   {InputPerMillion: 5.0, OutputPerMillion: 25.0, CacheReadPerMillion: 0.50, CacheWritePerMillion: 6.25},
	"claude-opus-4-7":   {InputPerMillion: 5.0, OutputPerMillion: 25.0, CacheReadPerMillion: 0.50, CacheWritePerMillion: 6.25},
	"claude-opus-4-6":   {InputPerMillion: 5.0, OutputPerMillion: 25.0, CacheReadPerMillion: 0.50, CacheWritePerMillion: 6.25},
	"claude-opus-4-5":   {InputPerMillion: 5.0, OutputPerMillion: 25.0, CacheReadPerMillion: 0.50, CacheWritePerMillion: 6.25},
	"claude-opus-4":     {InputPerMillion: 15.0, OutputPerMillion: 75.0, CacheReadPerMillion: 1.5, CacheWritePerMillion: 18.75},
	"claude-sonnet-5-6": {InputPerMillion: 2.0, OutputPerMillion: 10.0, CacheReadPerMillion: 0.10, CacheWritePerMillion: 2.5},
	"claude-sonnet-5-5": {InputPerMillion: 2.0, OutputPerMillion: 10.0, CacheReadPerMillion: 0.10, CacheWritePerMillion: 2.5},
	"claude-sonnet-5":   {InputPerMillion: 2.0, OutputPerMillion: 10.0, CacheReadPerMillion: 0.20, CacheWritePerMillion: 2.5},
	"claude-sonnet-4":   {InputPerMillion: 3.0, OutputPerMillion: 15.0, CacheReadPerMillion: 0.30, CacheWritePerMillion: 3.75},
	"claude-3-7-sonnet": {InputPerMillion: 3.0, OutputPerMillion: 15.0, CacheReadPerMillion: 0.30, CacheWritePerMillion: 3.75},
	"claude-3-5-sonnet": {InputPerMillion: 3.0, OutputPerMillion: 15.0, CacheReadPerMillion: 0.30, CacheWritePerMillion: 3.75},
	"claude-haiku-5-5":  {InputPerMillion: 0.10, OutputPerMillion: 0.50, CacheReadPerMillion: 0.01, CacheWritePerMillion: 0.125},
	"claude-haiku-4":    {InputPerMillion: 1.0, OutputPerMillion: 5.0, CacheReadPerMillion: 0.10, CacheWritePerMillion: 1.25},
	"claude-3-5-haiku":  {InputPerMillion: 0.80, OutputPerMillion: 4.0, CacheReadPerMillion: 0.08, CacheWritePerMillion: 1.0},

	// OpenAI GPT / o-series / Codex
	"gpt-6.3-astra": {InputPerMillion: 8.0, OutputPerMillion: 40.0, CacheReadPerMillion: 0.40},
	"gpt-6.2-astra": {InputPerMillion: 8.0, OutputPerMillion: 40.0, CacheReadPerMillion: 0.40},
	"gpt-6-astra":   {InputPerMillion: 10.0, OutputPerMillion: 50.0, CacheReadPerMillion: 1.0},
	"gpt-6.2-sol":   {InputPerMillion: 2.0, OutputPerMillion: 10.0, CacheReadPerMillion: 0.10},
	"gpt-6.1-sol":   {InputPerMillion: 2.0, OutputPerMillion: 10.0, CacheReadPerMillion: 0.10},
	"gpt-6-sol":     {InputPerMillion: 2.0, OutputPerMillion: 10.0, CacheReadPerMillion: 0.20},
	"gpt-6.1-terra": {InputPerMillion: 1.0, OutputPerMillion: 5.0, CacheReadPerMillion: 0.05},
	"gpt-6-luna":    {InputPerMillion: 0.10, OutputPerMillion: 0.50, CacheReadPerMillion: 0.01},
	"gpt-5.6":       {InputPerMillion: 5.0, OutputPerMillion: 30.0, CacheReadPerMillion: 0.50},
	"gpt-5.6-terra": {InputPerMillion: 2.0, OutputPerMillion: 12.0, CacheReadPerMillion: 0.20},
	"gpt-5.6-luna":  {InputPerMillion: 0.20, OutputPerMillion: 1.20, CacheReadPerMillion: 0.02},
	"gpt-5.5":       {InputPerMillion: 5.0, OutputPerMillion: 30.0, CacheReadPerMillion: 0.50},
	"gpt-5.4":       {InputPerMillion: 2.50, OutputPerMillion: 15.0, CacheReadPerMillion: 0.25},
	"gpt-5.4-mini":  {InputPerMillion: 0.75, OutputPerMillion: 4.50, CacheReadPerMillion: 0.075},
	"gpt-5.4-nano":  {InputPerMillion: 0.20, OutputPerMillion: 1.25, CacheReadPerMillion: 0.02},
	"gpt-5.3-codex": {InputPerMillion: 1.75, OutputPerMillion: 14.0, CacheReadPerMillion: 0.175},
	"gpt-5.2":       {InputPerMillion: 1.75, OutputPerMillion: 14.0, CacheReadPerMillion: 0.175},
	"gpt-5":         {InputPerMillion: 1.25, OutputPerMillion: 10.0, CacheReadPerMillion: 0.125},
	"gpt-5-mini":    {InputPerMillion: 0.25, OutputPerMillion: 2.0, CacheReadPerMillion: 0.025},
	"gpt-4.1":       {InputPerMillion: 2.0, OutputPerMillion: 8.0, CacheReadPerMillion: 0.50},
	"gpt-4.1-mini":  {InputPerMillion: 0.40, OutputPerMillion: 1.60, CacheReadPerMillion: 0.10},
	"gpt-4o":        {InputPerMillion: 2.50, OutputPerMillion: 10.0, CacheReadPerMillion: 1.25},
	"gpt-4o-mini":   {InputPerMillion: 0.15, OutputPerMillion: 0.60, CacheReadPerMillion: 0.075},
	"o3":            {InputPerMillion: 2.0, OutputPerMillion: 8.0, CacheReadPerMillion: 0.50},
	"o4-mini":       {InputPerMillion: 1.10, OutputPerMillion: 4.40, CacheReadPerMillion: 0.275},
	"codex-mini":    {InputPerMillion: 1.50, OutputPerMillion: 6.0, CacheReadPerMillion: 0.375},

	// Google Gemini. The 3.8 and 3.6 Flash rates are the ones from January 1, 2027.
	"gemini-4-carbon":       {InputPerMillion: 4.0, OutputPerMillion: 20.0, CacheReadPerMillion: 0.20},
	"gemini-4-neon":         {InputPerMillion: 3.0, OutputPerMillion: 15.0, CacheReadPerMillion: 0.15},
	"gemini-4-hydrogen":     {InputPerMillion: 1.50, OutputPerMillion: 7.50, CacheReadPerMillion: 0.075},
	"gemini-helium":         {InputPerMillion: 1.50, OutputPerMillion: 7.50, CacheReadPerMillion: 0.075},
	"gemini-3.8-flash":      {InputPerMillion: 1.50, OutputPerMillion: 7.50, CacheReadPerMillion: 0.15},
	"gemini-3.6-flash":      {InputPerMillion: 1.50, OutputPerMillion: 7.50, CacheReadPerMillion: 0.15},
	"gemini-3.5-flash-lite": {InputPerMillion: 0.30, OutputPerMillion: 2.50, CacheReadPerMillion: 0.03},
	"gemini-3.1-pro":        {InputPerMillion: 2.00, OutputPerMillion: 12.0, CacheReadPerMillion: 0.20},
	"gemini-3.1-flash-lite": {InputPerMillion: 0.25, OutputPerMillion: 1.50, CacheReadPerMillion: 0.025},
	"gemini-3-pro":          {InputPerMillion: 2.00, OutputPerMillion: 12.0, CacheReadPerMillion: 0.50},
	"gemini-3-flash":        {InputPerMillion: 0.50, OutputPerMillion: 3.00, CacheReadPerMillion: 0.05},
	"gemini-pro-latest":     {InputPerMillion: 1.25, OutputPerMillion: 10.0, CacheReadPerMillion: 0.31},
	"gemini-flash-latest":   {InputPerMillion: 0.30, OutputPerMillion: 2.50, CacheReadPerMillion: 0.075},
	"gemini-2.5-pro":        {InputPerMillion: 1.25, OutputPerMillion: 10.0, CacheReadPerMillion: 0.31},
	"gemini-2.5-flash":      {InputPerMillion: 0.30, OutputPerMillion: 2.50, CacheReadPerMillion: 0.075},
	"gemini-2.5-flash-lite": {InputPerMillion: 0.10, OutputPerMillion: 0.40, CacheReadPerMillion: 0.01},
	"gemini-2.0-flash":      {InputPerMillion: 0.10, OutputPerMillion: 0.40, CacheReadPerMillion: 0.025},
}

// referenceCloudRate is used to estimate avoided public-cloud spend when a
// prompt runs on an on-device model or private mesh GPU peer whose own model
// ID has no public cloud rate (comparable to mid-tier coding model pricing).
var referenceCloudRate = api.GatewayModelPricing{
	InputPerMillion:     1.50,
	OutputPerMillion:    6.00,
	CacheReadPerMillion: 0.30,
}

// NewPricer creates a Pricer merging built-in defaults with operator overrides.
func NewPricer(overrides map[string]api.GatewayModelPricing) *Pricer {
	rates := make(map[string]api.GatewayModelPricing, len(defaultModelRates)+len(overrides))
	for k, v := range defaultModelRates {
		rates[strings.ToLower(k)] = v
	}
	for k, v := range overrides {
		if err := ValidateModelPricing(v); err != nil {
			logger.Warnw("[Usage] ignoring invalid pricing override", "model", k, "error", err)
			continue
		}
		rates[strings.ToLower(strings.TrimSpace(k))] = v
	}
	return &Pricer{rates: rates}
}

// Lookup finds the most specific rate matching model (exact match first, then
// longest prefix after stripping any provider prefix or "models/" prefix).
func (p *Pricer) Lookup(model string) (api.GatewayModelPricing, bool) {
	if p == nil || model == "" {
		return api.GatewayModelPricing{}, false
	}
	norm := normalizeModelKey(model)
	if rate, ok := p.rates[norm]; ok {
		return rate, true
	}
	bestLen := 0
	var best api.GatewayModelPricing
	for prefix, rate := range p.rates {
		if hasModelPrefix(norm, prefix) && len(prefix) > bestLen {
			bestLen = len(prefix)
			best = rate
		}
	}
	if bestLen > 0 {
		return best, true
	}
	return api.GatewayModelPricing{}, false
}

// Estimate computes USD cost for u under model's rate.
func (p *Pricer) Estimate(model string, u TokenUsage) (float64, bool) {
	rate, ok := p.Lookup(model)
	if !ok {
		return 0, false
	}
	return computeUSD(rate, u), true
}

// Apply populates EstimatedCostUSD and EstimatedSavedUSD on rec.
// On-device and mesh-peer calls report $0 direct public spend and compute
// EstimatedSavedUSD against the requested model's cloud rate (or reference rate).
func (p *Pricer) Apply(rec *Record) {
	if rec == nil {
		return
	}
	rec.Sanitize()
	if rec.Usage.Total() == 0 {
		return
	}
	if rec.TrustZone == api.TrustZoneOnDevice || rec.RouteKind == "mesh-peer" {
		rec.EstimatedCostUSD = 0
		if saved, ok := p.Estimate(rec.RequestedModel, rec.Usage); ok {
			rec.EstimatedSavedUSD = saved
			return
		}
		if saved, ok := p.Estimate(rec.ServedModel, rec.Usage); ok {
			rec.EstimatedSavedUSD = saved
			return
		}
		rec.EstimatedSavedUSD = computeUSD(referenceCloudRate, rec.Usage)
		return
	}
	if cost, ok := p.Estimate(rec.ServedModel, rec.Usage); ok {
		rec.EstimatedCostUSD = cost
		return
	}
	if cost, ok := p.Estimate(rec.RequestedModel, rec.Usage); ok {
		rec.EstimatedCostUSD = cost
	}
}

func computeUSD(rate api.GatewayModelPricing, u TokenUsage) float64 {
	u.Sanitize()
	if ValidateModelPricing(rate) != nil {
		return 0
	}
	const perMillion = 1_000_000.0
	cost := float64(u.InputTokens)*rate.InputPerMillion/perMillion +
		float64(u.OutputTokens+u.ReasoningTokens)*rate.OutputPerMillion/perMillion +
		float64(u.CacheReadTokens)*rate.CacheReadPerMillion/perMillion +
		float64(u.CacheCreationTokens)*rate.CacheWritePerMillion/perMillion
	if math.IsNaN(cost) || math.IsInf(cost, 0) || cost < 0 {
		return 0
	}
	return cost
}

func normalizeModelKey(model string) string {
	m := strings.ToLower(strings.TrimSpace(model))
	m = strings.TrimPrefix(m, "models/")
	if _, rest, ok := strings.Cut(m, ":"); ok && rest != "" {
		// Keep Ollama tag like "qwen3:32b" intact if prefix isn't a known route,
		// only strip gateway prefixes like "mesh:", "anthropic:", "openai:", "gemini:".
		prefix := strings.TrimSuffix(m, ":"+rest)
		switch prefix {
		case "mesh", "anthropic", "openai", "gemini", "vertex", "bedrock", "azure", "openrouter", "aimlapi":
			m = rest
		}
	}
	if idx := strings.LastIndex(m, "/"); idx >= 0 && idx < len(m)-1 {
		m = m[idx+1:]
	}
	// Strip AWS Bedrock cross-region and vendor dot prefixes
	// (e.g. "us.anthropic.claude-sonnet-4-20250514-v1:0").
	for _, geo := range []string{"us.", "eu.", "apac.", "global."} {
		m = strings.TrimPrefix(m, geo)
	}
	for _, vendor := range []string{"anthropic.", "amazon.", "meta.", "mistral.", "cohere.", "deepseek."} {
		m = strings.TrimPrefix(m, vendor)
	}
	return m
}

func hasModelPrefix(norm, prefix string) bool {
	if !strings.HasPrefix(norm, prefix) {
		return false
	}
	if len(norm) == len(prefix) {
		return true
	}
	switch norm[len(prefix)] {
	case '-', '@', ':', '.', '_':
		return true
	default:
		return false
	}
}
