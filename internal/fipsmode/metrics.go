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

package fipsmode

import (
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// fipsInfo exposes the process's active FIPS 140-3 state and Go Cryptographic
// Module version as a constant info gauge on every component's /metrics endpoint.
var fipsInfo = promauto.NewGaugeVec(
	prometheus.GaugeOpts{
		Name: "agentmesh_fips_info",
		Help: "Active FIPS 140-3 cryptographic module state and version; always 1",
	},
	[]string{"enabled", "enforced", "module_version"},
)

func init() {
	fipsInfo.WithLabelValues(
		strconv.FormatBool(Enabled()),
		strconv.FormatBool(Enforced()),
		ModuleVersion(),
	).Set(1)
}
