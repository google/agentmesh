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
	"github.com/google/agentmesh/api"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// What an operator running a PEP needs to see: which destinations this node
// was told to serve and serves, how each request was decided, and whether
// the credential the platform was supposed to deliver is there. Decisions
// are labelled by destination and outcome and not by caller, so the series
// count stays bounded by the policy document and not by the fleet.
var (
	egressDecisionsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "agentmesh_node_egress_decisions_total",
			Help: "Requests for egress destinations this node serves, by destination and outcome (allow, deny, inspection_blocked, inspection_unavailable, not_assigned, credential_unavailable, signing_failed, transform_failed)",
		},
		[]string{"destination", "outcome"},
	)

	egressAssignmentsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "agentmesh_node_egress_assignments_total",
			Help: "Egress assignments applied from the control plane, by outcome (registered, withdrawn, refused)",
		},
		[]string{"outcome"},
	)

	nodeStaticIngressDocuments = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "agentmesh_node_static_ingress_documents",
			Help: "Number of statically registered read-only ingress documents currently held by this node",
		},
	)
)

const (
	egressDestinationUnknown = "unknown"

	egressOutcomeAllow = "allow"
	egressOutcomeDeny  = "deny"
	// egressOutcomeInspectionBlocked is a verdict: an inspector read the
	// request or the upstream response and refused it. It is the outcome an
	// operator who configured inspection is looking for, so it is counted
	// separately from deny, which is a policy decision taken before any
	// inspector ran.
	egressOutcomeInspectionBlocked = "inspection_blocked"
	// egressOutcomeInspectionUnavailable is an inspector that could not answer
	// on a destination configured to fail closed. The request is refused
	// without a verdict, so it belongs with the other infrastructure failures
	// below rather than with inspection_blocked.
	egressOutcomeInspectionUnavailable = "inspection_unavailable"
	egressOutcomeNotAssigned           = "not_assigned"
	egressOutcomeCredentialUnavailable = "credential_unavailable"
	egressOutcomeSigningFailed         = "signing_failed"
	egressOutcomeTransformFailed       = "transform_failed"
)

func recordEgressDecision(destination, outcome string) {
	if destination == "" {
		destination = egressDestinationUnknown
	}
	egressDecisionsTotal.WithLabelValues(destination, outcome).Inc()
}

// egressMetricDestination returns host only when it is an egress destination
// currently assigned to n, bucketing arbitrary/unassigned caller-supplied hosts
// to "unknown" so Prometheus series stay bounded by the node's policy document.
func egressMetricDestination(n *AgentMeshNode, host string) string {
	if n != nil && n.services != nil && host != "" {
		if _, ok := n.services.GetTyped(api.ServiceType_SERVICE_TYPE_EGRESS, host); ok {
			return host
		}
	}
	return egressDestinationUnknown
}

func recordEgressAssignment(outcome string, count int) {
	if count > 0 {
		egressAssignmentsTotal.WithLabelValues(outcome).Add(float64(count))
	}
}
