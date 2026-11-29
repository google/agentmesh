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
	"crypto/tls"
	"net/http"
	"sync/atomic"
	"time"

	cpclient "github.com/google/agentmesh/internal/controlplane/client"
	"github.com/google/agentmesh/internal/tlsconfig"
)

// allowInsecureControlPlane is process-wide because the control-plane URL
// reaches the node from several places (flag, store, mobile FFI) and every
// request to it must be held to the same transport policy.
var allowInsecureControlPlane atomic.Bool

// controlPlaneTLSConfig and controlPlaneTransport hold the process-wide custom
// CA configuration set via --ca-cert (for package-level helpers like
// FetchControlPlaneInfo and as fallback when Options.CACertPath is unset).
var (
	controlPlaneTLSConfig atomic.Pointer[tls.Config]
	controlPlaneTransport atomic.Pointer[http.Transport]
)

// SetAllowInsecureControlPlane records the operator's --insecure-control-plane
// choice: plaintext http:// to a non-loopback control plane is then accepted.
func SetAllowInsecureControlPlane(allow bool) {
	allowInsecureControlPlane.Store(allow)
}

// SetCACertPath validates and loads the process-wide --ca-cert PEM bundle for
// mesh control plane HTTPS and router /wss connections. An empty path clears
// any previously configured CA bundle and restores system roots.
func SetCACertPath(path string) error {
	tlsCfg, err := tlsconfig.ClientTLSConfig(path)
	if err != nil {
		return err
	}
	controlPlaneTLSConfig.Store(tlsCfg)
	prev := controlPlaneTransport.Swap(cpclient.NewBaseTransport(tlsCfg))
	if prev != nil {
		prev.CloseIdleConnections()
	}
	return nil
}

// controlPlaneHTTPClient is the client for package-level requests the node
// makes to its control plane; the plaintext policy is re-checked on every hop.
func controlPlaneHTTPClient(timeout time.Duration) *http.Client {
	return cpclient.NewHTTPClientWithTransport(timeout, transportOrNil(controlPlaneTransport.Load()), allowInsecureControlPlane.Load, "agentmesh-node")
}

// meshTLSConfig returns the custom-CA TLS config for this node instance,
// falling back to the process-wide --ca-cert config when per-node Options
// did not set one.
func (n *AgentMeshNode) meshTLSConfig() *tls.Config {
	if n != nil && n.cpTLSConfig != nil {
		return n.cpTLSConfig
	}
	return controlPlaneTLSConfig.Load()
}

// cpHTTPClient returns an HTTP client for control-plane requests honoring this
// node's per-instance or process-wide --insecure-control-plane and --ca-cert
// settings.
func (n *AgentMeshNode) cpHTTPClient(timeout time.Duration) *http.Client {
	var base http.RoundTripper
	if n != nil && n.cpTransport != nil {
		base = n.cpTransport
	} else {
		base = transportOrNil(controlPlaneTransport.Load())
	}
	return cpclient.NewHTTPClientWithTransport(timeout, base, func() bool {
		return allowInsecureControlPlane.Load() || (n != nil && n.config.AllowInsecureControlPlane)
	}, "agentmesh-node")
}

// oidcHTTPClient returns an HTTP client for OIDC discovery, login, and token
// refresh. It enforces the plaintext transport policy (for local dev issuers)
// while always using system root CAs so a private mesh --ca-cert never breaks
// public OIDC providers.
func (n *AgentMeshNode) oidcHTTPClient(timeout time.Duration) *http.Client {
	return cpclient.NewHTTPClient(timeout, func() bool {
		return allowInsecureControlPlane.Load() || (n != nil && n.config.AllowInsecureControlPlane)
	}, "agentmesh-node")
}

// transportOrNil avoids returning a typed-nil *http.Transport as an interface
// value, which would break nil checks in cpclient.
func transportOrNil(tr *http.Transport) http.RoundTripper {
	if tr == nil {
		return nil
	}
	return tr
}
