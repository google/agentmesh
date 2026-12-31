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
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	cpclient "github.com/google/agentmesh/internal/controlplane/client"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/tlsconfig"
)

// allowInsecureControlPlane is process-wide because the control-plane URL
// reaches the node from several places (flag, store) and every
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

type restoreGateRoundTripper struct {
	node *AgentMeshNode
	base http.RoundTripper
}

func (rt *restoreGateRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.node != nil && rt.node.IsRestoreFrozen() {
		if req == nil || req.URL == nil || req.Method != http.MethodPost {
			return nil, ErrRestoreGateFrozen
		}
		if err := rt.node.CheckOutboundAllowed(req.URL.String()); err != nil {
			return nil, err
		}
		if req.Host != "" {
			if strings.ContainsAny(req.Host, "/\\?#@") {
				return nil, ErrRestoreGateFrozen
			}
			us, uh, up, uOK := normalizedOrigin(req.URL.String())
			hs, hh, hp, hOK := normalizedOrigin(req.URL.Scheme + "://" + req.Host)
			if !uOK || !hOK || us != hs || uh != hh || up != hp {
				return nil, ErrRestoreGateFrozen
			}
		}
	}
	base := rt.base
	if base == nil {
		fipsActive := fipsmode.Active() || (rt.node != nil && rt.node.config.FIPS)
		base = fipsmode.HTTPTransportForMode(nil, fipsActive)
	}
	return base.RoundTrip(req)
}

// restoreGatedHTTPClient returns an HTTP client whose *http.Transport enforces
// the post-restore entropy gate (rejecting all outbound dials while frozen) and
// FIPS 140-3 TLS policy. Returning a hardened *http.Transport directly allows
// downstream callers (such as credprovider) to pass it through
// fipsmode.HTTPTransport without triggering custom-RoundTripper rejection.
func (n *AgentMeshNode) restoreGatedHTTPClient(timeout time.Duration) *http.Client {
	fipsActive := fipsmode.Active() || (n != nil && n.config.FIPS)
	base := fipsmode.HTTPTransportForMode(nil, fipsActive)
	if tr, ok := base.(*http.Transport); ok {
		cloned := tr.Clone()
		cloned.DisableKeepAlives = true
		baseDial := cloned.DialContext
		if baseDial == nil {
			baseDial = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		}
		cloned.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if n != nil && n.IsRestoreFrozen() {
				return nil, ErrRestoreGateFrozen
			}
			return baseDial(ctx, network, addr)
		}
		if cloned.DialTLSContext != nil {
			baseDialTLS := cloned.DialTLSContext
			cloned.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if n != nil && n.IsRestoreFrozen() {
					return nil, ErrRestoreGateFrozen
				}
				return baseDialTLS(ctx, network, addr)
			}
		}
		return &http.Client{
			Timeout:   timeout,
			Transport: cloned,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				if n != nil && n.IsRestoreFrozen() {
					return ErrRestoreGateFrozen
				}
				return nil
			},
		}
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &restoreGateRoundTripper{
			node: n,
			base: base,
		},
	}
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
// settings, and enforcing CheckOutboundAllowed on every request/redirect while
// the post-restore entropy gate is frozen.
func (n *AgentMeshNode) cpHTTPClient(timeout time.Duration) *http.Client {
	var base http.RoundTripper
	if n != nil && n.cpTransport != nil {
		base = n.cpTransport
	} else {
		base = transportOrNil(controlPlaneTransport.Load())
	}
	c := cpclient.NewHTTPClientWithTransport(timeout, base, func() bool {
		return allowInsecureControlPlane.Load() || (n != nil && n.config.AllowInsecureControlPlane)
	}, "agentmesh-node")
	if n != nil {
		c.Transport = &restoreGateRoundTripper{node: n, base: c.Transport}
	}
	return c
}

// oidcHTTPClient returns an HTTP client for OIDC discovery, login, and token
// refresh. It enforces the plaintext transport policy (for local dev issuers)
// while always using system root CAs so a private mesh --ca-cert never breaks
// public OIDC providers, and blocks outbound traffic while restore-frozen.
func (n *AgentMeshNode) oidcHTTPClient(timeout time.Duration) *http.Client {
	c := cpclient.NewHTTPClient(timeout, func() bool {
		return allowInsecureControlPlane.Load() || (n != nil && n.config.AllowInsecureControlPlane)
	}, "agentmesh-node")
	if n != nil {
		c.Transport = &restoreGateRoundTripper{node: n, base: c.Transport}
	}
	return c
}

// transportOrNil avoids returning a typed-nil *http.Transport as an interface
// value, which would break nil checks in cpclient.
func transportOrNil(tr *http.Transport) http.RoundTripper {
	if tr == nil {
		return nil
	}
	return tr
}
