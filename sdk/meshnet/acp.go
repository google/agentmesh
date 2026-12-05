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

package meshnet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/node"
	"github.com/libp2p/go-libp2p/core/peer"
)

// ACPOptions configures an in-process Agent Client Protocol (ACP) HTTP/SSE
// service registered on a Server via ListenACP. ACP services are strictly
// private mesh-internal endpoints and are never exposed on external router
// HTTP ingress.
type ACPOptions struct {
	// Name is the service name published under acp://<Name>. Required.
	Name string
	// Description is advertised in system://mesh.catalog discovery responses.
	Description string
	// NoAnnounce skips directory announcements while still serving streams from
	// peers that dial this PeerID directly.
	NoAnnounce bool
}

// ACPEndpoint holds the private in-memory listener and canonical mesh URL for
// an ACP service registered via Server.ListenACP.
type ACPEndpoint struct {
	// PrivateListener delivers HTTP/SSE requests from authenticated mesh peers
	// over /libp2p-http. Call Server.WhoIs(r.RemoteAddr) inside handlers for the
	// cryptographically verified caller identity.
	PrivateListener net.Listener
	// PrivateURL is http://agentmesh.local/mesh/<peer_id>/acp/<name>.
	PrivateURL *url.URL
	// Close unregisters the service, withdraws its directory keys, and closes
	// PrivateListener.
	Close func() error
}

// ACPStream is a half-closable bidirectional pass-through stream over
// /mesh/acp/1.0.0 returned by Server.DialACP.
type ACPStream interface {
	io.ReadWriteCloser
	CloseWrite() error
}

type meshnetACPService struct {
	s           *Server
	name        string
	description string
	noAnnounce  bool
	privateLn   *inprocListener
}

var (
	_ node.Service             = (*meshnetACPService)(nil)
	_ node.UnannouncedService  = (*meshnetACPService)(nil)
	_ node.ExternalIngressGate = (*meshnetACPService)(nil)
)

func (svc *meshnetACPService) Info() *api.ServiceInfo {
	return &api.ServiceInfo{
		Type:        api.ServiceType_SERVICE_TYPE_ACP,
		Name:        svc.name,
		Description: svc.description,
	}
}

func (svc *meshnetACPService) Init(context.Context) error { return nil }
func (svc *meshnetACPService) NoAnnounce() bool           { return svc.noAnnounce }
func (svc *meshnetACPService) ExternalIngressAllowed() bool {
	return false
}

func (svc *meshnetACPService) Teardown() error {
	return svc.privateLn.Close()
}

func (svc *meshnetACPService) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller, externalIngress := svc.s.callerInfoFromRequest(r)
		if externalIngress {
			svc.s.log().Warn("refusing external ingress request for private ACP service", "service", svc.name)
			http.Error(w, "Service not found", http.StatusNotFound)
			return
		}
		if caller == nil {
			svc.s.log().Warn("refusing ACP request with unverified caller identity", "service", svc.name)
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		svc.s.deliverHTTP(w, r, svc.privateLn, caller, nil)
	})
}

// ListenACP registers a private mesh-internal ACP service (acp://<Name>) on the
// running Server, announces it to the mesh directory (unless NoAnnounce is true),
// and returns an in-memory net.Listener suitable for http.Server.Serve (supporting
// both HTTP JSON-RPC POST and Server-Sent Events streaming with immediate flushing).
func (s *Server) ListenACP(ctx context.Context, opts ACPOptions) (*ACPEndpoint, error) {
	n := s.runningNode()
	if n == nil || n.Services() == nil {
		return nil, errors.New("meshnet: Server is not running (call Up first)")
	}
	_, _, peerID, _ := s.stateSnapshot()
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		return nil, errors.New("meshnet: ACPOptions.Name is required")
	}
	if err := api.ValidateServiceFormat(api.ACPServicePrefix + name); err != nil {
		return nil, fmt.Errorf("meshnet: invalid ACP service name %q: %w", name, err)
	}
	if n.IsServiceRegistered(name) {
		return nil, fmt.Errorf("meshnet: service %q is already registered", name)
	}

	privURL, err := url.Parse(fmt.Sprintf("http://agentmesh.local/mesh/%s/%s/%s", peerID.String(), api.ServiceTypeStringACP, name))
	if err != nil {
		return nil, err
	}

	privLn := newInprocListener("meshnet:private:acp:" + name)
	svc := &meshnetACPService{
		s:           s,
		name:        name,
		description: opts.Description,
		noAnnounce:  opts.NoAnnounce,
		privateLn:   privLn,
	}

	if err := n.Services().Register(ctx, svc); err != nil {
		_ = svc.Teardown()
		return nil, fmt.Errorf("meshnet: register ACP service %q: %w", name, err)
	}

	if !opts.NoAnnounce && n.Directory != nil {
		peerCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := n.Directory.Provide(peerCtx, api.PeerKey(peerID), ""); err != nil && ctx.Err() == nil {
			s.log().Debug("peer directory announcement skipped or failed during ListenACP",
				"peer_id", peerID.String(),
				"service", name,
				"error", err,
			)
		}
		cancel()
	}

	var closeOnce sync.Once
	closeFn := func() error {
		closeOnce.Do(func() {
			uCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if uErr := n.UnregisterService(uCtx, name); uErr != nil {
				s.log().Warn("failed unregistering ACP service", "service", name, "error", uErr)
			}
			_ = svc.Teardown()
		})
		return nil
	}

	return &ACPEndpoint{
		PrivateListener: privLn,
		PrivateURL:      privURL,
		Close:           closeFn,
	}, nil
}

// DialACP opens a raw authenticated /mesh/acp/1.0.0 bidirectional pass-through
// stream to a remote command-backed ACP service (acp://<serviceName>), verifying
// the provider's Biscuit, publish grant, and requiredLabels before returning.
func (s *Server) DialACP(ctx context.Context, peerID, serviceName string, requiredLabels map[string]string) (ACPStream, error) {
	n := s.runningNode()
	if n == nil {
		return nil, errors.New("meshnet: Server is not running (call Up first)")
	}
	pid, err := peer.Decode(strings.TrimSpace(peerID))
	if err != nil {
		return nil, fmt.Errorf("meshnet: invalid peer ID %q: %w", peerID, err)
	}
	target := strings.TrimSpace(serviceName)
	if !strings.HasPrefix(target, api.ACPServicePrefix) {
		target = api.ACPServicePrefix + strings.TrimPrefix(target, "/")
	}
	if err := api.ValidateServiceFormat(target); err != nil {
		return nil, fmt.Errorf("meshnet: invalid ACP target %q: %w", serviceName, err)
	}
	return n.DialACPStream(ctx, pid, target, requiredLabels)
}
