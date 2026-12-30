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
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	cpclient "github.com/google/agentmesh/internal/controlplane/client"
	"github.com/google/agentmesh/internal/credprovider"
	"github.com/google/agentmesh/internal/envoy"
	"github.com/google/agentmesh/internal/fipsmode"
	"google.golang.org/protobuf/proto"
)

// CloudTokenExchanger is an alias for credprovider.Exchanger.
type CloudTokenExchanger = credprovider.Exchanger

// DefaultSecretsDir is where a node looks for the credentials the control
// plane names in egress destinations when --secrets-dir is not given.
const DefaultSecretsDir = "/etc/agentmesh/secrets"

// Proxy-Status error types (RFC 9209) the node answers with when it, and not
// the destination, refuses a request. A client can then tell a policy denial
// from a 403 the destination sent.
const (
	proxyStatusDenied                 = "http_request_denied"
	proxyStatusDestinationNotFound    = "destination_not_found"
	proxyStatusDestinationUnreachable = "destination_unavailable"
	proxyStatusConfigurationError     = "proxy_configuration_error"
	proxyStatusInternalError          = "proxy_internal_error"
)

// refuse answers a request the node refuses itself, naming the reason in
// Proxy-Status so the client can tell it from the destination's own answer.
func refuse(w http.ResponseWriter, status int, text, errorType string) {
	w.Header().Set("Proxy-Status", "agentmesh-node; error="+errorType)
	http.Error(w, text, status)
}

// EgressService serves egress://<name>: this node is the HTTP origin for one
// destination outside the mesh. The destination, where to forward, and which
// credential to present are the control plane's decision (an
// EgressDestination that selected this node); the node holds no policy of
// its own about it. Every request reaches the handler only after Authorize
// ran with the caller's credential and the method, path, host and port facts.
type EgressService struct {
	node                    *AgentMeshNode
	destination             *api.EgressDestination
	info                    *api.ServiceInfo
	target                  *url.URL
	secretsDir              string
	exchanger               CloudTokenExchanger
	isStaticSecret          bool
	signer                  *egressSigner
	proxyTransport          *http.Transport
	modelArmorBaseURL       string
	modelArmorClient        *http.Client
	modelArmorMu            sync.Mutex
	defaultModelArmorClient *http.Client
	modelArmorTransport     *http.Transport
	extProcMu               sync.Mutex
	extProcClients          map[string]*envoy.CalloutClient
	handler                 http.Handler
}

type egressCallerContext struct {
	principal string
	roles     []string
	claims    map[string][]string
	labels    map[string]string
	actorNode string
	task      string
	rules     []*api.TaskAuthorizationRule
}

type egressContextKey struct{}

// newEgressService builds the service for one assignment. The target URL was
// validated by the control plane; it is parsed again here because this node
// dials it.
func newEgressService(d *api.EgressDestination, secretsDir string) (*EgressService, error) {
	return newEgressServiceForNode(nil, d, secretsDir)
}

func newEgressServiceForNode(node *AgentMeshNode, d *api.EgressDestination, secretsDir string) (*EgressService, error) {
	if err := api.ValidateEgressName(d.GetName()); err != nil {
		return nil, err
	}
	target, err := url.Parse(api.EgressTargetURL(d))
	if err != nil || target.Host == "" || (target.Scheme != "http" && target.Scheme != "https") {
		return nil, fmt.Errorf("egress %s: invalid target_url", d.GetName())
	}
	if target.User != nil {
		return nil, fmt.Errorf("egress %s: target_url must not carry a credential", d.GetName())
	}
	if cred := api.EgressStaticSecret(d); cred != "" && (filepath.Base(cred) != cred || cred == "." || cred == "..") {
		return nil, fmt.Errorf("egress %s: credential %q must be a file name", d.GetName(), cred)
	}
	if sigKey := d.GetSigning().GetKey(); sigKey != "" && (filepath.Base(sigKey) != sigKey || sigKey == "." || sigKey == "..") {
		return nil, fmt.Errorf("egress %s: signing.key %q must be a file name", d.GetName(), sigKey)
	}
	cloned := proto.Clone(d).(*api.EgressDestination)
	s := &EgressService{
		node:        node,
		destination: cloned,
		info: &api.ServiceInfo{
			Type:        api.ServiceType_SERVICE_TYPE_EGRESS,
			Name:        d.GetName(),
			Description: "egress to " + target.Scheme + "://" + target.Host,
		},
		target:         target,
		secretsDir:     secretsDir,
		extProcClients: make(map[string]*envoy.CalloutClient),
	}
	s.initExchanger()
	s.initExtProcClients()
	return s, nil
}

func (s *EgressService) initExchanger() {
	if secretName := api.EgressStaticSecret(s.destination); secretName != "" {
		s.exchanger = credprovider.NewStaticSecretExchanger(s.secretsDir, secretName)
		s.isStaticSecret = true
		return
	}
	if b := s.destination.GetBroker(); b != nil {
		switch kind := b.GetKind().(type) {
		case *api.CredentialBroker_OidcFederation:
			if kind.OidcFederation != nil {
				s.exchanger = credprovider.NewOIDCFederationExchanger(s.destination.GetName(), kind.OidcFederation, s.mintBorderJWT, nil)
			}
		case *api.CredentialBroker_AwsAssumeRole:
			if kind.AwsAssumeRole != nil {
				s.exchanger = credprovider.NewAWSAssumeRoleExchanger(s.destination.GetName(), kind.AwsAssumeRole, s.mintBorderJWT, nil)
			}
		case *api.CredentialBroker_PlatformIdentity:
			if kind.PlatformIdentity != nil {
				s.exchanger = credprovider.NewPlatformIdentityExchanger(s.destination.GetName(), kind.PlatformIdentity, nil)
			}
		}
	}
}

func (s *EgressService) mintBorderJWT(ctx context.Context, destination, audience string) (string, time.Time, error) {
	if s.node == nil {
		return "", time.Time{}, errors.New("egress service has no node attached for STS minting")
	}
	biscuitBytes := CallerBiscuitFromContext(ctx)
	if len(biscuitBytes) == 0 {
		biscuitBytes = s.node.GetIdentity()
	}
	resp, err := s.node.MintBorderJWT(ctx, biscuitBytes, destination, audience)
	if err != nil {
		return "", time.Time{}, err
	}
	var exp time.Time
	if resp.GetExpireTime().IsValid() {
		exp = resp.GetExpireTime().AsTime()
	}
	return resp.GetJwt(), exp, nil
}

func (s *EgressService) Info() *api.ServiceInfo { return s.info }
func (s *EgressService) Handler() http.Handler  { return s.handler }
func (s *EgressService) Teardown() error {
	s.extProcMu.Lock()
	for _, c := range s.extProcClients {
		_ = c.Close()
	}
	s.extProcClients = nil
	s.extProcMu.Unlock()

	s.modelArmorMu.Lock()
	if s.modelArmorTransport != nil {
		s.modelArmorTransport.CloseIdleConnections()
	}
	s.modelArmorMu.Unlock()

	if s.proxyTransport != nil {
		s.proxyTransport.CloseIdleConnections()
	}
	return nil
}

// SetExchanger overrides the CloudTokenExchanger on s (used by tests and custom brokers).
func (s *EgressService) SetExchanger(ex CloudTokenExchanger) {
	s.exchanger = ex
	s.isStaticSecret = false
}

// Init builds the reverse proxy and confirms the named credential is
// readable, so a destination whose credential the platform did not deliver is
// refused here, visibly, instead of answering 502 to every request.
func (s *EgressService) Init(ctx context.Context) error {
	if api.EgressStaticSecret(s.destination) != "" {
		if _, err := s.credential(); err != nil {
			return err
		}
	}
	if s.destination.GetSigning() != nil {
		signer, err := loadEgressSigner(s.secretsDir, s.destination.GetSigning())
		if err != nil {
			return err
		}
		s.signer = signer
	}
	allowLocal := s.allowsLocalTarget()
	var baseTransport *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		cloned := dt.Clone()
		tlsCfg, err := fipsmode.TLSConfig(cloned.TLSClientConfig)
		if err != nil {
			return fmt.Errorf("egress TLS config: %w", err)
		}
		cloned.TLSClientConfig = tlsCfg
		cloned.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialSafeEgressTCP(ctx, addr, allowLocal)
		}
		baseTransport = cloned
	} else {
		tlsCfg, err := fipsmode.TLSConfig(nil)
		if err != nil {
			return fmt.Errorf("egress TLS config: %w", err)
		}
		baseTransport = &http.Transport{
			TLSClientConfig: tlsCfg,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialSafeEgressTCP(ctx, addr, allowLocal)
			},
		}
	}
	s.proxyTransport = baseTransport
	var proxyTransport http.RoundTripper = baseTransport
	if s.signer != nil {
		proxyTransport = &egressSigningRoundTripper{base: proxyTransport, svc: s}
	}

	proxy := &httputil.ReverseProxy{
		Transport: proxyTransport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var signErr *errEgressSigning
			if errors.As(err, &signErr) {
				refuse(w, http.StatusBadGateway, "egress request signing failed", proxyStatusConfigurationError)
				return
			}
			logger.Warnw("[Egress] Proxy error", "destination", s.info.Name, "error", err)
			w.WriteHeader(http.StatusBadGateway)
		},
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(s.target)
			if s.destination.GetPreserveHost() {
				pr.Out.Host = s.destination.GetName()
			} else {
				pr.Out.Host = s.target.Host
			}
			// Preserve only HTTP/1.1 WebSocket protocol upgrades on plain
			// uninspected/unsigned HTTP egress destinations (blocks h2c and
			// Upgrade: mesh-tcp-tunnel; R1-H14 / R3-S09-13).
			// Inspected/transform/signed destinations already stripped Connection
			// and Upgrade from pr.In.Header in serveInspectedEgress.
			var upgradeProto string
			if isSingleWebSocketUpgrade(pr.In.Header.Values("Upgrade")) {
				for _, connVal := range pr.In.Header.Values("Connection") {
					for _, tok := range strings.Split(connVal, ",") {
						if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
							upgradeProto = "websocket"
							break
						}
					}
					if upgradeProto != "" {
						break
					}
				}
			}
			// What the caller sent authenticated it to the node, and what the
			// node knows about the caller is for policy; none of it is for the
			// destination, which sees the node's own credential only.
			stripHopByHopAndCallerHeaders(pr.Out.Header, s.signer != nil)
			if upgradeProto != "" {
				pr.Out.Header.Set("Connection", "Upgrade")
				pr.Out.Header.Set("Upgrade", upgradeProto)
			}
			if auth, ok := pr.In.Context().Value(egressAuthKey{}).(string); ok && auth != "" {
				pr.Out.Header.Set("Authorization", auth)
			}
			if s.destination.GetForwardContext() {
				if ec, ok := pr.In.Context().Value(egressContextKey{}).(egressCallerContext); ok {
					if ec.principal != "" {
						pr.Out.Header.Set(api.HeaderMeshPrincipal, ec.principal)
					}
					if len(ec.roles) > 0 {
						pr.Out.Header.Set(api.HeaderMeshRoles, strings.Join(ec.roles, ","))
					}
					if formattedClaims := api.FormatClaims(ec.claims); formattedClaims != "" {
						pr.Out.Header.Set(api.HeaderMeshClaims, formattedClaims)
					}
					if formattedLabels := api.FormatLabels(ec.labels); formattedLabels != "" {
						pr.Out.Header.Set(api.HeaderMeshLabels, formattedLabels)
					}
					if ec.actorNode != "" {
						pr.Out.Header.Set(api.HeaderMeshActorNode, ec.actorNode)
					}
					if ec.task != "" {
						pr.Out.Header.Set(api.HeaderMeshTask, ec.task)
					}
				}
			}
		},
	}
	s.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reqPort, ok := EgressTunnelPortFromContext(r.Context()); ok {
			s.ServeTunnel(r.Context(), w, r, reqPort)
			return
		}
		if r.Method == http.MethodConnect || hasUpgradeToken(r.Header.Values("Upgrade"), HeaderMeshTunnelUpgrade) {
			recordEgressDecision(s.info.Name, egressOutcomeDeny)
			refuse(w, http.StatusForbidden, "tunnel upgrade requires an authorized CONNECT context", proxyStatusDenied)
			return
		}
		if s.destination.GetMode() == api.EgressMode_EGRESS_MODE_TCP {
			recordEgressDecision(s.info.Name, egressOutcomeDeny)
			refuse(w, http.StatusForbidden, "egress destination is configured for TCP tunnel mode only", proxyStatusDenied)
			return
		}
		s.serveInspectedEgress(w, r, proxy)
	})
	return nil
}

type egressAuthKey struct{}

func hasUpgradeToken(values []string, target string) bool {
	for _, v := range values {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), target) {
				return true
			}
		}
	}
	return false
}

func isSingleWebSocketUpgrade(values []string) bool {
	found := false
	for _, v := range values {
		for _, tok := range strings.Split(v, ",") {
			t := strings.TrimSpace(tok)
			if t == "" {
				continue
			}
			if !strings.EqualFold(t, "websocket") || found {
				return false
			}
			found = true
		}
	}
	return found
}

func stripHopByHopAndCallerHeaders(h http.Header, hasSigner bool) {
	// Strip caller-nominated Connection hop-by-hop headers BEFORE transforms run
	// so an untrusted caller cannot name operator-injected headers (e.g.
	// Connection: UCP-Agent, Idempotency-Key) to make ReverseProxy delete them
	// right before RFC 9421 signing.
	for _, connVal := range h.Values("Connection") {
		for _, token := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(token); name != "" {
				h.Del(name)
			}
		}
	}
	for name := range h {
		lower := strings.ToLower(name)
		switch lower {
		case "authorization", "cookie", "connection", "keep-alive", "proxy-connection",
			"te", "trailer", "transfer-encoding", "upgrade", "proxy-authorization", "forwarded":
			delete(h, name)
			continue
		}
		if strings.HasPrefix(lower, "x-mesh-") || strings.HasPrefix(lower, "x-forwarded-") || strings.EqualFold(name, api.HeaderPeerID) {
			delete(h, name)
			continue
		}
		if hasSigner && (lower == "signature" || lower == "signature-input" || lower == "signature-agent" || lower == "content-digest" || lower == "repr-digest") {
			delete(h, name)
		}
	}
}

func (s *EgressService) extractCallerContext(ctx context.Context) egressCallerContext {
	var ec egressCallerContext
	if s.node != nil {
		if pid, err := s.node.localPeerID(); err == nil {
			ec.actorNode = pid.String()
		} else {
			logger.Warnw("[Egress] Failed to resolve local peer ID for caller context", "destination", s.info.Name, "error", err)
		}
	}
	rawBiscuit := CallerBiscuitFromContext(ctx)
	if len(rawBiscuit) == 0 && s.node != nil {
		rawBiscuit = s.node.GetIdentity()
	}
	if len(rawBiscuit) == 0 {
		return ec
	}
	if s.node != nil {
		if claims, err := s.node.VerifyLocalBiscuit(rawBiscuit); err == nil {
			ec.principal = claims.Principal()
			ec.roles = claims.Roles
			ec.claims = claims.Claims
			ec.labels = claims.Labels
			if claims.ActorNodePeerID != "" {
				ec.actorNode = claims.ActorNodePeerID
			}
			ec.task = claims.InnermostTaskName()
			ec.rules = claims.TaskRules
			return ec
		} else {
			logger.Debugw("[Egress] Failed to verify caller biscuit for egress context", "destination", s.info.Name, "error", err)
		}
	}
	return ec
}

func (s *EgressService) resolveAuthorization(ctx context.Context) (string, egressCallerContext, error) {
	ec := s.extractCallerContext(ctx)
	if s.exchanger == nil {
		return "", ec, nil
	}
	tok, _, err := s.exchanger.Exchange(ctx, ec.principal, ec.rules)
	if err != nil {
		return "", ec, err
	}
	if tok == "" {
		return "", ec, nil
	}
	if s.isStaticSecret {
		if user, pass, ok := strings.Cut(tok, ":"); ok {
			return authorizationFor(user, pass), ec, nil
		}
	}
	return authorizationFor("", tok), ec, nil
}

// credential reads the named file under the secrets directory and renders it
// as an Authorization value: "TOKEN" as Bearer, "user:pass" as Basic, the
// forms target_auth_path accepts.
func (s *EgressService) credential() (string, error) {
	name := api.EgressStaticSecret(s.destination)
	data, err := os.ReadFile(filepath.Join(s.secretsDir, name))
	if err != nil {
		return "", fmt.Errorf("credential %q: %w (put the file in %s)", name, errors.Unwrap(err), s.secretsDir)
	}
	cred := strings.TrimSpace(string(data))
	if cred == "" {
		return "", fmt.Errorf("credential %q is empty", name)
	}
	if user, pass, ok := strings.Cut(cred, ":"); ok {
		return authorizationFor(user, pass), nil
	}
	return authorizationFor("", cred), nil
}

// port is the destination port: explicit in the target URL, or the scheme's.
func (s *EgressService) port() int {
	if p := s.target.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			return n
		}
	}
	if s.target.Scheme == "http" {
		return 80
	}
	return 443
}

// sameAssignment reports whether the service already serves d as written.
func (s *EgressService) sameAssignment(d *api.EgressDestination) bool {
	return proto.Equal(s.destination, d)
}

// egressFactsFor is the host and port an egress request will be sent to,
// for the authorizer; nil for a service of another type.
func egressFactsFor(svc Service) *EgressFacts {
	es, ok := svc.(*EgressService)
	if !ok {
		return nil
	}
	return &EgressFacts{Host: es.info.Name, Port: es.port()}
}

// syncEgressAssignments makes the registry's egress services match what the
// control plane assigned to this node: new and changed destinations are
// registered, withdrawn ones unregistered. One assignment that cannot be
// served (a credential the platform did not deliver) is reported and the
// rest are still applied.
func (n *AgentMeshNode) syncEgressAssignments(ctx context.Context, controlPlaneURL string) error {
	token := n.GetIdentity()
	if len(token) == 0 {
		return errors.New("node has no identity token to fetch egress assignments")
	}
	resp, err := n.controlPlane(controlPlaneURL).FetchEgress(ctx, token)
	if errors.Is(err, cpclient.ErrNotFound) {
		// A control plane predating egress destinations assigns none; the
		// node keeps whatever it serves and does not report an error.
		logger.Debugw("[Egress] Control plane has no /egress endpoint; no destinations assigned", "url", controlPlaneURL)
		return nil
	}
	if err != nil {
		return err
	}
	return n.applyEgressAssignments(ctx, resp.GetEgress())
}

func (n *AgentMeshNode) applyEgressAssignments(ctx context.Context, assigned []*api.EgressDestination) error {
	if n.services == nil {
		// Before Start there is no registry to reconcile against; Start
		// applies what arrived last.
		n.pendingEgressMu.Lock()
		n.pendingEgress = assigned
		n.pendingEgressMu.Unlock()
		return nil
	}
	var errs []error
	var registered, withdrawn, unchanged int
	wanted := make(map[string]bool, len(assigned))
	withdrawStale := func(name string, cause error) {
		if _, hasOld := n.services.GetTyped(api.ServiceType_SERVICE_TYPE_EGRESS, name); hasOld {
			if uErr := n.services.Unregister(ctx, name); uErr != nil {
				errs = append(errs, fmt.Errorf("withdraw stale egress %s: %w", name, uErr))
			} else {
				withdrawn++
				logger.Warnf("[Egress] Withdrawn egress://%s (updated assignment could not be served: %v)", name, cause)
			}
		}
	}
	for _, d := range assigned {
		if d == nil {
			continue
		}
		wanted[d.GetName()] = true
		if existing, ok := n.services.GetTyped(api.ServiceType_SERVICE_TYPE_EGRESS, d.GetName()); ok {
			if es, ok := existing.(*EgressService); ok && es.sameAssignment(d) {
				unchanged++
				continue
			}
		}
		svc, err := newEgressServiceForNode(n, d, n.config.SecretsDir)
		if err != nil {
			errs = append(errs, err)
			withdrawStale(d.GetName(), err)
			continue
		}
		if err := n.services.Register(ctx, svc); err != nil {
			regErr := fmt.Errorf("egress %s: %w", d.GetName(), err)
			errs = append(errs, regErr)
			withdrawStale(d.GetName(), regErr)
			continue
		}
		registered++
		logger.Infof("[Egress] Serving egress://%s -> %s (assigned by the control plane)", d.GetName(), api.EgressTargetURL(d))
	}
	for _, info := range n.services.List(api.ServiceType_SERVICE_TYPE_EGRESS) {
		if !wanted[info.GetName()] {
			if err := n.services.Unregister(ctx, info.GetName()); err != nil {
				errs = append(errs, err)
			} else {
				withdrawn++
				logger.Infof("[Egress] Withdrawn egress://%s (no longer assigned)", info.GetName())
			}
		}
	}
	// One line per sync that changed something or failed, so "why is my
	// destination not served" has an answer in the log; a quiet sync is debug.
	summary := fmt.Sprintf("[Egress] Assignments: %d assigned, %d registered, %d unchanged, %d withdrawn, %d refused", len(assigned), registered, unchanged, withdrawn, len(errs))
	if registered+withdrawn+len(errs) > 0 {
		logger.Infof("%s", summary)
	} else {
		logger.Debugf("%s", summary)
	}
	recordEgressAssignment("registered", registered)
	recordEgressAssignment("withdrawn", withdrawn)
	recordEgressAssignment("refused", len(errs))
	if registered+withdrawn > 0 {
		n.triggerReprovide()
	}
	return errors.Join(errs...)
}

// applyPendingEgress registers the assignments that arrived before the
// registry existed. Called by Start once it does.
func (n *AgentMeshNode) applyPendingEgress(ctx context.Context) {
	n.pendingEgressMu.Lock()
	pending := n.pendingEgress
	n.pendingEgress = nil
	n.pendingEgressMu.Unlock()
	if len(pending) == 0 {
		return
	}
	if err := n.applyEgressAssignments(ctx, pending); err != nil {
		logger.Warnw("[Egress] Applying assignments received before start", "error", err)
	}
}

// handleLocalEgress serves /egress/{host}/{path} on the local API: a client
// of this node asks for a destination this node serves. The caller is this
// node, so its own credential is evaluated, with the request's method and
// path and the destination's host and port, as on the mesh datapath. The
// client's Authorization was for the node and does not travel further.
func handleLocalEgress(node *AgentMeshNode, w http.ResponseWriter, r *http.Request) {
	if api.HasDotSegment(r.URL.Path) || strings.Contains(r.URL.Path, "//") || strings.Contains(r.URL.Path, "\\") {
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodConnect || strings.EqualFold(r.Header.Get("Upgrade"), HeaderMeshTunnelUpgrade) {
		refuse(w, http.StatusBadRequest, "TCP tunnels must use HTTP CONNECT", proxyStatusDenied)
		return
	}
	requiredLabels, err := parseRequiredLabels(r.Header.Get(api.HeaderMeshRequiredLabels))
	if err != nil {
		refuse(w, http.StatusBadRequest, fmt.Sprintf("Invalid %s header: %v", api.HeaderMeshRequiredLabels, err), proxyStatusDenied)
		return
	}
	r.Header.Del(api.HeaderMeshRequiredLabels)

	host, upstreamPath, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/egress/"), "/")
	host = api.NormalizeMeshHost(host)
	if host == "" {
		http.Error(w, "Usage: /egress/<destination>/<path>", http.StatusBadRequest)
		return
	}
	svc, ok := node.services.GetTyped(api.ServiceType_SERVICE_TYPE_EGRESS, host)
	if !ok || svc.Handler() == nil {
		recordEgressDecision(egressDestinationUnknown, egressOutcomeNotAssigned)
		refuse(w, http.StatusNotFound, fmt.Sprintf("no egress destination %q is assigned to this node", host), proxyStatusDestinationNotFound)
		return
	}
	attested := node.attestedLabels()
	if outsideLabels(requiredLabels, attested, true) {
		recordEgressDecision(host, egressOutcomeDeny)
		refuse(w, http.StatusForbidden, "Required labels not attested by provider", proxyStatusDenied)
		return
	}
	floor, floorErr := node.effectiveEgressFloor()
	if floorErr != nil || outsideLabels(floor, attested, true) {
		recordEgressDecision(host, egressOutcomeDeny)
		refuse(w, http.StatusForbidden, "Forbidden: provider does not attest the egress floor", proxyStatusDenied)
		return
	}
	identity := node.GetRequestIdentity(r.Context())
	if len(identity) == 0 {
		http.Error(w, "node has no credential yet", http.StatusServiceUnavailable)
		return
	}
	target := api.EgressServicePrefix + host
	reqCtx := RequestContext{
		PeerID:   node.Host.ID(),
		Protocol: "local-api",
		Target:   target,
		HTTP:     &HTTPRequestFacts{Method: r.Method, Path: "/" + upstreamPath},
		Egress:   egressFactsFor(svc),
		Local:    true,
	}
	if err := node.VerifyBiscuitToken(identity, reqCtx); err != nil {
		recordEgressDecision(host, egressOutcomeDeny)
		refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
		return
	}
	recordEgressDecision(host, egressOutcomeAllow)
	r.Header.Del(api.HeaderMeshBiscuit)
	r.Header.Set(api.HeaderPeerID, node.Host.ID().String())
	r.URL.Path = "/" + upstreamPath
	r.URL.RawPath = ""
	svc.Handler().ServeHTTP(w, r.WithContext(WithCallerBiscuit(r.Context(), identity)))
}
