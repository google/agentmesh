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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/usage"
	"github.com/libp2p/go-libp2p/core/peer"
)

// backendProbeTTL bounds backend capability probes (models, tools): the
// announcer ticks more often than backends change.
const backendProbeTTL = 30 * time.Second

// InferenceService provides intelligent LLM gateway features: traffic routing
// and token usage tracking for OpenAI-compatible endpoints.
type InferenceService struct {
	baseService
	node        *AgentMeshNode
	backendURL  *url.URL
	backendAuth backendTarget
	engine      InferenceEngine
	active      atomic.Int64

	modelsMu      sync.Mutex
	cachedModels  []string
	modelsExpires time.Time
}

type inferenceErrRoundTripper struct {
	err error
}

func (e inferenceErrRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, e.err
}

func (s *InferenceService) Init(ctx context.Context) error {
	switch x := s.backend.(type) {
	case *api.RegisterServiceRequest_TargetUrl:
		target, err := parseBackendTarget(x.TargetUrl)
		if err != nil {
			return fmt.Errorf("invalid inference backend URL: %w", err)
		}
		s.backendURL = target.url
		s.backendAuth = target
		s.engine = newOpenAIEngine(target.url, target.client())
		s.handler = s.trackActive(s.trackUsage(s.newInferenceProxy()))
	case *api.RegisterServiceRequest_Command:
		return fmt.Errorf("command-based backends are not supported for InferenceService")
	default:
		return fmt.Errorf("unsupported backend type %T for InferenceService", s.backend)
	}
	return nil
}

// Models returns the model IDs the backend serves, cached briefly since both
// the discovery announcer and the OpenAI facade call it repeatedly.
func (s *InferenceService) Models(ctx context.Context) ([]string, error) {
	if s.engine == nil {
		return nil, fmt.Errorf("inference service %q not initialized", s.info.GetName())
	}
	s.modelsMu.Lock()
	defer s.modelsMu.Unlock()
	if s.cachedModels != nil && time.Now().Before(s.modelsExpires) {
		return s.cachedModels, nil
	}
	models, err := s.engine.Models(ctx)
	if err != nil {
		return nil, err
	}
	s.cachedModels = models
	s.modelsExpires = time.Now().Add(backendProbeTTL)
	return models, nil
}

// ActiveRequests reports in-flight requests, a load hint for announcements.
func (s *InferenceService) ActiveRequests() uint32 {
	n := s.active.Load()
	if n < 0 {
		return 0
	}
	return uint32(n)
}

func (s *InferenceService) trackActive(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.active.Add(1)
		defer s.active.Add(-1)
		next.ServeHTTP(w, r)
	})
}

func (s *InferenceService) trackUsage(next http.Handler) http.Handler {
	serviceName := "unknown"
	if s.info != nil && s.info.GetName() != "" {
		serviceName = s.info.GetName()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isDiscoveryProbe(r) {
			next.ServeHTTP(w, r)
			return
		}

		peerID := getPeerID(r)

		recordInferenceRequest(peerID, serviceName)

		var reqBytes atomic.Int64
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = &countingReadCloser{
				ReadCloser: r.Body,
				count:      &reqBytes,
			}
		}

		cw := &countingResponseWriter{
			ResponseWriter: w,
		}

		defer func() {
			recordInferenceBytes(peerID, serviceName, reqBytes.Load(), cw.bytesWritten.Load())
		}()

		next.ServeHTTP(cw, r)
	})
}

func isDiscoveryProbe(r *http.Request) bool {
	return r.Method == http.MethodGet && (r.URL.Path == "/v1/models" || strings.HasSuffix(r.URL.Path, "/v1/models") || r.URL.Path == "/models" || strings.HasSuffix(r.URL.Path, "/models"))
}

type countingReadCloser struct {
	io.ReadCloser
	count *atomic.Int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.count.Add(int64(n))
	}
	return n, err
}

func (c *countingReadCloser) Close() error {
	return c.ReadCloser.Close()
}

type countingResponseWriter struct {
	http.ResponseWriter
	bytesWritten atomic.Int64
}

func (w *countingResponseWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if n > 0 {
		w.bytesWritten.Add(int64(n))
	}
	return n, err
}

func (w *countingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *countingResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *InferenceService) newInferenceProxy() http.Handler {
	serviceName := "unknown"
	if s.info != nil && s.info.GetName() != "" {
		serviceName = s.info.GetName()
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	dialGuarded := func(ctx context.Context, network, addr string) (net.Conn, error) {
		meta, hasMeta := outboundFlowMetaFromContext(ctx)
		if (s.node != nil && s.node.restoreFrozen.Load()) || (hasMeta && meta.node != nil && meta.node.restoreFrozen.Load()) {
			return nil, ErrRestoreGateFrozen
		}
		conn, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if s.node != nil && s.node.restoreFrozen.Load() {
			HardRSTConn(conn)
			return nil, ErrRestoreGateFrozen
		}
		if hasMeta && meta.node != nil {
			if meta.hasLocalDomain && len(meta.flowRoles) > 0 {
				gc, gErr := newTaintGuardedConn(conn, &meta.node.taintCtrl, &meta.node.activeStreams, meta, meta.node.inboundVerifyOptions())
				if gErr != nil {
					return nil, gErr
				}
				if meta.node.restoreFrozen.Load() || (s.node != nil && s.node.restoreFrozen.Load()) {
					HardRSTConn(conn)
					_ = gc.Close()
					return nil, ErrRestoreGateFrozen
				}
				return gc, nil
			}
			if meta.node.restoreFrozen.Load() {
				HardRSTConn(conn)
				return nil, ErrRestoreGateFrozen
			}
		}
		return conn, nil
	}
	var pooledBase *http.Transport
	var baseTransport http.RoundTripper
	fipsActive := (s.node != nil && s.node.config.FIPS) || fipsmode.Active()
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		cloned := dt.Clone()
		tlsCfg, err := fipsmode.TLSConfigForMode(cloned.TLSClientConfig, fipsActive)
		if err != nil {
			baseTransport = inferenceErrRoundTripper{err: fmt.Errorf("inference TLS config: %w", err)}
		} else {
			cloned.TLSClientConfig = tlsCfg
			cloned.DialContext = dialGuarded
			pooledBase = cloned
		}
	} else {
		tlsCfg, err := fipsmode.TLSConfigForMode(nil, fipsActive)
		if err != nil {
			baseTransport = inferenceErrRoundTripper{err: fmt.Errorf("inference TLS config: %w", err)}
		} else {
			pooledBase = &http.Transport{
				TLSClientConfig: tlsCfg,
				DialContext:     dialGuarded,
			}
		}
	}
	if baseTransport == nil {
		baseTransport = &egressSplitTransport{pooled: pooledBase, dialGuarded: dialGuarded}
	}
	return &httputil.ReverseProxy{
		// The transport addresses the backend; the proxy itself strips the
		// inbound Forwarded and X-Forwarded-* headers and blanks a missing
		// User-Agent.
		Rewrite: func(*httputil.ProxyRequest) {},
		Transport: &inferenceTransport{
			service: serviceName,
			backend: s.backendURL,
			auth:    s.backendAuth,
			base:    baseTransport,
		},
	}
}

type inferenceTransport struct {
	service string
	backend *url.URL
	auth    backendTarget
	base    http.RoundTripper
}

func (t *inferenceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	attemptReq := req.Clone(req.Context())
	attemptReq.Header.Del("Accept-Encoding") // Prevent gzipped response from breaking token tracking
	if meta, ok := outboundFlowMetaFromContext(req.Context()); ok && meta.hasLocalDomain && len(meta.flowRoles) > 0 {
		attemptReq.Close = true
	}
	t.auth.apply(attemptReq.Header)

	attemptReq.URL.Scheme = t.backend.Scheme
	attemptReq.URL.Host = t.backend.Host
	attemptReq.URL.Path = singleJoiningSlash(t.backend.Path, req.URL.Path)
	if t.backend.RawQuery == "" || attemptReq.URL.RawQuery == "" {
		attemptReq.URL.RawQuery = t.backend.RawQuery + attemptReq.URL.RawQuery
	} else {
		attemptReq.URL.RawQuery = t.backend.RawQuery + "&" + attemptReq.URL.RawQuery
	}
	attemptReq.Host = t.backend.Host

	resp, err := t.base.RoundTrip(attemptReq)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode == http.StatusOK {
		peerID := getPeerID(req)
		isSSE := strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream")
		start := time.Now()
		var ttftMs atomic.Int64
		resp.Body = usage.NewStreamTap(
			resp.Body,
			api.GatewayProtocolOpenAIChat,
			isSSE,
			func() { ttftMs.Store(time.Since(start).Milliseconds()) },
			func(model string, u usage.TokenUsage) {
				prompt := int(u.InputTokens + u.CacheReadTokens)
				completion := int(u.OutputTokens + u.ReasoningTokens)
				if prompt > 0 || completion > 0 {
					recordTokens(peerID, t.service, model, prompt, completion)
					logger.Infow("Inference Token Accounting",
						"peer_id", peerID,
						"service", t.service,
						"model", model,
						"input_tokens", u.InputTokens,
						"output_tokens", u.OutputTokens,
						"cache_read_tokens", u.CacheReadTokens,
						"reasoning_tokens", u.ReasoningTokens,
						"ttft_ms", ttftMs.Load(),
						"duration_ms", time.Since(start).Milliseconds(),
					)
				}
			},
		)
	}

	return resp, nil
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}

func getPeerID(r *http.Request) string {
	remoteAddr := r.RemoteAddr
	if remoteAddr != "" {
		if pID, err := peer.Decode(remoteAddr); err == nil {
			return pID.String()
		}
		if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
			if pID, err := peer.Decode(host); err == nil {
				return pID.String()
			}
			// Only trust X-Peer-Id if request comes from local loopback / trusted localhost source
			if host == "127.0.0.1" || host == "::1" || host == "localhost" {
				if peerHeader := r.Header.Get(api.HeaderPeerID); peerHeader != "" {
					if pID, err := peer.Decode(peerHeader); err == nil {
						return pID.String()
					}
				}
			}
		}
	}
	if fromLocalSocket(r) || remoteAddr == "@" {
		if peerHeader := r.Header.Get(api.HeaderPeerID); peerHeader != "" {
			if pID, err := peer.Decode(peerHeader); err == nil {
				return pID.String()
			}
		}
	}
	return "unknown"
}
