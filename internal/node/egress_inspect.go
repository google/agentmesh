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
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/envoy"
	"github.com/google/agentmesh/internal/fipsmode"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	defaultExtProcMaxBufferBytes = envoy.DefaultMaxBufferBytes
	defaultModelArmorTimeout     = 5 * time.Second
)

// boundedResponseRecorder buffers an upstream HTTP response up to maxBytes+1
// so response inspection cannot consume unbounded memory on large or streaming
// upstream payloads.
type boundedResponseRecorder struct {
	header      http.Header
	body        bytes.Buffer
	code        int
	wroteHeader bool
	maxBytes    int64
	overflowed  bool
}

func newBoundedResponseRecorder(maxBytes int64) *boundedResponseRecorder {
	if maxBytes <= 0 {
		maxBytes = defaultExtProcMaxBufferBytes
	}
	return &boundedResponseRecorder{
		header:   make(http.Header),
		code:     http.StatusOK,
		maxBytes: maxBytes,
	}
}

func (r *boundedResponseRecorder) Header() http.Header {
	return r.header
}

func (r *boundedResponseRecorder) WriteHeader(statusCode int) {
	// Ignore interim 1xx status codes (e.g. 100 Continue, 103 Early Hints)
	// forwarded by ReverseProxy's Got1xxResponse hook so the final upstream
	// status is preserved for buffered inspection (R3-S09-03).
	if statusCode >= 100 && statusCode <= 199 && statusCode != http.StatusSwitchingProtocols {
		return
	}
	if r.wroteHeader {
		return
	}
	r.code = statusCode
	r.wroteHeader = true
}

func serveProxyCapturingOverflow(proxy http.Handler, rec *boundedResponseRecorder, r *http.Request) {
	defer func() {
		if p := recover(); p != nil {
			if p == http.ErrAbortHandler && rec.overflowed {
				return
			}
			panic(p)
		}
	}()
	proxy.ServeHTTP(rec, r)
}

var errModelArmorBadRequest = errors.New("malformed JSON request body for Model Armor inspection")

func (r *boundedResponseRecorder) Write(p []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	remaining := (r.maxBytes + 1) - int64(r.body.Len())
	if int64(len(p)) > remaining {
		if remaining > 0 {
			_, _ = r.body.Write(p[:remaining])
		}
		r.overflowed = true
		return 0, errors.New("response body exceeds max_buffered_bytes")
	}
	return r.body.Write(p)
}

func buildMeshAttributesStruct(destName string, ec egressCallerContext) map[string]*structpb.Struct {
	st, err := structpb.NewStruct(map[string]any{
		"principal":   ec.principal,
		"roles":       strings.Join(ec.roles, ","),
		"claims":      api.FormatClaims(ec.claims),
		"labels":      api.FormatLabels(ec.labels),
		"actor_node":  ec.actorNode,
		"task":        ec.task,
		"service":     api.EgressServicePrefix + destName,
		"destination": destName,
	})
	if err != nil {
		return nil
	}
	return map[string]*structpb.Struct{"mesh": st}
}

// writeImmediateResponse writes an ImmediateResponse from an ext_proc processor
// back to the HTTP caller with a Proxy-Status header identifying the block.
func writeImmediateResponse(w http.ResponseWriter, imm *extprocv3.ImmediateResponse, destName, task string) {
	status := http.StatusForbidden
	if code := int(imm.GetStatus().GetCode()); code >= 100 && code <= 599 {
		status = code
	}
	envoy.ApplySafeHeaderMutations(w.Header(), imm.GetHeaders())
	details := imm.GetDetails()
	if details == "" {
		details = "ext_proc_blocked"
	}
	w.Header().Set("Proxy-Status", fmt.Sprintf("agentmesh-node; error=%s; details=%q", proxyStatusDenied, details))
	logger.Infow("Egress Inspection Verdict",
		"destination", destName,
		"mesh_task", task,
		"tier", "ext_proc",
		"verdict", "block",
		"status", status,
		"details", details,
	)
	recordEgressDecision(destName, egressOutcomeInspectionBlocked)
	w.WriteHeader(status)
	if len(imm.GetBody()) > 0 {
		_, _ = w.Write(imm.GetBody())
	} else {
		_, _ = w.Write([]byte("Request blocked by ext_proc inspector\n"))
	}
}

type parsedContentEncoding int

const (
	contentEncodingNone parsedContentEncoding = iota
	contentEncodingGzip
	contentEncodingUnsupported
)

// parseContentEncoding inspects every Content-Encoding header value (splitting
// comma-separated coding tokens per RFC 9110 §8.4) and classifies the body as
// uncompressed (absent or only "identity"), single-layer "gzip"/"x-gzip", or
// unsupported (stacked codings, multiple headers mixing identity and another
// coding, blank/malformed values, or unknown codings).
func parseContentEncoding(h http.Header) (parsedContentEncoding, string) {
	vals := h.Values("Content-Encoding")
	if len(vals) == 0 {
		return contentEncodingNone, ""
	}
	var allTokens []string
	var nonIdentity []string
	for _, raw := range vals {
		if strings.TrimSpace(raw) == "" {
			return contentEncodingUnsupported, strings.Join(vals, ", ")
		}
		for _, part := range strings.Split(raw, ",") {
			tok := strings.ToLower(strings.TrimSpace(part))
			if tok == "" {
				return contentEncodingUnsupported, strings.Join(vals, ", ")
			}
			allTokens = append(allTokens, tok)
			if tok != "identity" {
				nonIdentity = append(nonIdentity, tok)
			}
		}
	}
	if len(nonIdentity) == 0 {
		return contentEncodingNone, ""
	}
	if len(allTokens) == 1 && (nonIdentity[0] == "gzip" || nonIdentity[0] == "x-gzip") {
		return contentEncodingGzip, nonIdentity[0]
	}
	return contentEncodingUnsupported, strings.Join(allTokens, ", ")
}

// skipModelArmorResponse records that Model Armor response inspection was
// skipped because the upstream body could not be decoded, on a destination
// configured to fail open.
//
// The body is forwarded undecoded, which is what fail_open asks for. What must
// not happen is passing those bytes to the inspector: extractInspectableText
// falls back to the raw string, so Model Armor would scan the compressed
// container, find nothing in it, and return a clean verdict that reads exactly
// like a real one.
func (s *EgressService) skipModelArmorResponse(task, reason string) {
	logger.Warnw("Egress Inspection Verdict",
		"destination", s.info.Name,
		"mesh_task", task,
		"tier", "model_armor",
		"verdict", "skipped_undecodable_body",
		"phase", "response",
		"reason", reason,
	)
}

// serveInspectedEgress executes the configured Inspection chain (ModelArmor and
// ExtProc) around the upstream ReverseProxy. Inspectors run BEFORE the
// credential broker resolves and injects Authorization, so a blocked prompt
// never triggers an upstream STS call and no inspector ever sees the caller's
// Biscuit or the destination's credential.
func (s *EgressService) serveInspectedEgress(w http.ResponseWriter, r *http.Request, proxy http.Handler) {
	inspectors := s.destination.GetInspection().GetInspectors()
	transforms := s.destination.GetTransforms()
	if len(inspectors) == 0 && len(transforms) == 0 && s.signer == nil {
		auth, callerCtx, err := s.resolveAuthorization(r.Context())
		if err != nil {
			logger.Errorf("[Egress] %s: %v", s.info.Name, err)
			recordEgressDecision(s.info.Name, egressOutcomeCredentialUnavailable)
			refuse(w, http.StatusBadGateway, "egress credential unavailable", proxyStatusConfigurationError)
			return
		}
		reqCtx := context.WithValue(r.Context(), egressAuthKey{}, auth)
		reqCtx = context.WithValue(reqCtx, egressContextKey{}, callerCtx)
		proxy.ServeHTTP(w, r.WithContext(reqCtx))
		return
	}

	var callerCtx egressCallerContext
	if s.node != nil {
		var err error
		callerCtx, _, _, err = s.verifyCallerContext(r.Context())
		if err != nil {
			logger.Warnf("[Egress] %s: rejecting caller before inspection: %v", s.info.Name, err)
			recordEgressDecision(s.info.Name, egressOutcomeDeny)
			refuse(w, http.StatusForbidden, "Authorization failed", proxyStatusDenied)
			return
		}
	} else {
		callerCtx = s.extractCallerContext(r.Context())
	}

	maxBytes := int64(defaultExtProcMaxBufferBytes)
	hasExplicitMax := false
	hasModelArmor := false
	for _, ins := range inspectors {
		if ins.GetModelArmor() != nil {
			hasModelArmor = true
		}
		if ep := ins.GetExtProc(); ep != nil && ep.GetMaxBufferedBytes() > 0 {
			if !hasExplicitMax || int64(ep.GetMaxBufferedBytes()) > maxBytes {
				maxBytes = int64(ep.GetMaxBufferedBytes())
				hasExplicitMax = true
			}
		}
	}
	if len(inspectors) == 0 {
		maxBytes = s.maxTransformBodyBytes()
	} else if s.destination.GetSigning().GetMaxBodyBytes() > 0 {
		sm := int64(s.destination.GetSigning().GetMaxBodyBytes())
		if !hasExplicitMax || sm < maxBytes {
			maxBytes = sm
		}
	}

	// Read and buffer the request body once if present so multiple inspectors can
	// inspect and optionally rewrite it before forwarding upstream.
	var reqBody []byte
	if r.Body != nil && r.Body != http.NoBody {
		var err error
		reqBody, err = io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
		_ = r.Body.Close()
		if err != nil {
			logger.Warnf("[Egress] %s: failed to read request body: %v", s.info.Name, err)
			refuse(w, http.StatusBadRequest, "failed to read request body", proxyStatusDenied)
			return
		}
		if int64(len(reqBody)) > maxBytes {
			logger.Warnf("[Egress] %s: request body exceeds max_buffered_bytes (%d)", s.info.Name, maxBytes)
			refuse(w, http.StatusRequestEntityTooLarge, "request body exceeds max_buffered_bytes", proxyStatusDenied)
			return
		}
	}

	if (hasModelArmor || len(transforms) > 0) && len(reqBody) > 0 {
		switch ceKind, ceRaw := parseContentEncoding(r.Header); ceKind {
		case contentEncodingGzip:
			gz, gzErr := gzip.NewReader(bytes.NewReader(reqBody))
			if gzErr != nil {
				logger.Warnf("[Egress] %s: invalid gzip request body: %v", s.info.Name, gzErr)
				refuse(w, http.StatusBadRequest, "invalid gzip request body", proxyStatusDenied)
				return
			}
			decompressed, readErr := io.ReadAll(io.LimitReader(gz, maxBytes+1))
			_ = gz.Close()
			if readErr != nil || int64(len(decompressed)) > maxBytes {
				logger.Warnf("[Egress] %s: decompressed gzip request body failed or exceeded %d bytes: %v", s.info.Name, maxBytes, readErr)
				refuse(w, http.StatusRequestEntityTooLarge, "decompressed request body exceeds max_buffered_bytes", proxyStatusDenied)
				return
			}
			reqBody = decompressed
			r.Header.Del("Content-Encoding")
			r.Header.Del("Content-Length")
		case contentEncodingUnsupported:
			logger.Warnf("[Egress] %s: refusing unsupported Content-Encoding %q with egress inspection/transforms", s.info.Name, ceRaw)
			refuse(w, http.StatusUnsupportedMediaType, fmt.Sprintf("unsupported Content-Encoding %q with egress inspection/transforms", ceRaw), proxyStatusDenied)
			return
		}
	}

	// Strip hop-by-hop headers (including caller-nominated Connection headers),
	// caller auth, mesh, and spoofable signature headers before any inspector or
	// transform sees or injects headers.
	stripHopByHopAndCallerHeaders(r.Header, s.signer != nil)

	// Track active ext_proc streams that also want response headers/body.
	type activeExtProc struct {
		cfg     *api.ExtProc
		session *envoy.CalloutSession
	}
	var activeStreams []*activeExtProc
	defer func() {
		for _, as := range activeStreams {
			as.session.Close()
		}
	}()

	needResponseBuffer := false

	for _, ins := range inspectors {
		switch kind := ins.GetKind().(type) {
		case *api.Inspector_ModelArmor:
			if kind.ModelArmor == nil {
				continue
			}
			var blocked bool
			var err error
			reqBody, blocked, err = s.inspectModelArmorRequest(r.Context(), kind.ModelArmor, reqBody, callerCtx)
			if err != nil {
				if errors.Is(err, errModelArmorBadRequest) {
					logger.Warnw("Egress Inspection Verdict",
						"destination", s.info.Name,
						"mesh_task", callerCtx.task,
						"tier", "model_armor",
						"verdict", "block",
						"phase", "request",
						"reason", err.Error(),
					)
					recordEgressDecision(s.info.Name, egressOutcomeInspectionBlocked)
					refuse(w, http.StatusBadRequest, "invalid JSON request body", proxyStatusDenied)
					return
				}
				if !kind.ModelArmor.GetFailOpen() {
					logger.Warnw("Egress Inspection Verdict",
						"destination", s.info.Name,
						"mesh_task", callerCtx.task,
						"tier", "model_armor",
						"verdict", "error_fail_closed",
						"error", err.Error(),
					)
					recordEgressDecision(s.info.Name, egressOutcomeInspectionUnavailable)
					refuse(w, http.StatusBadGateway, "Model Armor inspection unavailable", proxyStatusConfigurationError)
					return
				}
				logger.Warnw("Egress Inspection Verdict",
					"destination", s.info.Name,
					"mesh_task", callerCtx.task,
					"tier", "model_armor",
					"verdict", "error_fail_open",
					"phase", "request",
					"error", err.Error(),
				)
			} else if blocked {
				logger.Infow("Egress Inspection Verdict",
					"destination", s.info.Name,
					"mesh_task", callerCtx.task,
					"tier", "model_armor",
					"verdict", "block",
					"phase", "request",
				)
				recordEgressDecision(s.info.Name, egressOutcomeInspectionBlocked)
				w.Header().Set("Proxy-Status", fmt.Sprintf("agentmesh-node; error=%s; details=\"model_armor\"", proxyStatusDenied))
				http.Error(w, "Request blocked by Model Armor policy", http.StatusForbidden)
				return
			}
			if kind.ModelArmor.GetResponse() == api.ResponseInspection_RESPONSE_INSPECTION_BUFFERED {
				needResponseBuffer = true
			}

		case *api.Inspector_ExtProc:
			if kind.ExtProc == nil {
				continue
			}
			ep := kind.ExtProc
			client, err := s.getExtProcClient(ep)
			var session *envoy.CalloutSession
			var imm *extprocv3.ImmediateResponse
			var newBody []byte
			if err == nil {
				attrs := buildMeshAttributesStruct(s.info.Name, callerCtx)
				session, imm, newBody, err = client.RunRequestPhase(r, ep, s.info.Name, reqBody, attrs)
			}
			if err != nil {
				if !ep.GetFailureModeAllow() {
					logger.Warnw("Egress Inspection Verdict",
						"destination", s.info.Name,
						"mesh_task", callerCtx.task,
						"tier", "ext_proc",
						"verdict", "error_fail_closed",
						"error", err.Error(),
					)
					recordEgressDecision(s.info.Name, egressOutcomeInspectionUnavailable)
					refuse(w, http.StatusBadGateway, "ext_proc inspector error", proxyStatusConfigurationError)
					return
				}
				logger.Warnw("Egress Inspection Verdict",
					"destination", s.info.Name,
					"mesh_task", callerCtx.task,
					"tier", "ext_proc",
					"verdict", "error_fail_open",
					"phase", "request",
					"error", err.Error(),
				)
				continue
			}
			if imm != nil {
				if session != nil {
					session.Close()
				}
				writeImmediateResponse(w, imm, s.info.Name, callerCtx.task)
				return
			}
			reqBody = newBody
			if session != nil {
				if session.NeedsResponseBuffer() {
					activeStreams = append(activeStreams, &activeExtProc{cfg: ep, session: session})
					needResponseBuffer = true
				} else {
					session.Close()
				}
			}
		}
	}

	if len(transforms) > 0 {
		var err error
		reqBody, err = applyEgressTransforms(r, reqBody, transforms, s.templateVars())
		if err != nil {
			recordEgressDecision(s.info.Name, egressOutcomeTransformFailed)
			if errors.Is(err, errEgressTransformBadRequest) {
				logger.Warnf("[Egress] %s: rejecting malformed caller JSON payload for transform: %v", s.info.Name, err)
				refuse(w, http.StatusBadRequest, "invalid JSON request body", proxyStatusDenied)
				return
			}
			logger.Errorf("[Egress] %s: transform failed: %v", s.info.Name, err)
			refuse(w, http.StatusBadGateway, "egress request transform failed", proxyStatusConfigurationError)
			return
		}
	}

	auth, _, err := s.resolveAuthorization(r.Context())
	if err != nil {
		logger.Errorf("[Egress] %s: %v", s.info.Name, err)
		recordEgressDecision(s.info.Name, egressOutcomeCredentialUnavailable)
		refuse(w, http.StatusBadGateway, "egress credential unavailable", proxyStatusConfigurationError)
		return
	}

	// Clear Transfer-Encoding and Trailer so a buffered chunked request never
	// conflicts with Content-Length when ReverseProxy forwards it upstream.
	r.TransferEncoding = nil
	r.Trailer = nil
	r.Header.Del("Transfer-Encoding")
	if len(reqBody) > 0 {
		bodyCopy := reqBody
		r.Body = io.NopCloser(bytes.NewReader(bodyCopy))
		r.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bodyCopy)), nil
		}
		r.ContentLength = int64(len(bodyCopy))
		r.Header.Set("Content-Length", strconv.Itoa(len(bodyCopy)))
	} else {
		r.Body = http.NoBody
		r.GetBody = func() (io.ReadCloser, error) { return http.NoBody, nil }
		r.ContentLength = 0
		r.Header.Del("Content-Length")
	}

	reqCtx := context.WithValue(r.Context(), egressAuthKey{}, auth)
	reqCtx = context.WithValue(reqCtx, egressContextKey{}, callerCtx)
	reqCtx = context.WithValue(reqCtx, egressBodyKey{}, reqBody)
	r = r.WithContext(reqCtx)

	if !needResponseBuffer {
		if len(inspectors) > 0 {
			logger.Infow("Egress Inspection Verdict",
				"destination", s.info.Name,
				"mesh_task", callerCtx.task,
				"tier", "inspection_chain",
				"verdict", "allow",
			)
		}
		proxy.ServeHTTP(w, r)
		return
	}

	// Request uncompressed responses from upstream when buffering for inspection.
	r.Header.Del("Accept-Encoding")

	rec := newBoundedResponseRecorder(maxBytes)
	serveProxyCapturingOverflow(proxy, rec, r)
	if rec.overflowed {
		logger.Warnw("Egress Inspection Verdict",
			"destination", s.info.Name,
			"mesh_task", callerCtx.task,
			"tier", "inspection_chain",
			"verdict", "response_too_large",
			"max_buffered_bytes", maxBytes,
		)
		recordEgressDecision(s.info.Name, egressOutcomeInspectionUnavailable)
		refuse(w, http.StatusBadGateway, "upstream response exceeds max_buffered_bytes", proxyStatusDenied)
		return
	}
	respStatus := rec.code
	respHeader := rec.Header().Clone()
	respBody := rec.body.Bytes()

	// Run response phase across active ext_proc streams and BUFFERED ModelArmor inspectors.
	for _, as := range activeStreams {
		imm, mutatedBody, err := as.session.RunResponsePhase(respStatus, respHeader, respBody)
		if err != nil {
			if !as.cfg.GetFailureModeAllow() {
				recordEgressDecision(s.info.Name, egressOutcomeInspectionUnavailable)
				refuse(w, http.StatusBadGateway, "ext_proc response inspection error", proxyStatusConfigurationError)
				return
			}
			logger.Warnw("Egress Inspection Verdict",
				"destination", s.info.Name,
				"mesh_task", callerCtx.task,
				"tier", "ext_proc",
				"verdict", "error_fail_open",
				"phase", "response",
				"error", err.Error(),
			)
			continue
		}
		if imm != nil {
			writeImmediateResponse(w, imm, s.info.Name, callerCtx.task)
			return
		}
		respBody = mutatedBody
	}

	for _, ins := range inspectors {
		ma := ins.GetModelArmor()
		if ma == nil || ma.GetResponse() != api.ResponseInspection_RESPONSE_INSPECTION_BUFFERED {
			continue
		}
		if len(respBody) > 0 {
			switch ceKind, ceRaw := parseContentEncoding(respHeader); ceKind {
			case contentEncodingGzip:
				gz, gzErr := gzip.NewReader(bytes.NewReader(respBody))
				if gzErr != nil {
					if !ma.GetFailOpen() {
						refuse(w, http.StatusBadGateway, "invalid gzip upstream response body", proxyStatusDenied)
						return
					}
					s.skipModelArmorResponse(callerCtx.task, "invalid gzip upstream response body")
					continue
				} else {
					decompressed, readErr := io.ReadAll(io.LimitReader(gz, maxBytes+1))
					_ = gz.Close()
					if int64(len(decompressed)) > maxBytes {
						refuse(w, http.StatusBadGateway, "decompressed upstream response exceeds max_buffered_bytes", proxyStatusDenied)
						return
					}
					if readErr != nil {
						if !ma.GetFailOpen() {
							refuse(w, http.StatusBadGateway, "invalid gzip upstream response body", proxyStatusDenied)
							return
						}
						s.skipModelArmorResponse(callerCtx.task, "gzip upstream response body could not be read")
						continue
					} else {
						respBody = decompressed
						respHeader.Del("Content-Encoding")
						respHeader.Del("Content-Length")
					}
				}
			case contentEncodingUnsupported:
				if !ma.GetFailOpen() {
					refuse(w, http.StatusBadGateway, fmt.Sprintf("unsupported upstream Content-Encoding %q for Model Armor response inspection", ceRaw), proxyStatusDenied)
					return
				}
				s.skipModelArmorResponse(callerCtx.task, fmt.Sprintf("unsupported upstream Content-Encoding %q", ceRaw))
				continue
			}
		}
		var blocked bool
		var err error
		respBody, blocked, err = s.inspectModelArmorResponse(r.Context(), ma, respBody, callerCtx)
		if err != nil {
			if !ma.GetFailOpen() {
				recordEgressDecision(s.info.Name, egressOutcomeInspectionUnavailable)
				refuse(w, http.StatusBadGateway, "Model Armor response inspection unavailable", proxyStatusConfigurationError)
				return
			}
			logger.Warnw("Egress Inspection Verdict",
				"destination", s.info.Name,
				"mesh_task", callerCtx.task,
				"tier", "model_armor",
				"verdict", "error_fail_open",
				"phase", "response",
				"error", err.Error(),
			)
		} else if blocked {
			logger.Infow("Egress Inspection Verdict",
				"destination", s.info.Name,
				"mesh_task", callerCtx.task,
				"tier", "model_armor",
				"verdict", "block",
				"phase", "response",
			)
			recordEgressDecision(s.info.Name, egressOutcomeInspectionBlocked)
			w.Header().Set("Proxy-Status", fmt.Sprintf("agentmesh-node; error=%s; details=\"model_armor_response\"", proxyStatusDenied))
			http.Error(w, "Response blocked by Model Armor policy", http.StatusForbidden)
			return
		}
	}

	logger.Infow("Egress Inspection Verdict",
		"destination", s.info.Name,
		"mesh_task", callerCtx.task,
		"tier", "inspection_chain",
		"verdict", "allow",
	)
	for k, vals := range respHeader {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(respBody)))
	w.WriteHeader(respStatus)
	_, _ = w.Write(respBody)
}

func extProcClientCacheKey(cfg *api.ExtProc) string {
	return strings.TrimSpace(cfg.GetTarget()) + "|" + strings.TrimSpace(cfg.GetCa()) + "|" + strings.TrimSpace(cfg.GetClientCertificate())
}

func (s *EgressService) initExtProcClients() {
	for _, ins := range s.destination.GetInspection().GetInspectors() {
		if ep := ins.GetExtProc(); ep != nil {
			_, _ = s.getExtProcClient(ep)
		}
	}
}

func (s *EgressService) getExtProcClient(cfg *api.ExtProc) (*envoy.CalloutClient, error) {
	key := extProcClientCacheKey(cfg)
	s.extProcMu.Lock()
	defer s.extProcMu.Unlock()
	if s.extProcClients == nil {
		s.extProcClients = make(map[string]*envoy.CalloutClient)
	}
	if c, ok := s.extProcClients[key]; ok {
		return c, nil
	}
	c, err := envoy.NewCalloutClient(cfg, s.secretsDir)
	if err != nil {
		return nil, err
	}
	if s.signer != nil {
		// Prevent an ext_proc inspector from injecting or colliding with
		// built-in RFC 9421 HTTP message signing headers.
		c.SetAllowSignatureHeaders(false)
	}
	s.extProcClients[key] = c
	return c, nil
}

func (s *EgressService) inspectModelArmorRequest(ctx context.Context, cfg *api.ModelArmor, body []byte, callerCtx egressCallerContext) ([]byte, bool, error) {
	if len(body) == 0 {
		return body, false, nil
	}
	// Reject exact and case-insensitive duplicate JSON keys on request bodies
	// so parser differentials cannot smuggle uninspected prompt content past
	// Model Armor (R3-S09-01 / R3-S09-02). Disable SSE parsing for requests.
	promptText, err := extractRequestInspectableText(body)
	if err != nil {
		return body, false, err
	}
	if promptText == "" {
		return body, false, nil
	}
	blocked, replacement, err := s.callModelArmorAPI(ctx, cfg, "sanitizeUserPrompt", "userPromptData", promptText, callerCtx)
	if err != nil || blocked {
		return body, blocked, err
	}
	if replacement != "" && replacement != promptText {
		updated, err := replaceInspectableText(body, promptText, replacement)
		if err != nil {
			return body, false, err
		}
		body = updated
	}
	return body, false, nil
}

func (s *EgressService) inspectModelArmorResponse(ctx context.Context, cfg *api.ModelArmor, body []byte, callerCtx egressCallerContext) ([]byte, bool, error) {
	if len(body) == 0 {
		return body, false, nil
	}
	respText := extractInspectableText(body)
	if respText == "" {
		return body, false, nil
	}
	blocked, replacement, err := s.callModelArmorAPI(ctx, cfg, "sanitizeModelResponse", "modelResponseData", respText, callerCtx)
	if err != nil || blocked {
		return body, blocked, err
	}
	if replacement != "" && replacement != respText {
		updated, err := replaceInspectableText(body, respText, replacement)
		if err != nil {
			return body, false, err
		}
		body = updated
	}
	return body, false, nil
}

func (s *EgressService) callModelArmorAPI(ctx context.Context, cfg *api.ModelArmor, method, dataField, text string, callerCtx egressCallerContext) (blocked bool, replacement string, err error) {
	timeout := defaultModelArmorTimeout
	if cfg.GetTimeout().IsValid() && cfg.GetTimeout().AsDuration() > 0 {
		timeout = cfg.GetTimeout().AsDuration()
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	endpoint, authHdr, err := s.resolveModelArmorEndpoint(callCtx, cfg.GetTemplate())
	if err != nil {
		return false, "", err
	}
	urlStr := fmt.Sprintf("%s:%s", endpoint, method)
	payload, err := json.Marshal(map[string]any{
		dataField: map[string]any{
			"text": text,
		},
	})
	if err != nil {
		return false, "", err
	}
	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, urlStr, bytes.NewReader(payload))
	if err != nil {
		return false, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if authHdr != "" {
		req.Header.Set("Authorization", authHdr)
	}

	client := s.getModelArmorClient()
	resp, err := client.Do(req)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxRequestBodyBytes))
	if err != nil {
		return false, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return false, "", fmt.Errorf("model armor %s returned %d: %s", method, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	blocked, replacement, err = evaluateModelArmorResponse(respBytes)
	if err != nil {
		return false, "", err
	}
	_ = callerCtx
	return blocked, replacement, nil
}

// getModelArmorClient returns a reusable HTTP client for Model Armor calls
// with a shared connection-pooling transport and redirects disabled so prompt
// and response payloads are never replayed on 307/308 redirects (R3-S09-06 /
// R3-C01-11).
func (s *EgressService) getModelArmorClient() *http.Client {
	if s.modelArmorClient != nil {
		return s.modelArmorClient
	}
	s.modelArmorMu.Lock()
	defer s.modelArmorMu.Unlock()
	if s.defaultModelArmorClient == nil {
		rt := s.newSafeModelArmorTransport()
		if tr, ok := rt.(*http.Transport); ok {
			s.modelArmorTransport = tr
		}
		s.defaultModelArmorClient = &http.Client{
			Transport: rt,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return s.defaultModelArmorClient
}

// evaluateModelArmorResponse parses a Model Armor SanitizationResult JSON body
// and decides whether the request/response must be blocked or rewritten with an
// SDP de-identification replacement. It fails closed on missing/unexpected
// verdicts, non-SUCCESS invocationResult, skipped/failed filters, and whenever
// MATCH_FOUND is returned and any non-SDP filter did not explicitly report
// NO_MATCH_FOUND (R3-S09-07).
func evaluateModelArmorResponse(respBytes []byte) (blocked bool, replacement string, err error) {
	var result struct {
		SanitizationResult *struct {
			FilterMatchState string                     `json:"filterMatchState"`
			InvocationResult string                     `json:"invocationResult"`
			FilterResults    map[string]json.RawMessage `json:"filterResults"`
		} `json:"sanitizationResult"`
	}
	if err := json.Unmarshal(respBytes, &result); err != nil {
		return false, "", fmt.Errorf("invalid Model Armor response JSON: %w", err)
	}
	if result.SanitizationResult == nil {
		return false, "", errors.New("model armor response missing sanitizationResult")
	}
	sr := result.SanitizationResult
	if sr.InvocationResult != "" && !strings.EqualFold(sr.InvocationResult, "SUCCESS") {
		return false, "", fmt.Errorf("model armor invocationResult=%q (expected SUCCESS)", sr.InvocationResult)
	}
	isMatchFound := strings.EqualFold(sr.FilterMatchState, "MATCH_FOUND")
	isNoMatchFound := strings.EqualFold(sr.FilterMatchState, "NO_MATCH_FOUND")
	if !isMatchFound && !isNoMatchFound {
		return false, "", fmt.Errorf("model armor unexpected filterMatchState=%q", sr.FilterMatchState)
	}

	nonDeidentifyMatch := len(sr.FilterResults) == 0
	for filterName, rawEntry := range sr.FilterResults {
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(rawEntry, &entry); err != nil || len(entry) == 0 {
			logger.Warnw("Model Armor filter result malformed; failing closed", "filter", filterName, "error", err)
			if isNoMatchFound {
				return false, "", fmt.Errorf("model armor filter %q result malformed", filterName)
			}
			nonDeidentifyMatch = true
			continue
		}
		for subKey, subRaw := range entry {
			if subKey == "sdpFilterResult" {
				var sdp struct {
					DeidentifyResult *struct {
						ExecutionState string `json:"executionState"`
						MatchState     string `json:"matchState"`
						Data           struct {
							Text string `json:"text"`
						} `json:"data"`
					} `json:"deidentifyResult"`
					InspectResult *struct {
						ExecutionState string `json:"executionState"`
						MatchState     string `json:"matchState"`
					} `json:"inspectResult"`
				}
				if err := json.Unmarshal(subRaw, &sdp); err != nil {
					logger.Warnw("Model Armor SDP filter result malformed; failing closed", "filter", filterName, "error", err)
					if isNoMatchFound {
						return false, "", fmt.Errorf("model armor SDP filter %q result malformed", filterName)
					}
					nonDeidentifyMatch = true
					continue
				}
				if sdp.InspectResult != nil {
					if sdp.InspectResult.ExecutionState != "" && !strings.EqualFold(sdp.InspectResult.ExecutionState, "EXECUTION_SUCCESS") {
						if isNoMatchFound {
							return false, "", fmt.Errorf("model armor SDP inspect filter %q did not succeed: executionState=%q", filterName, sdp.InspectResult.ExecutionState)
						}
						nonDeidentifyMatch = true
					}
					if !strings.EqualFold(sdp.InspectResult.MatchState, "NO_MATCH_FOUND") && sdp.InspectResult.MatchState != "" {
						nonDeidentifyMatch = true
					}
				}
				if sdp.DeidentifyResult != nil {
					if sdp.DeidentifyResult.ExecutionState != "" && !strings.EqualFold(sdp.DeidentifyResult.ExecutionState, "EXECUTION_SUCCESS") {
						if isNoMatchFound {
							return false, "", fmt.Errorf("model armor SDP deidentify filter %q did not succeed: executionState=%q", filterName, sdp.DeidentifyResult.ExecutionState)
						}
						nonDeidentifyMatch = true
					}
					if deid := sdp.DeidentifyResult.Data.Text; deid != "" {
						replacement = deid
					} else if strings.EqualFold(sdp.DeidentifyResult.MatchState, "MATCH_FOUND") {
						nonDeidentifyMatch = true
					}
				} else if sdp.InspectResult == nil {
					if isNoMatchFound {
						return false, "", fmt.Errorf("model armor SDP filter %q missing inspect/deidentify result", filterName)
					}
					nonDeidentifyMatch = true
				}
				continue
			}

			// Any non-SDP filter (pi_and_jailbreak, rai, csam, malicious_uris,
			// or future filter types) must explicitly report NO_MATCH_FOUND to
			// permit an SDP-only de-identification pass-through.
			var filterState struct {
				ExecutionState string `json:"executionState"`
				MatchState     string `json:"matchState"`
			}
			if err := json.Unmarshal(subRaw, &filterState); err != nil {
				logger.Warnw("Model Armor non-SDP filter result malformed; failing closed", "filter", filterName, "sub_filter", subKey, "error", err)
				if isNoMatchFound {
					return false, "", fmt.Errorf("model armor filter %q (%s) result malformed", filterName, subKey)
				}
				nonDeidentifyMatch = true
				continue
			}
			if filterState.ExecutionState != "" && !strings.EqualFold(filterState.ExecutionState, "EXECUTION_SUCCESS") {
				if isNoMatchFound {
					return false, "", fmt.Errorf("model armor filter %q (%s) did not succeed: executionState=%q", filterName, subKey, filterState.ExecutionState)
				}
				nonDeidentifyMatch = true
			}
			if !strings.EqualFold(filterState.MatchState, "NO_MATCH_FOUND") {
				nonDeidentifyMatch = true
			}
		}
	}

	if isMatchFound {
		if replacement != "" && !nonDeidentifyMatch {
			return false, replacement, nil
		}
		return true, "", nil
	}
	return false, replacement, nil
}

func (s *EgressService) newSafeModelArmorTransport() http.RoundTripper {
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		if s.node != nil && s.node.restoreFrozen.Load() {
			return nil, ErrRestoreGateFrozen
		}
		return dialSafeEgressTCP(ctx, addr, s.allowsLocalTarget() || s.modelArmorBaseURL != "")
	}
	var tr *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = dt.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.DialContext = dial
	fipsActive := fipsmode.Active() || (s.node != nil && s.node.config.FIPS)
	return fipsmode.HTTPTransportForMode(tr, fipsActive)
}

func (s *EgressService) resolveModelArmorEndpoint(ctx context.Context, template string) (string, string, error) {
	tmpl := strings.TrimSpace(template)
	if tmpl == "" {
		return "", "", errors.New("model_armor.template is empty")
	}
	if s.modelArmorBaseURL != "" {
		return strings.TrimRight(s.modelArmorBaseURL, "/") + "/v1/" + strings.TrimLeft(tmpl, "/"), "", nil
	}
	if strings.HasPrefix(tmpl, "http://") || strings.HasPrefix(tmpl, "https://") {
		u, err := url.Parse(tmpl)
		if err != nil || u.Hostname() == "" {
			return "", "", fmt.Errorf("invalid model_armor.template URL %q", tmpl)
		}
		host := strings.TrimSpace(u.Hostname())
		if !s.allowsLocalTarget() && (strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost")) {
			return "", "", fmt.Errorf("model_armor.template URL host %q is in a forbidden local domain", host)
		}
		// Connect-time DNS resolution and IP validation against DNS rebinding
		// are enforced by dialSafeEgressTCP in newSafeModelArmorTransport().
		if ip, pErr := netip.ParseAddr(host); pErr == nil {
			if isForbiddenEgressAddr(ip, s.allowsLocalTarget()) {
				return "", "", fmt.Errorf("model_armor.template URL host %q is in a forbidden IP range", host)
			}
		}
		return tmpl, "", nil
	}
	// Validate strict GCP Model Armor template syntax as defense in depth
	// against host-hijack characters in locations/<L> (R3-C01-13).
	if err := api.ValidateModelArmorTemplate(tmpl); err != nil {
		return "", "", err
	}
	// Parse location from projects/P/locations/L/templates/T
	location := "us-central1"
	parts := strings.Split(tmpl, "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "locations" && parts[i+1] != "" {
			location = parts[i+1]
			break
		}
	}
	maHost := fmt.Sprintf("modelarmor.%s.rep.googleapis.com", location)
	baseURL := "https://" + maHost
	var authHdr string
	if s.node != nil && s.node.services != nil {
		if svc, ok := s.node.services.GetTyped(api.ServiceType_SERVICE_TYPE_EGRESS, maHost); ok {
			if maSvc, ok := svc.(*EgressService); ok {
				baseURL = strings.TrimRight(maSvc.target.String(), "/")
				authHdr, _, _ = maSvc.resolveAuthorization(ctx)
			}
		}
	}
	return baseURL + "/v1/" + strings.TrimLeft(tmpl, "/"), authHdr, nil
}

const maxInspectableJSONDepth = 64

// inspectableSlot references one non-empty text field inside a decoded JSON
// LLM payload so extraction and in-place SDP replacement walk the exact same
// fields in the same deterministic order.
type inspectableSlot struct {
	text  string
	write func(string)
}

func findKeyFold(m map[string]any, canonical string) (string, any, bool) {
	if v, ok := m[canonical]; ok {
		return canonical, v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, canonical) {
			return k, v, true
		}
	}
	return "", nil, false
}

func appendMapStringSlot(slots *[]inspectableSlot, m map[string]any, key string) {
	if actualKey, v, ok := findKeyFold(m, key); ok {
		if s, ok := v.(string); ok && s != "" {
			k := actualKey
			*slots = append(*slots, inspectableSlot{
				text:  s,
				write: func(next string) { m[k] = next },
			})
		}
	}
}

func collectJSONStringLeaves(slots *[]inspectableSlot, v any, write func(string), depth int) {
	if v == nil {
		return
	}
	if depth >= maxInspectableJSONDepth {
		if raw, err := json.Marshal(v); err == nil && len(raw) > 0 {
			// Preserve deep payloads for inspection; nil write causes SDP replacement to fail closed.
			*slots = append(*slots, inspectableSlot{text: string(raw)})
		}
		return
	}
	switch val := v.(type) {
	case string:
		if val != "" {
			*slots = append(*slots, inspectableSlot{text: val, write: write})
		}
	case []any:
		for i, elem := range val {
			idx := i
			collectJSONStringLeaves(slots, elem, func(next string) { val[idx] = next }, depth+1)
		}
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			key := k
			collectJSONStringLeaves(slots, val[key], func(next string) { val[key] = next }, depth+1)
		}
	}
}

func collectContentParts(slots *[]inspectableSlot, v any, write func(string), depth int) {
	if v == nil {
		return
	}
	if depth >= maxInspectableJSONDepth {
		if raw, err := json.Marshal(v); err == nil && len(raw) > 0 {
			*slots = append(*slots, inspectableSlot{text: string(raw)})
		}
		return
	}
	switch val := v.(type) {
	case string:
		if val != "" {
			*slots = append(*slots, inspectableSlot{text: val, write: write})
		}
	case []any:
		for i, item := range val {
			idx := i
			switch part := item.(type) {
			case string:
				if part != "" {
					*slots = append(*slots, inspectableSlot{
						text:  part,
						write: func(next string) { val[idx] = next },
					})
				}
			case map[string]any:
				collectPartObject(slots, part, depth+1)
			}
		}
	case map[string]any:
		collectPartObject(slots, val, depth+1)
	}
}

func collectPartObject(slots *[]inspectableSlot, pm map[string]any, depth int) {
	appendMapStringSlot(slots, pm, "text")
	appendMapStringSlot(slots, pm, "thinking")
	appendMapStringSlot(slots, pm, "refusal")
	appendMapStringSlot(slots, pm, "arguments")
	if ck, c, ok := findKeyFold(pm, "content"); ok {
		key := ck
		collectContentParts(slots, c, func(next string) { pm[key] = next }, depth+1)
	}
	if ik, in, ok := findKeyFold(pm, "input"); ok {
		key := ik
		collectJSONStringLeaves(slots, in, func(next string) { pm[key] = next }, depth+1)
	}
	if okKey, out, ok := findKeyFold(pm, "output"); ok {
		key := okKey
		collectContentParts(slots, out, func(next string) { pm[key] = next }, depth+1)
	}
	if sk, sum, ok := findKeyFold(pm, "summary"); ok {
		key := sk
		collectContentParts(slots, sum, func(next string) { pm[key] = next }, depth+1)
	}
	if _, rawSrc, ok := findKeyFold(pm, "source"); ok {
		if src, ok := rawSrc.(map[string]any); ok {
			if _, rawType, ok := findKeyFold(src, "type"); ok {
				if t, _ := rawType.(string); strings.EqualFold(t, "text") {
					appendMapStringSlot(slots, src, "data")
				}
			}
		}
	}
}

func collectToolCalls(slots *[]inspectableSlot, mm map[string]any) {
	if _, rawCalls, ok := findKeyFold(mm, "tool_calls"); ok {
		if calls, ok := rawCalls.([]any); ok {
			for _, tc := range calls {
				if tcm, ok := tc.(map[string]any); ok {
					if _, rawFn, ok := findKeyFold(tcm, "function"); ok {
						if fn, ok := rawFn.(map[string]any); ok {
							appendMapStringSlot(slots, fn, "arguments")
						}
					}
				}
			}
		}
	}
	if _, rawFC, ok := findKeyFold(mm, "function_call"); ok {
		if fc, ok := rawFC.(map[string]any); ok {
			appendMapStringSlot(slots, fc, "arguments")
		}
	}
}

func collectMessageObject(slots *[]inspectableSlot, mm map[string]any) {
	if ck, c, ok := findKeyFold(mm, "content"); ok {
		key := ck
		collectContentParts(slots, c, func(next string) { mm[key] = next }, 0)
	}
	appendMapStringSlot(slots, mm, "refusal")
	collectToolCalls(slots, mm)
}

func collectGeminiContent(slots *[]inspectableSlot, container map[string]any) {
	if _, rawContent, ok := findKeyFold(container, "content"); ok {
		if contentObj, ok := rawContent.(map[string]any); ok {
			container = contentObj
		}
	}
	_, rawParts, ok := findKeyFold(container, "parts")
	if !ok {
		return
	}
	parts, ok := rawParts.([]any)
	if !ok {
		return
	}
	for _, p := range parts {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		appendMapStringSlot(slots, pm, "text")
		for _, fcKey := range []string{"functionCall", "function_call"} {
			if _, rawFC, ok := findKeyFold(pm, fcKey); ok {
				if fc, ok := rawFC.(map[string]any); ok {
					if ak, args, ok := findKeyFold(fc, "args"); ok {
						key := ak
						collectJSONStringLeaves(slots, args, func(next string) { fc[key] = next }, 0)
					}
				}
			}
		}
		for _, frKey := range []string{"functionResponse", "function_response"} {
			if _, rawFR, ok := findKeyFold(pm, frKey); ok {
				if fr, ok := rawFR.(map[string]any); ok {
					if rk, resp, ok := findKeyFold(fr, "response"); ok {
						key := rk
						collectJSONStringLeaves(slots, resp, func(next string) { fr[key] = next }, 0)
					}
				}
			}
		}
	}
}

func collectInspectableSlots(doc map[string]any) []inspectableSlot {
	var slots []inspectableSlot

	// 1. Top-level system / instruction fields (Anthropic, OpenAI Responses, Gemini).
	if sk, sys, ok := findKeyFold(doc, "system"); ok {
		key := sk
		collectContentParts(&slots, sys, func(next string) { doc[key] = next }, 0)
	}
	appendMapStringSlot(&slots, doc, "instructions")
	for _, sysKey := range []string{"systemInstruction", "system_instruction"} {
		if actualKey, rawSys, ok := findKeyFold(doc, sysKey); ok {
			switch sysVal := rawSys.(type) {
			case string:
				appendMapStringSlot(&slots, doc, actualKey)
			case map[string]any:
				collectGeminiContent(&slots, sysVal)
			}
		}
	}

	// 2. OpenAI / Anthropic messages[].
	if _, rawMsgs, ok := findKeyFold(doc, "messages"); ok {
		if msgs, ok := rawMsgs.([]any); ok {
			for _, m := range msgs {
				if mm, ok := m.(map[string]any); ok {
					collectMessageObject(&slots, mm)
				}
			}
		}
	}

	// 3. OpenAI Responses API input/output and legacy prompt.
	if ik, in, ok := findKeyFold(doc, "input"); ok {
		key := ik
		collectContentParts(&slots, in, func(next string) { doc[key] = next }, 0)
	}
	if pk, prompt, ok := findKeyFold(doc, "prompt"); ok {
		key := pk
		collectContentParts(&slots, prompt, func(next string) { doc[key] = next }, 0)
	}
	if okKey, out, ok := findKeyFold(doc, "output"); ok {
		key := okKey
		collectContentParts(&slots, out, func(next string) { doc[key] = next }, 0)
	}
	appendMapStringSlot(&slots, doc, "output_text")

	// 4. OpenAI chat/completion choices[].
	if _, rawChoices, ok := findKeyFold(doc, "choices"); ok {
		if choices, ok := rawChoices.([]any); ok {
			for _, ch := range choices {
				if cm, ok := ch.(map[string]any); ok {
					if _, rawMsg, ok := findKeyFold(cm, "message"); ok {
						if msg, ok := rawMsg.(map[string]any); ok {
							collectMessageObject(&slots, msg)
						}
					}
					if _, rawDelta, ok := findKeyFold(cm, "delta"); ok {
						if delta, ok := rawDelta.(map[string]any); ok {
							collectMessageObject(&slots, delta)
						}
					}
					appendMapStringSlot(&slots, cm, "text")
				}
			}
		}
	}

	// 5. Anthropic top-level response content blocks.
	if ck, content, ok := findKeyFold(doc, "content"); ok {
		key := ck
		collectContentParts(&slots, content, func(next string) { doc[key] = next }, 0)
	}

	// 6. Gemini contents[] and candidates[].
	for _, topKey := range []string{"contents", "candidates"} {
		if _, rawItems, ok := findKeyFold(doc, topKey); ok {
			if items, ok := rawItems.([]any); ok {
				for _, it := range items {
					if im, ok := it.(map[string]any); ok {
						collectGeminiContent(&slots, im)
					}
				}
			}
		}
	}

	return slots
}

func extractSSEInspectableText(body []byte) (string, bool) {
	lines := strings.Split(string(body), "\n")
	var sb strings.Builder
	sawData := false
	for _, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		data, ok := strings.CutPrefix(line, "data:")
		if !ok {
			continue
		}
		sawData = true
		data = strings.TrimSpace(data)
		if data == "" || data == "[DONE]" {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			sb.WriteString(data)
			continue
		}
		var evSlots []inspectableSlot
		// OpenAI Responses API delta string or Anthropic delta object.
		if _, d, ok := findKeyFold(ev, "delta"); ok {
			switch dv := d.(type) {
			case string:
				if dv != "" {
					evSlots = append(evSlots, inspectableSlot{text: dv})
				}
			case map[string]any:
				appendMapStringSlot(&evSlots, dv, "text")
				appendMapStringSlot(&evSlots, dv, "partial_json")
				appendMapStringSlot(&evSlots, dv, "thinking")
			}
		}
		if _, cbVal, ok := findKeyFold(ev, "content_block"); ok {
			if cb, ok := cbVal.(map[string]any); ok {
				collectPartObject(&evSlots, cb, 0)
			}
		}
		evSlots = append(evSlots, collectInspectableSlots(ev)...)
		for _, sl := range evSlots {
			sb.WriteString(sl.text)
		}
	}
	if !sawData {
		return "", false
	}
	return strings.TrimSpace(sb.String()), true
}

func decodeInspectableObject(body []byte) (map[string]any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var doc map[string]any
	if err := decoder.Decode(&doc); err != nil {
		return nil, false
	}
	_, err := decoder.Token()
	return doc, err == io.EOF
}

// decodeStrictInspectableObject parses body as a single JSON object while
// rejecting exact or case-insensitive duplicate keys at any nesting level
// (R3-S09-01 / R3-S09-02). Duplicate key errors are returned via dupErr so
// request inspection fails closed with 400 Bad Request; other non-object or
// trailing-data payloads return (nil, nil, false) so the caller falls back to
// inspecting the full raw body.
func decodeStrictInspectableObject(body []byte) (doc map[string]any, dupErr error, ok bool) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, nil, false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim || delim != '{' {
		return nil, nil, false
	}
	obj, err := decodeInspectableStrictMap(dec, 0)
	if err != nil {
		if errors.Is(err, errModelArmorBadRequest) {
			return nil, err, false
		}
		return nil, nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, false
	}
	return obj, nil, true
}

// canonicalCaseFoldKey maps every rune to the smallest rune in its
// unicode.SimpleFold equivalence class, giving O(n) exact equivalence with
// strings.EqualFold (including Unicode fold pairs such as 'ſ' U+017F <-> 's').
func canonicalCaseFoldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < unicode.MaxASCII {
			if r >= 'a' && r <= 'z' {
				r -= 'a' - 'A'
			}
			b.WriteByte(byte(r))
			continue
		}
		minR := r
		for cur := unicode.SimpleFold(r); cur != r; cur = unicode.SimpleFold(cur) {
			if cur < minR {
				minR = cur
			}
		}
		b.WriteRune(minR)
	}
	return b.String()
}

func decodeInspectableStrictMap(dec *json.Decoder, depth int) (map[string]any, error) {
	if depth > maxStrictJSONDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	m := make(map[string]any)
	seenFold := make(map[string]string)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("expected string object key")
		}
		foldKey := canonicalCaseFoldKey(key)
		if prev, dup := seenFold[foldKey]; dup {
			return nil, fmt.Errorf("%w: duplicate JSON key %q (conflicts with %q)", errModelArmorBadRequest, key, prev)
		}
		seenFold[foldKey] = key
		val, err := decodeInspectableStrictValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		m[key] = val
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, errors.New("expected closing '}'")
	}
	return m, nil
}

func decodeInspectableStrictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxStrictJSONDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); ok {
		switch d {
		case '{':
			return decodeInspectableStrictMap(dec, depth)
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				elem, err := decodeInspectableStrictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, elem)
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if endD, ok := endTok.(json.Delim); !ok || endD != ']' {
				return nil, errors.New("expected closing ']'")
			}
			return arr, nil
		}
	}
	return tok, nil
}

func extractRequestInspectableText(body []byte) (string, error) {
	doc, dupErr, ok := decodeStrictInspectableObject(body)
	if dupErr != nil {
		return "", dupErr
	}
	if !ok {
		// Never run SSE extraction on HTTP request bodies: a JSON document with
		// trailing "data: ..." lines must be inspected in full (R3-S09-01).
		return strings.TrimSpace(string(body)), nil
	}
	return joinInspectableSlots(doc, body), nil
}

func joinInspectableSlots(doc map[string]any, rawBody []byte) string {
	slots := collectInspectableSlots(doc)
	if len(slots) > 0 {
		var sb strings.Builder
		for i, sl := range slots {
			if i > 0 {
				sb.WriteByte('\n')
			}
			sb.WriteString(sl.text)
		}
		return sb.String()
	}
	return strings.TrimSpace(string(rawBody))
}

func extractInspectableText(body []byte) string {
	doc, ok := decodeInspectableObject(body)
	if !ok {
		if sseText, isSSE := extractSSEInspectableText(body); isSSE {
			if sseText != "" {
				return sseText
			}
			return strings.TrimSpace(string(body))
		}
		return strings.TrimSpace(string(body))
	}
	return joinInspectableSlots(doc, body)
}

func replaceInspectableText(body []byte, original, replacement string) ([]byte, error) {
	if original == replacement {
		return body, nil
	}
	if original == "" {
		return nil, errors.New("cannot replace empty original inspectable text")
	}
	doc, ok := decodeInspectableObject(body)
	if !ok {
		if !bytes.Contains(body, []byte(original)) {
			return nil, errors.New("failed to map inspection replacement back into non-JSON payload")
		}
		return bytes.ReplaceAll(body, []byte(original), []byte(replacement)), nil
	}

	// Walk the exact same inspectable slots that extractInspectableText collected.
	// When multiple slots were joined by '\n', map lines back using each slot's
	// original line count; fail closed if the line structure cannot be preserved
	// or if a modified slot is not writable.
	if slots := collectInspectableSlots(doc); len(slots) > 0 {
		if len(slots) == 1 {
			if slots[0].write == nil {
				return nil, errors.New("failed to map inspection replacement back into read-only JSON slot")
			}
			slots[0].write(replacement)
			return json.Marshal(doc)
		}
		lineCounts := make([]int, len(slots))
		totalLines := 0
		for i, sl := range slots {
			lc := strings.Count(sl.text, "\n") + 1
			lineCounts[i] = lc
			totalLines += lc
		}
		parts := strings.Split(replacement, "\n")
		if len(parts) == totalLines {
			offset := 0
			for i, sl := range slots {
				lc := lineCounts[i]
				nextVal := strings.Join(parts[offset:offset+lc], "\n")
				if nextVal != sl.text {
					if sl.write == nil {
						return nil, errors.New("failed to map inspection replacement back into read-only JSON slot")
					}
					sl.write(nextVal)
				}
				offset += lc
			}
			return json.Marshal(doc)
		}
	}

	updated, modified := replaceStringInJSONValue(doc, original, replacement)
	if modified {
		return json.Marshal(updated)
	}
	if original != "" && bytes.Contains(body, []byte(original)) {
		return bytes.ReplaceAll(body, []byte(original), []byte(replacement)), nil
	}
	return nil, errors.New("failed to map inspection replacement back into structured JSON payload")
}

func replaceStringInJSONValue(v any, original, replacement string) (any, bool) {
	switch val := v.(type) {
	case string:
		if val == original {
			return replacement, true
		}
		if original != "" && strings.Contains(val, original) {
			return strings.ReplaceAll(val, original, replacement), true
		}
		return val, false
	case []any:
		anyMod := false
		for i, elem := range val {
			next, mod := replaceStringInJSONValue(elem, original, replacement)
			if mod {
				val[i] = next
				anyMod = true
			}
		}
		return val, anyMod
	case map[string]any:
		anyMod := false
		for k, elem := range val {
			next, mod := replaceStringInJSONValue(elem, original, replacement)
			if mod {
				val[k] = next
				anyMod = true
			}
		}
		return val, anyMod
	default:
		return v, false
	}
}
