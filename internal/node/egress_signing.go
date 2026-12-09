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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/httpsig"
	"google.golang.org/protobuf/proto"
)

type egressBodyKey struct{}

// errEgressSigning marks failures produced by egressSigningRoundTripper so
// ReverseProxy.ErrorHandler can return a structured refusal.
type errEgressSigning struct {
	err error
}

func (e *errEgressSigning) Error() string { return e.err.Error() }
func (e *errEgressSigning) Unwrap() error { return e.err }

const egressSignerReloadCheckInterval = 5 * time.Second

// egressSigner holds the loaded RFC 9421 signing key bundle for one
// EgressService. The first key signs outbound requests; all keys publish in
// JWKS for zero-downtime key rotation. Updating the PEM file on disk reloads
// keys transparently without restarting the node.
type egressSigner struct {
	cfg  *api.HTTPMessageSignature
	path string

	mu        sync.RWMutex
	keys      []*httpsig.Key
	modTime   time.Time
	size      int64
	lastCheck time.Time
}

func loadEgressSigner(secretsDir string, cfg *api.HTTPMessageSignature) (*egressSigner, error) {
	if cfg == nil {
		return nil, nil
	}
	keyName := cfg.GetKey()
	if keyName == "" || filepath.Base(keyName) != keyName || keyName == "." || keyName == ".." {
		return nil, fmt.Errorf("signing.key %q must be a file name", keyName)
	}
	fullPath := filepath.Join(secretsDir, keyName)
	info, err := os.Stat(fullPath)
	if err != nil {
		return nil, fmt.Errorf("signing key %q: %w (put the PEM file in %s)", keyName, err, secretsDir)
	}
	keys, err := httpsig.LoadPEMBundle(fullPath)
	if err != nil {
		return nil, fmt.Errorf("signing key %q: %w (put the PEM file in %s)", keyName, err, secretsDir)
	}
	return &egressSigner{
		cfg:       cfg,
		path:      fullPath,
		keys:      keys,
		modTime:   info.ModTime(),
		size:      info.Size(),
		lastCheck: time.Now(),
	}, nil
}

// reloadIfChanged checks whether the PEM file on disk was modified and reloads
// the signing key bundle if so. Returns true when key KIDs changed.
func (es *egressSigner) reloadIfChanged(force bool) (bool, error) {
	if es == nil || es.path == "" {
		return false, nil
	}
	now := time.Now()
	es.mu.RLock()
	if !force && now.Sub(es.lastCheck) < egressSignerReloadCheckInterval {
		es.mu.RUnlock()
		return false, nil
	}
	prevMod := es.modTime
	prevSize := es.size
	es.mu.RUnlock()

	info, err := os.Stat(es.path)
	if err != nil {
		return false, err
	}

	es.mu.Lock()
	es.lastCheck = now
	if info.ModTime().Equal(prevMod) && info.Size() == prevSize {
		es.mu.Unlock()
		return false, nil
	}
	es.mu.Unlock()

	newKeys, err := httpsig.LoadPEMBundle(es.path)
	if err != nil {
		return false, err
	}

	es.mu.Lock()
	defer es.mu.Unlock()
	changed := len(newKeys) != len(es.keys)
	if !changed {
		for i := range newKeys {
			if newKeys[i].KID != es.keys[i].KID {
				changed = true
				break
			}
		}
	}
	es.keys = newKeys
	es.modTime = info.ModTime()
	es.size = info.Size()
	return changed, nil
}

func (es *egressSigner) primary() *httpsig.Key {
	if es == nil {
		return nil
	}
	es.mu.RLock()
	defer es.mu.RUnlock()
	if len(es.keys) == 0 {
		return nil
	}
	return es.keys[0]
}

func (es *egressSigner) label() string {
	if es == nil || es.cfg.GetLabel() == "" {
		return httpsig.DefaultLabel
	}
	return es.cfg.GetLabel()
}

func (es *egressSigner) snapshotKeys() []*httpsig.Key {
	if es == nil {
		return nil
	}
	es.mu.RLock()
	defer es.mu.RUnlock()
	return slices.Clone(es.keys)
}

func (es *egressSigner) publicJWKs() []httpsig.JWK {
	keys := es.snapshotKeys()
	if len(keys) == 0 {
		return nil
	}
	out := make([]httpsig.JWK, len(keys))
	for i, k := range keys {
		out[i] = k.JWK
	}
	return out
}

func (s *EgressService) signatureAgentURL() (string, error) {
	if s.signer == nil {
		return "", nil
	}
	raw := strings.TrimSpace(s.signer.cfg.GetKeyDirectoryUrl())
	if raw == "" {
		return "", nil
	}
	if strings.Contains(raw, "{{ingress_url}}") {
		base := ""
		if s.node != nil {
			base = s.node.PublicIngressBaseURL()
		}
		if base == "" {
			return "", errors.New("signing.key_directory_url references {{ingress_url}} but no active router ingress_url is available")
		}
		raw = strings.ReplaceAll(raw, "{{ingress_url}}", base)
	}
	return raw, nil
}

func (s *EgressService) maxTransformBodyBytes() int64 {
	if mb := s.destination.GetSigning().GetMaxBodyBytes(); mb > 0 {
		return int64(mb)
	}
	return api.DefaultEgressSigningMaxBodyBytes
}

func (s *EgressService) templateVars() egressTemplateVars {
	vars := egressTemplateVars{
		Destination: s.info.Name,
		PublicJWKS:  "[]",
	}
	if s.node != nil {
		if pid, err := s.node.localPeerID(); err == nil {
			vars.PeerID = pid.String()
		} else {
			logger.Warnw("[Egress] Failed to resolve local peer ID for template vars", "destination", s.info.Name, "error", err)
		}
		vars.IngressURL = s.node.PublicIngressBaseURL()
	}
	if s.signer != nil {
		if pk := s.signer.primary(); pk != nil {
			vars.KeyID = pk.KID
			if b, err := json.Marshal(pk.JWK); err == nil {
				vars.PublicJWK = string(b)
			} else {
				logger.Warnw("[Egress] Failed to marshal primary public JWK", "destination", s.info.Name, "error", err)
			}
		}
		if jwks := s.signer.publicJWKs(); len(jwks) > 0 {
			if b, err := json.Marshal(jwks); err == nil {
				vars.PublicJWKS = string(b)
			} else {
				logger.Warnw("[Egress] Failed to marshal public JWKS", "destination", s.info.Name, "error", err)
			}
		}
	}
	return vars
}

// egressSigningRoundTripper signs the final outbound HTTP request after
// ReverseProxy.Rewrite has finalized Host, URL, and Authorization headers.
type egressSigningRoundTripper struct {
	base http.RoundTripper
	svc  *EgressService
}

func (rt *egressSigningRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.svc.signer == nil {
		return rt.base.RoundTrip(req)
	}
	if changed, err := rt.svc.signer.reloadIfChanged(false); err != nil {
		logger.Warnw("[Egress] Failed to reload signing key bundle on disk (continuing with loaded keys)", "destination", rt.svc.info.Name, "error", err)
	} else if changed {
		logger.Infow("[Egress] Reloaded rotated signing key bundle from disk", "destination", rt.svc.info.Name)
		if rt.svc.node != nil {
			rt.svc.node.triggerReprovide()
		}
	}

	key := rt.svc.signer.primary()
	if key == nil {
		recordEgressDecision(rt.svc.info.Name, egressOutcomeSigningFailed)
		logger.Warnw("[Egress] Egress signing key unavailable", "destination", rt.svc.info.Name)
		return nil, &errEgressSigning{err: errors.New("egress signing key unavailable")}
	}

	outReq := req.Clone(req.Context())
	var body []byte
	if b, ok := req.Context().Value(egressBodyKey{}).([]byte); ok {
		body = b
	}

	label := rt.svc.signer.label()
	agentURL, err := rt.svc.signatureAgentURL()
	if err != nil {
		recordEgressDecision(rt.svc.info.Name, egressOutcomeSigningFailed)
		logger.Warnw("[Egress] Signature-Agent URL unavailable", "destination", rt.svc.info.Name, "error", err)
		return nil, &errEgressSigning{err: err}
	}
	if agentURL != "" {
		quotedURL, sfErr := httpsig.FormatSFString(agentURL)
		if sfErr != nil {
			recordEgressDecision(rt.svc.info.Name, egressOutcomeSigningFailed)
			logger.Errorw("[Egress] Invalid Signature-Agent URL", "destination", rt.svc.info.Name, "signature_agent", agentURL, "error", sfErr)
			return nil, &errEgressSigning{err: sfErr}
		}
		outReq.Header.Set("Signature-Agent", label+"="+quotedURL)
	}

	nonce, err := httpsig.NewNonce()
	if err != nil {
		recordEgressDecision(rt.svc.info.Name, egressOutcomeSigningFailed)
		logger.Errorw("[Egress] Failed to generate signing nonce", "destination", rt.svc.info.Name, "error", err)
		return nil, &errEgressSigning{err: err}
	}
	now := time.Now().UTC()
	opts := httpsig.SignOptions{
		Label:                label,
		Key:                  key,
		Created:              now,
		Expires:              now.Add(5 * time.Minute),
		Nonce:                nonce,
		Tag:                  rt.svc.signer.cfg.GetTag(),
		DisableContentDigest: rt.svc.signer.cfg.GetDisableContentDigest(),
		ExtraHeaders:         rt.svc.signer.cfg.GetExtraHeaders(),
	}

	if err := httpsig.SignRequest(outReq, body, opts); err != nil {
		recordEgressDecision(rt.svc.info.Name, egressOutcomeSigningFailed)
		logger.Errorw("[Egress] RFC 9421 signing failed", "destination", rt.svc.info.Name, "error", err)
		return nil, &errEgressSigning{err: err}
	}

	logger.Debugw("Egress Request Signed",
		"destination", rt.svc.info.Name,
		"key_id", key.KID,
		"algorithm", key.Alg,
		"tag", opts.Tag,
		"method", outReq.Method,
		"path", outReq.URL.Path,
	)
	return rt.base.RoundTrip(outReq)
}

// RegisterIngressDocument registers a read-only static ingress document on n
// and triggers a directory reprovide so routers serve it at
// GET/HEAD /ingress/<peer_id>/<path>.
func (n *AgentMeshNode) RegisterIngressDocument(doc *api.IngressDocument) error {
	if err := api.ValidateIngressDocument(doc); err != nil {
		return err
	}
	n.mu.Lock()
	if n.staticIngressDocs == nil {
		n.staticIngressDocs = make(map[string]*api.IngressDocument)
	}
	n.staticIngressDocs[doc.GetPath()] = proto.Clone(doc).(*api.IngressDocument)
	nodeStaticIngressDocuments.Set(float64(len(n.staticIngressDocs)))
	n.mu.Unlock()
	n.triggerReprovide()
	return nil
}

// UnregisterIngressDocument removes a statically registered ingress document
// and triggers a directory reprovide.
func (n *AgentMeshNode) UnregisterIngressDocument(path string) {
	n.mu.Lock()
	delete(n.staticIngressDocs, path)
	nodeStaticIngressDocuments.Set(float64(len(n.staticIngressDocs)))
	n.mu.Unlock()
	n.triggerReprovide()
}

// collectIngressDocuments gathers all read-only ingress documents to publish
// under PeerKey(n.Host.ID()): auto-generated JWKS / WBA directory documents
// from EgressDestinations with signing.publish_public_key, templated
// EgressDestination.ingress_documents, and statically registered documents.
func (n *AgentMeshNode) collectIngressDocuments(now time.Time, ttl time.Duration) []*api.IngressDocument {
	docsByPath := make(map[string]*api.IngressDocument)
	ownerByPath := make(map[string]string)

	var (
		pubJWKs  []httpsig.JWK
		pubKeys  []*httpsig.Key
		seenKIDs = make(map[string]bool)
	)

	if n.services != nil {
		egressInfos := n.services.List(api.ServiceType_SERVICE_TYPE_EGRESS)
		slices.SortFunc(egressInfos, func(a, b *api.ServiceInfo) int {
			return strings.Compare(a.GetName(), b.GetName())
		})
		for _, info := range egressInfos {
			svc, ok := n.services.GetTyped(api.ServiceType_SERVICE_TYPE_EGRESS, info.GetName())
			if !ok {
				continue
			}
			es, ok := svc.(*EgressService)
			if !ok {
				continue
			}
			if es.signer != nil {
				if _, err := es.signer.reloadIfChanged(true); err != nil {
					logger.Warnw("[Egress] Failed to check signing key reload during document collection", "destination", es.info.Name, "error", err)
				}
			}
			if es.signer != nil && es.signer.cfg.GetPublishPublicKey() {
				for _, k := range es.signer.snapshotKeys() {
					if !seenKIDs[k.KID] {
						seenKIDs[k.KID] = true
						pubJWKs = append(pubJWKs, k.JWK)
						pubKeys = append(pubKeys, k)
					}
				}
			}
			if len(es.destination.GetIngressDocuments()) > 0 {
				vars := es.templateVars()
				for _, tmplDoc := range es.destination.GetIngressDocuments() {
					ct := tmplDoc.GetContentType()
					if ct == "" {
						ct = "application/json"
					}
					rendered, renderErr := expandEgressDocumentTemplate(tmplDoc.GetBodyTemplate(), ct, vars)
					if renderErr != nil {
						logger.Warnw("[Egress] Skipping ingress_document", "path", tmplDoc.GetPath(), "destination", es.info.Name, "error", renderErr)
						continue
					}
					doc := &api.IngressDocument{
						Path:        tmplDoc.GetPath(),
						ContentType: ct,
						Body:        []byte(rendered),
						Headers:     tmplDoc.GetHeaders(),
					}
					if err := api.ValidateIngressDocument(doc); err != nil {
						logger.Warnw("[Egress] Skipping invalid rendered ingress_document", "path", tmplDoc.GetPath(), "destination", es.info.Name, "error", err)
						continue
					}
					if prevOwner, exists := ownerByPath[doc.GetPath()]; exists {
						logger.Warnw("[Egress] Ingress document path overwrites an earlier document", "path", doc.GetPath(), "destination", es.info.Name, "previous_destination", prevOwner)
					}
					docsByPath[doc.GetPath()] = doc
					ownerByPath[doc.GetPath()] = es.info.Name
				}
			}
		}
	}

	if len(pubJWKs) > 0 {
		jwksBody, err := json.Marshal(httpsig.JWKS{Keys: pubJWKs})
		if err != nil {
			logger.Warnw("[Directory] Failed to marshal published JWKS", "error", err)
		} else {
			if _, exists := docsByPath[api.WellKnownJWKSPath]; !exists {
				docsByPath[api.WellKnownJWKSPath] = &api.IngressDocument{
					Path:        api.WellKnownJWKSPath,
					ContentType: "application/json",
					Body:        jwksBody,
				}
			}
			if _, exists := docsByPath[api.WellKnownHTTPSigDirPath]; !exists {
				dirDoc := &api.IngressDocument{
					Path:        api.WellKnownHTTPSigDirPath,
					ContentType: httpsig.ContentTypeHTTPSigDirectory,
					Body:        jwksBody,
				}
				authority := n.ingressAuthority()
				if authority == "" {
					logger.Debug("[Egress] Skipping HTTP message signatures directory pre-signing: no active router ingress authority")
				} else if len(pubKeys) > 0 {
					if sigInput, sig, contentDigest, err := signDirectoryWithinLimit(authority, jwksBody, pubKeys, now, ttl); err == nil {
						dirDoc.SignatureAuthority = authority
						dirDoc.Headers = map[string]string{
							"signature-input": sigInput,
							"signature":       sig,
							"content-digest":  contentDigest,
						}
					} else {
						logger.Warnw("[Egress] Failed to pre-sign HTTP message signatures directory", "authority", authority, "error", err)
					}
				}
				docsByPath[api.WellKnownHTTPSigDirPath] = dirDoc
			}
		}
	}

	n.mu.Lock()
	for p, doc := range n.staticIngressDocs {
		docsByPath[p] = proto.Clone(doc).(*api.IngressDocument)
	}
	n.mu.Unlock()

	if len(docsByPath) == 0 {
		return nil
	}
	out := make([]*api.IngressDocument, 0, len(docsByPath))
	for _, doc := range docsByPath {
		out = append(out, doc)
	}
	slices.SortFunc(out, func(a, b *api.IngressDocument) int {
		return strings.Compare(a.GetPath(), b.GetPath())
	})
	if len(out) > api.MaxIngressDocumentsPerPeer {
		dropped := make([]string, 0, len(out)-api.MaxIngressDocumentsPerPeer)
		for _, d := range out[api.MaxIngressDocumentsPerPeer:] {
			dropped = append(dropped, d.GetPath())
		}
		peerIDStr := ""
		if n.Host != nil {
			peerIDStr = n.Host.ID().String()
		}
		logger.Warnw("[Directory] Truncating ingress documents to maximum",
			"peer_id", peerIDStr,
			"total", len(out),
			"max", api.MaxIngressDocumentsPerPeer,
			"dropped_paths", dropped,
		)
		out = out[:api.MaxIngressDocumentsPerPeer]
	}
	return out
}

func signDirectoryWithinLimit(authority string, body []byte, keys []*httpsig.Key, now time.Time, ttl time.Duration) (sigInput, sig, contentDigest string, err error) {
	for count := len(keys); count >= 1; count-- {
		sigInput, sig, contentDigest, err = httpsig.SignDirectoryResponseKeys(authority, body, keys[:count], now, ttl)
		if err != nil {
			return "", "", "", err
		}
		if len(sigInput) <= api.MaxIngressDocumentHeaderValueLen && len(sig) <= api.MaxIngressDocumentHeaderValueLen {
			if count < len(keys) {
				logger.Warnw("[Egress] Truncating HTTP message signatures directory signatures to stay within the header limit", "keys", len(keys), "kept", count, "max_header_bytes", api.MaxIngressDocumentHeaderValueLen)
			}
			return sigInput, sig, contentDigest, nil
		}
	}
	return "", "", "", fmt.Errorf("directory signature header exceeds %d-byte limit", api.MaxIngressDocumentHeaderValueLen)
}

// buildSignedIngressDocuments builds and signs the peer's read-only ingress
// document bundle with its Ed25519 libp2p identity key, or returns (nil, nil)
// when the node has no documents to publish.
func (n *AgentMeshNode) buildSignedIngressDocuments(now time.Time) (*api.SignedIngressDocuments, error) {
	if n.Host == nil {
		return nil, nil
	}
	ttl := n.directorySettings().RecordTTL
	if ttl <= 0 {
		ttl = api.RecordTTL(api.DefaultReprovideInterval)
	}
	if ttl > api.MaxIngressDocumentTTL {
		ttl = api.MaxIngressDocumentTTL
	}
	docs := n.collectIngressDocuments(now, ttl)
	if len(docs) == 0 {
		return nil, nil
	}
	priv := n.Host.Peerstore().PrivKey(n.Host.ID())
	if priv == nil {
		return nil, errors.New("node host has no private key in peerstore to sign ingress documents")
	}
	return api.SignIngressDocuments(priv, n.Host.ID(), docs, now, ttl)
}
