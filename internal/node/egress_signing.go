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
	"path/filepath"
	"slices"
	"strings"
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

// egressSigner holds the loaded RFC 9421 signing key bundle for one
// EgressService. The first key signs outbound requests; all keys publish in
// JWKS for zero-downtime key rotation.
type egressSigner struct {
	cfg  *api.HTTPMessageSignature
	keys []*httpsig.Key
}

func loadEgressSigner(secretsDir string, cfg *api.HTTPMessageSignature) (*egressSigner, error) {
	if cfg == nil {
		return nil, nil
	}
	keyName := cfg.GetKey()
	if keyName == "" || filepath.Base(keyName) != keyName || keyName == "." || keyName == ".." {
		return nil, fmt.Errorf("signing.key %q must be a file name", keyName)
	}
	keys, err := httpsig.LoadPEMBundle(filepath.Join(secretsDir, keyName))
	if err != nil {
		return nil, fmt.Errorf("signing key %q: %w (put the PEM file in %s)", keyName, err, secretsDir)
	}
	return &egressSigner{cfg: cfg, keys: keys}, nil
}

func (es *egressSigner) primary() *httpsig.Key {
	if es == nil || len(es.keys) == 0 {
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

func (es *egressSigner) publicJWKs() []httpsig.JWK {
	if es == nil {
		return nil
	}
	out := make([]httpsig.JWK, len(es.keys))
	for i, k := range es.keys {
		out[i] = k.JWK
	}
	return out
}

func (s *EgressService) managesSignatureAgent() bool {
	if s.signer == nil {
		return false
	}
	return s.signer.cfg.GetTag() == httpsig.TagWebBotAuth || s.signer.cfg.GetKeyDirectoryUrl() != ""
}

func (s *EgressService) signatureAgentURL() string {
	if s.signer == nil {
		return ""
	}
	if explicit := strings.TrimSpace(s.signer.cfg.GetKeyDirectoryUrl()); explicit != "" {
		return explicit
	}
	if s.signer.cfg.GetTag() == httpsig.TagWebBotAuth && s.signer.cfg.GetPublishPublicKey() && s.node != nil {
		if base := s.node.PublicIngressBaseURL(); base != "" {
			return base + "/" + api.WellKnownHTTPSigDirPath
		}
	}
	return ""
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
	}
	if s.node != nil {
		if pid, err := s.node.localPeerID(); err == nil {
			vars.PeerID = pid.String()
		}
		vars.IngressURL = s.node.PublicIngressBaseURL()
	}
	if s.signer != nil {
		if pk := s.signer.primary(); pk != nil {
			vars.KeyID = pk.KID
			if b, err := json.Marshal(pk.JWK); err == nil {
				vars.PublicJWK = string(b)
			}
		}
		if jwks := s.signer.publicJWKs(); len(jwks) > 0 {
			if b, err := json.Marshal(jwks); err == nil {
				vars.PublicJWKS = string(b)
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
	key := rt.svc.signer.primary()
	if key == nil {
		recordEgressDecision(rt.svc.info.Name, egressOutcomeSigningFailed)
		return nil, &errEgressSigning{err: errors.New("egress signing key unavailable")}
	}

	outReq := req.Clone(req.Context())
	var body []byte
	if b, ok := req.Context().Value(egressBodyKey{}).([]byte); ok {
		body = b
	}

	label := rt.svc.signer.label()
	if agentURL := rt.svc.signatureAgentURL(); agentURL != "" {
		outReq.Header.Set("Signature-Agent", fmt.Sprintf("%s=%q", label, agentURL))
	}

	now := time.Now().UTC()
	opts := httpsig.SignOptions{
		Label:                label,
		Key:                  key,
		Created:              now,
		Expires:              now.Add(5 * time.Minute),
		Tag:                  rt.svc.signer.cfg.GetTag(),
		DisableContentDigest: rt.svc.signer.cfg.GetDisableContentDigest(),
		ExtraHeaders:         rt.svc.signer.cfg.GetExtraHeaders(),
	}
	if opts.Tag == httpsig.TagWebBotAuth {
		nonce, err := httpsig.NewNonce()
		if err != nil {
			recordEgressDecision(rt.svc.info.Name, egressOutcomeSigningFailed)
			logger.Errorf("[Egress] %s: failed to generate signing nonce: %v", rt.svc.info.Name, err)
			return nil, &errEgressSigning{err: err}
		}
		opts.Nonce = nonce
	}

	if err := httpsig.SignRequest(outReq, body, opts); err != nil {
		recordEgressDecision(rt.svc.info.Name, egressOutcomeSigningFailed)
		logger.Errorf("[Egress] %s: RFC 9421 signing failed: %v", rt.svc.info.Name, err)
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
	n.mu.Unlock()
	n.triggerReprovide()
	return nil
}

// UnregisterIngressDocument removes a statically registered ingress document
// and triggers a directory reprovide.
func (n *AgentMeshNode) UnregisterIngressDocument(path string) {
	n.mu.Lock()
	delete(n.staticIngressDocs, path)
	n.mu.Unlock()
	n.triggerReprovide()
}

// collectIngressDocuments gathers all read-only ingress documents to publish
// under PeerKey(n.Host.ID()): auto-generated JWKS / WBA directory documents
// from EgressDestinations with signing.publish_public_key, templated
// EgressDestination.ingress_documents, and statically registered documents.
func (n *AgentMeshNode) collectIngressDocuments(now time.Time, ttl time.Duration) []*api.IngressDocument {
	docsByPath := make(map[string]*api.IngressDocument)

	var (
		pubJWKs    []httpsig.JWK
		seenKIDs   = make(map[string]bool)
		primaryKey *httpsig.Key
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
			if es.signer != nil && es.signer.cfg.GetPublishPublicKey() {
				for _, k := range es.signer.keys {
					if primaryKey == nil {
						primaryKey = k
					}
					if !seenKIDs[k.KID] {
						seenKIDs[k.KID] = true
						pubJWKs = append(pubJWKs, k.JWK)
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
					body := []byte(expandEgressDocumentTemplate(tmplDoc.GetBodyTemplate(), vars))
					doc := &api.IngressDocument{
						Path:        tmplDoc.GetPath(),
						ContentType: ct,
						Body:        body,
						Headers:     tmplDoc.GetHeaders(),
					}
					if err := api.ValidateIngressDocument(doc); err != nil {
						logger.Warnf("[Egress] Skipping invalid rendered ingress_document %q for %s: %v", tmplDoc.GetPath(), es.info.Name, err)
						continue
					}
					docsByPath[doc.GetPath()] = doc
				}
			}
		}
	}

	if len(pubJWKs) > 0 {
		if jwksBody, err := json.Marshal(httpsig.JWKS{Keys: pubJWKs}); err == nil {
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
				if authority := n.ingressAuthority(); authority != "" && primaryKey != nil {
					if sigInput, sig, digest, err := httpsig.SignDirectoryResponse(authority, jwksBody, primaryKey, now, ttl); err == nil {
						dirDoc.SignatureAuthority = authority
						dirDoc.Headers = map[string]string{
							"signature-input": sigInput,
							"signature":       sig,
							"content-digest":  digest,
						}
					} else {
						logger.Warnf("[Egress] Failed to pre-sign HTTP message signatures directory for %s: %v", authority, err)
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
		logger.Warnf("[Directory] Truncating ingress documents from %d to max %d", len(out), api.MaxIngressDocumentsPerPeer)
		out = out[:api.MaxIngressDocumentsPerPeer]
	}
	return out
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
