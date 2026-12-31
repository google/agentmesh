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

package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/storage"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

const (
	maxRestoreReseedBodyBytes        = 64 * 1024
	maxPartitionCertChainHeaderCount = 64
	maxPartitionCertChainHeaderBytes = 64 * 1024
	// reseedGlobalRateLimit and reseedGlobalBurst bound admitted restore-reseed
	// traffic independently of Server.limiter (used by unauthenticated /enroll).
	// maxReseedReplayCacheEntries strictly exceeds
	// reseedGlobalRateLimit * (2*challengeMaxAge) + reseedGlobalBurst
	// (50 * 600 + 100 = 30,100 < 32,768) so admitted requests within the replay
	// window cannot saturate the cache under rate limits.
	reseedGlobalRateLimit       = 50
	reseedGlobalBurst           = 100
	maxReseedReplayCacheEntries = 32768
)

// HandleRestoreReseed handles POST /enclave/restore-reseed, the narrow Stage-1
// post-restore bootstrap endpoint returning fresh 32-byte quorum entropy,
// monotonic quorum_min_epoch, and durable clone_detected state signed with the
// Tier-0 (or local-dev legacy) root key bound to (clone_nonce_hw, old_peer_id).
func (s *Server) HandleRestoreReseed(w http.ResponseWriter, r *http.Request) {
	s.handleRestoreReseed(w, r, false)
}

// HandlePartitionReseed handles POST /partition/reseed for partition-mode enclaves whose
// resolved role sets PolicyRole.partition_reseed_allowed=true and that present a
// verified contiguous PartitionSubEpochCert chain in HeaderPartitionSubEpochCert.
func (s *Server) HandlePartitionReseed(w http.ResponseWriter, r *http.Request) {
	s.handleRestoreReseed(w, r, true)
}

func (s *Server) directorySettingsProto() *api.DirectoryParameters {
	dirParams := api.NewDirectoryParameters(s.config.DHTReplication, s.config.DHTReprovideInterval)
	dirParams.QuorumW = s.config.DHTQuorumW
	dirParams.QuorumR = s.config.DHTQuorumR
	dirParams.MaxPerHwFamily = s.config.DHTMaxPerHWFamily
	dirParams.MaxPerOperator = s.config.DHTMaxPerOperator
	dirParams.MinDomains = s.config.DHTMinDomains
	if s.config.PartitionMaxHorizon > 0 {
		dirParams.MaxPartitionHorizon = durationpb.New(s.config.PartitionMaxHorizon)
	}
	dirParams.MinPartitionStratum0 = s.config.PartitionMinStratum0
	dirParams.MinPartitionDomains = s.config.PartitionMinDomains
	return dirParams
}

func extractPartitionCertTokens(h http.Header) ([]string, error) {
	rawVals := h.Values(api.HeaderPartitionSubEpochCert)
	if len(rawVals) == 0 {
		return nil, errors.New("missing partition sub-epoch certificate header")
	}
	var tokens []string
	totalBytes := 0
	for _, rv := range rawVals {
		totalBytes += len(rv)
		if totalBytes > maxPartitionCertChainHeaderBytes {
			return nil, errors.New("partition sub-epoch certificate header exceeds size limit")
		}
		for _, part := range strings.Split(rv, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			tokens = append(tokens, p)
			if len(tokens) > maxPartitionCertChainHeaderCount {
				return nil, errors.New("partition sub-epoch certificate chain exceeds maximum length")
			}
		}
	}
	if len(tokens) == 0 {
		return nil, errors.New("empty partition sub-epoch certificate header")
	}
	return tokens, nil
}

func decodePartitionCertChain(tokens []string) ([]*api.PartitionSubEpochCert, error) {
	chain := make([]*api.PartitionSubEpochCert, 0, len(tokens))
	for i, tok := range tokens {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(tok)
		if err != nil {
			return nil, fmt.Errorf("malformed partition sub-epoch certificate[%d] base64url", i)
		}
		if len(raw) == 0 || len(raw) > maxPartitionCertChainHeaderBytes {
			return nil, fmt.Errorf("invalid partition sub-epoch certificate[%d] length", i)
		}
		var cert api.PartitionSubEpochCert
		if err := proto.Unmarshal(raw, &cert); err != nil || api.HasUnknownProtoFields(cert.ProtoReflect()) {
			return nil, fmt.Errorf("malformed partition sub-epoch certificate[%d] protobuf", i)
		}
		chain = append(chain, &cert)
	}
	return chain, nil
}

// isReseedChallengeSeen checks whether the canonical challenge payload has
// already been consumed on this replica within 2 * challengeMaxAge without
// consuming a cache slot.
func (s *Server) isReseedChallengeSeen(challengePayload []byte, now time.Time) bool {
	key := sha256.Sum256(challengePayload)
	s.reseedReplayMu.Lock()
	defer s.reseedReplayMu.Unlock()
	exp, exists := s.reseedReplaySeen[key]
	if !exists {
		return false
	}
	if !now.Before(exp) {
		delete(s.reseedReplaySeen, key)
		return false
	}
	return true
}

type reseedReplayOutcome int

const (
	reseedReplayAccepted reseedReplayOutcome = iota
	reseedReplayDuplicate
	reseedReplayFull
)

// recordReseedChallengeOnce atomically checks and records SHA-256 of the
// canonical challengePayload (domain tag, peerID, ts, bodyDigest, and optional
// partitionHeaderDigest) rather than raw signature bytes, avoiding ECDSA high-S
// malleability and delimiter ambiguity. Expired entries are swept lazily only
// when the cache reaches maxReseedReplayCacheEntries. Note: reseedReplaySeen is
// in-memory per replica; in multi-replica HA deployments, cross-replica replays
// within challengeMaxAge remain bounded overall to maxDuplicateReseedNonces (4)
// by durable RecordRestoreReseed.
func (s *Server) recordReseedChallengeOnce(challengePayload []byte, now time.Time) reseedReplayOutcome {
	key := sha256.Sum256(challengePayload)

	s.reseedReplayMu.Lock()
	defer s.reseedReplayMu.Unlock()
	if s.reseedReplaySeen == nil {
		s.reseedReplaySeen = make(map[[sha256.Size]byte]time.Time)
	}
	if exp, exists := s.reseedReplaySeen[key]; exists {
		if now.Before(exp) {
			return reseedReplayDuplicate
		}
		delete(s.reseedReplaySeen, key)
	}
	if len(s.reseedReplaySeen) >= maxReseedReplayCacheEntries {
		for k, exp := range s.reseedReplaySeen {
			if !now.Before(exp) {
				delete(s.reseedReplaySeen, k)
			}
		}
	}
	if len(s.reseedReplaySeen) >= maxReseedReplayCacheEntries {
		// Fail closed so unexpired entries cannot be evicted for replay.
		return reseedReplayFull
	}
	s.reseedReplaySeen[key] = now.Add(2 * challengeMaxAge)
	return reseedReplayAccepted
}

// releaseReseedChallenge removes a challenge payload recorded by
// recordReseedChallengeOnce when RecordRestoreReseed fails before committing or
// issuing entropy (e.g. ErrRestoreReseedRateLimited), so rejected retries
// cannot burn replay-cache capacity.
func (s *Server) releaseReseedChallenge(challengePayload []byte) {
	key := sha256.Sum256(challengePayload)
	s.reseedReplayMu.Lock()
	delete(s.reseedReplaySeen, key)
	s.reseedReplayMu.Unlock()
}

func (s *Server) verifyPartitionReseedAuthorized(ctx context.Context, nodeRecord *storage.EnrolledNode, tokens []string, epoch uint64, salt []byte, now time.Time) (int, error) {
	policyRoles, bindings, err := s.store.GetMeshPolicy(ctx)
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return http.StatusInternalServerError, fmt.Errorf("load mesh policy: %w", err)
	}
	resolved, err := nodeRoles(nodeRecord, bindings)
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("resolve node roles: %w", err)
	}
	posture := PostureFromEnrolledNode(nodeRecord)
	effRank := api.EffectiveHardwareRank(posture.Tier, api.HardwareTier_HARDWARE_TIER_UNSPECIFIED, api.HardwareTier_HARDWARE_TIER_UNSPECIFIED, false)
	allowed := false
	for _, pr := range policyRoles {
		if pr == nil || !pr.GetPartitionReseedAllowed() || !slices.Contains(resolved, pr.GetName()) {
			continue
		}
		if pr.GetMinHwTier() != api.HardwareTier_HARDWARE_TIER_UNSPECIFIED && !api.HardwareTierMeetsMin(effRank, pr.GetMinHwTier()) {
			continue
		}
		if pr.GetRequiredHwCaps() != 0 && !api.HardwareCapMaskSatisfies(posture.CapMask, pr.GetRequiredHwCaps()) {
			continue
		}
		allowed = true
		break
	}
	if !allowed {
		return http.StatusForbidden, errors.New("caller role or hardware posture does not permit partition reseed")
	}
	chain, err := decodePartitionCertChain(tokens)
	if err != nil {
		return http.StatusForbidden, err
	}
	if len(salt) != api.KademliaEpochSaltBytes {
		return http.StatusServiceUnavailable, errors.New("directory epoch salt unavailable for partition verification")
	}
	activeRouters, err := s.store.GetActiveRouters(ctx)
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("load active routers: %w", err)
	}
	roster := s.routerInfos(ctx, activeRouters)
	settings := api.DirectorySettingsFrom(s.directorySettingsProto())
	if err := api.ValidateDirectorySettings(settings); err != nil {
		return http.StatusInternalServerError, fmt.Errorf("invalid directory settings: %w", err)
	}
	// Anchor partition max_partition_horizon to one durable server-owned timestamp per
	// quorum_epoch (operators must rotate quorum_epoch after partition recovery
	// to authorize a subsequent partition window). When no anchor is pinned yet for
	// this epoch, verify the chain against chain[0].PartitionStartTime (bounded to
	// [now - MaxPartitionHorizon, now + DirectoryTimestampMaxSkew]) BEFORE pinning
	// so invalid/untrusted certs cannot lock the anchor, then re-verify if a
	// concurrent caller won the pin with a different timestamp.
	anchorTime, hasAnchor, err := s.store.GetPartitionEpochAnchor(ctx, epoch)
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("load partition epoch anchor: %w", err)
	}
	if hasAnchor {
		if err := api.VerifyPartitionSubEpochCertChain(chain, roster, epoch, salt, settings, anchorTime, now); err != nil {
			return http.StatusForbidden, fmt.Errorf("partition sub-epoch certificate chain invalid: %w", err)
		}
		return http.StatusOK, nil
	}
	if settings.MaxPartitionHorizon <= 0 {
		return http.StatusForbidden, errors.New("partition horizon disabled")
	}
	startTS := chain[0].GetPartitionStartTime()
	if startTS == nil || !startTS.IsValid() || startTS.AsTime().Unix() <= 0 {
		return http.StatusForbidden, errors.New("partition sub-epoch certificate missing or invalid partition_start_time")
	}
	startAt := startTS.AsTime().UTC()
	if startAt.Before(now.Add(-settings.MaxPartitionHorizon)) || startAt.After(now.Add(api.DirectoryTimestampMaxSkew)) {
		return http.StatusForbidden, errors.New("partition sub-epoch certificate partition_start_time outside allowed anchor window")
	}
	if err := api.VerifyPartitionSubEpochCertChain(chain, roster, epoch, salt, settings, startAt, now); err != nil {
		return http.StatusForbidden, fmt.Errorf("partition sub-epoch certificate chain invalid: %w", err)
	}
	pinned, err := s.store.PinOrGetPartitionEpochAnchor(ctx, epoch, startAt)
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("pin partition epoch anchor: %w", err)
	}
	if !pinned.Equal(startAt) {
		if err := api.VerifyPartitionSubEpochCertChain(chain, roster, epoch, salt, settings, pinned, now); err != nil {
			return http.StatusForbidden, fmt.Errorf("partition sub-epoch certificate chain invalid against pinned anchor: %w", err)
		}
	}
	return http.StatusOK, nil
}

func (s *Server) handleRestoreReseed(w http.ResponseWriter, r *http.Request, isPartition bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if isPartition && s.fipsActive() {
		http.Error(w, "Partition ECVRF reseed is forbidden in FIPS 140-3 mode", http.StatusForbidden)
		return
	}
	nodeRecord, err := s.admittedNode(r)
	if err != nil {
		writeStoreUnavailable(w, r, err)
		return
	}
	if nodeRecord == nil {
		writeChallengeError(w, "Unauthorized: node credential required")
		return
	}
	// Check per-peer limiter before the dedicated global reseed limiter (which
	// is isolated from s.limiter used by unauthenticated /enroll) so neither
	// unauthenticated floods nor a single noisy peer can starve recovery.
	if s.reseedLimiter != nil && !s.reseedLimiter.Allow(nodeRecord.PeerID) {
		http.Error(w, "Too many restore reseed requests", http.StatusTooManyRequests)
		return
	}
	if s.reseedGlobalLimiter != nil && !s.reseedGlobalLimiter.Allow() {
		http.Error(w, "Too many restore reseed requests", http.StatusTooManyRequests)
		return
	}

	mediaType, _, mtErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mtErr != nil || (mediaType != "application/x-protobuf" && mediaType != "application/protobuf") {
		http.Error(w, "Unsupported Content-Type: must be application/x-protobuf", http.StatusUnsupportedMediaType)
		return
	}

	var partitionTokens []string
	var partitionHeaderDigest [sha256.Size]byte
	if isPartition {
		partitionTokens, err = extractPartitionCertTokens(r.Header)
		if err != nil {
			logger.Warnw("Rejected partition reseed request", "peer_id", nodeRecord.PeerID, "error", err)
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		partitionHeaderDigest = api.CanonicalPartitionHeaderDigest(partitionTokens)
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRestoreReseedBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Failed to read request body", http.StatusBadRequest)
		return
	}
	defer func() { _ = r.Body.Close() }()

	// Verify body-bound (and for partition, header-bound) fresh PoP challenge.
	ts, tsErr := strconv.ParseInt(r.Header.Get(api.HeaderChallengeTimestamp), 10, 64)
	sig, sigErr := base64.RawURLEncoding.Strict().DecodeString(r.Header.Get(api.HeaderChallengeSignature))
	if tsErr != nil || sigErr != nil || len(sig) == 0 {
		writeChallengeError(w, "Missing or invalid challenge headers: signed challenge required")
		return
	}
	pubKey, err := crypto.UnmarshalPublicKey(nodeRecord.PublicKey)
	if err != nil {
		writeChallengeError(w, "Unauthorized")
		return
	}
	bodyDigest := sha256.Sum256(body)
	var challengePayload []byte
	if isPartition {
		challengePayload = api.PartitionReseedChallenge(nodeRecord.PeerID, ts, bodyDigest, partitionHeaderDigest)
	} else {
		challengePayload = api.RestoreReseedChallenge(nodeRecord.PeerID, ts, bodyDigest)
	}
	if err := verifyFreshChallenge(pubKey, challengePayload, ts, sig); err != nil {
		logger.Warnw("Restore reseed challenge verification failed", "path", r.URL.Path, "peer_id", nodeRecord.PeerID, "error", err)
		writeChallengeError(w, "Challenge verification failed: "+err.Error())
		return
	}

	var req api.RestoreReseedRequest
	if err := proto.Unmarshal(body, &req); err != nil || api.HasUnknownProtoFields(req.ProtoReflect()) {
		http.Error(w, "Invalid request format", http.StatusBadRequest)
		return
	}
	if len(req.GetCloneNonceHw()) != api.RestoreReseedNonceBytes || api.IsAllZeroBytes(req.GetCloneNonceHw()) {
		http.Error(w, "clone_nonce_hw must be 32 non-zero bytes", http.StatusBadRequest)
		return
	}
	if err := api.ValidateVMGenID(req.GetVmgenid()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.GetEntropyEpoch() > math.MaxInt64 {
		http.Error(w, "entropy_epoch out of range", http.StatusBadRequest)
		return
	}
	oldPID, err := peer.Decode(req.GetOldPeerId())
	if err != nil || oldPID.String() != req.GetOldPeerId() {
		http.Error(w, "old_peer_id must be a canonical peer ID", http.StatusBadRequest)
		return
	}
	if oldPID.String() != nodeRecord.PeerID {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	ctx := r.Context()
	now := time.Now()
	if req.GetHardwareEvidence() != nil {
		hwPosture, hwErr := s.VerifyHardwareEvidence(ctx, req.GetHardwareEvidence(), HardwareBindingNonce(challengePayload), now)
		if hwErr != nil {
			logger.Warnw("Rejected restore reseed with invalid hardware evidence", "peer_id", nodeRecord.PeerID, "error", hwErr)
			http.Error(w, "Forbidden: invalid hardware evidence", http.StatusForbidden)
			return
		}
		if len(hwPosture.HWKeyHash) == sha256.Size {
			revoked, rErr := s.store.IsHWKeyRevoked(ctx, hwPosture.HWKeyHash, now)
			if rErr != nil {
				logger.Errorf("Failed to check hardware key revocation during restore reseed for %s: %v", nodeRecord.PeerID, rErr)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			if revoked {
				http.Error(w, "Forbidden: hardware key is revoked", http.StatusForbidden)
				return
			}
		}
		if len(nodeRecord.HWKeyHash) == sha256.Size && !slices.Equal(nodeRecord.HWKeyHash, hwPosture.HWKeyHash) {
			http.Error(w, "Forbidden: hardware evidence key does not match enrolled node", http.StatusForbidden)
			return
		}
	}
	epoch, salt, _, _, err := s.directoryEpochSnapshot(ctx)
	if err != nil {
		logger.Errorf("Failed to load directory epoch for restore reseed: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if epoch == 0 {
		http.Error(w, "quorum_epoch must be >= 1 to serve restore reseed", http.StatusServiceUnavailable)
		return
	}
	if s.isReseedChallengeSeen(challengePayload, now) {
		writeChallengeError(w, "Replayed challenge signature")
		return
	}

	if isPartition {
		if status, authErr := s.verifyPartitionReseedAuthorized(ctx, nodeRecord, partitionTokens, epoch, salt, now); authErr != nil {
			logger.Warnw("Rejected partition reseed request", "peer_id", nodeRecord.PeerID, "error", authErr)
			if status >= 500 {
				http.Error(w, "Internal server error", status)
			} else {
				http.Error(w, "Forbidden", status)
			}
			return
		}
	}

	// Consume the replay-cache slot only after body validation, epoch > 0, and
	// Partition authorization succeed so malformed or unauthorized requests cannot
	// exhaust reseedReplaySeen.
	switch s.recordReseedChallengeOnce(challengePayload, now) {
	case reseedReplayDuplicate:
		writeChallengeError(w, "Replayed challenge signature")
		return
	case reseedReplayFull:
		http.Error(w, "Restore reseed replay cache saturated", http.StatusServiceUnavailable)
		return
	}

	cloneDetected, _, err := s.store.RecordRestoreReseed(ctx, nodeRecord.PeerID, req.GetEntropyEpoch(), req.GetVmgenid(), req.GetCloneNonceHw(), now)
	if err != nil {
		s.releaseReseedChallenge(challengePayload)
	}
	if errors.Is(err, storage.ErrRestoreReseedRateLimited) {
		http.Error(w, "Too many restore reseed requests", http.StatusTooManyRequests)
		return
	}
	if err != nil {
		logger.Errorf("Failed to record restore reseed for %s: %v", nodeRecord.PeerID, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	quorumEntropy := make([]byte, api.RestoreReseedEntropyBytes)
	if _, err := io.ReadFull(rand.Reader, quorumEntropy); err != nil || api.IsAllZeroBytes(quorumEntropy) {
		logger.Errorf("Failed to generate quorum entropy: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	defer clear(quorumEntropy)

	resp := &api.RestoreReseedResponse{
		QuorumEntropy:  slices.Clone(quorumEntropy),
		QuorumMinEpoch: epoch,
		CloneDetected:  cloneDetected,
	}
	defer clear(resp.QuorumEntropy)

	signer, signingKeyID, err := s.signerFor(ctx, PurposeRestoreReseed)
	if err != nil {
		logger.Errorf("Failed to load signing key for restore reseed: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if s.isBFTThresholdRequired() && signingKeyID == 0 {
		logger.Errorf("Refusing untagged restore reseed signature in BFT threshold mode")
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if err := api.SignRestoreReseedResponse(resp, req.GetCloneNonceHw(), nodeRecord.PeerID, signingKeyID, signer); err != nil {
		logger.Errorf("Failed to sign restore reseed response: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	respData, err := proto.Marshal(resp)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	defer clear(respData)

	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respData)
}
