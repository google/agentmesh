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

package frost

import (
	"context"
	stdcrypto "crypto"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
)

// DefaultCoordinatorSignTimeout bounds Coordinator.Sign calls made via the
// context-free crypto.Signer interface so a stalled quorum cannot hold signMu
// indefinitely. Callers needing a custom deadline should use SignContext.
const DefaultCoordinatorSignTimeout = 10 * time.Second

// Participant is a remote or local FROST signer addressed by a ROAST coordinator.
type Participant interface {
	ID() Identifier
	Commit(ctx context.Context) (SigningCommitments, [16]byte, error)
	Sign(ctx context.Context, sessionToken [16]byte, commitments []SigningCommitments, msg []byte) (SignatureShare, error)
}

// LocalParticipant adapts an in-process *Signer to Participant.
type LocalParticipant struct {
	Signer *Signer
}

func (l LocalParticipant) ID() Identifier { return l.Signer.ID() }

func (l LocalParticipant) Commit(ctx context.Context) (SigningCommitments, [16]byte, error) {
	if err := ctx.Err(); err != nil {
		return SigningCommitments{}, [16]byte{}, err
	}
	return l.Signer.Commit(rand.Reader)
}

func (l LocalParticipant) Sign(ctx context.Context, sessionToken [16]byte, commitments []SigningCommitments, msg []byte) (SignatureShare, error) {
	if err := ctx.Err(); err != nil {
		return SignatureShare{}, err
	}
	return l.Signer.Sign(sessionToken, commitments, msg)
}

type readyCommitment struct {
	id         Identifier
	commitment SigningCommitments
	token      [16]byte
	parsed     parsedCommitment
}

// Coordinator runs asynchronous ROAST sessions over a set of FROST participants
// to produce standard RFC 8032 Ed25519 signatures despite silent/wiped and
// Byzantine (corrupt-share) signers. It retains unused Round-1 commitments
// across calls (single-round steady state, zero nonce leaks) and serializes
// signing sessions so every participant's hardware monotonic counter advances
// strictly monotonically without out-of-order rejection or ROS/Wagner inflation.
type Coordinator struct {
	pub          *PublicKeyPackage
	participants map[Identifier]Participant
	verifyingPts map[Identifier]point
	order        []Identifier

	signMu sync.Mutex
	cached map[Identifier]readyCommitment

	mu        sync.Mutex
	malicious map[Identifier]bool
	busy      map[Identifier]chan struct{}
}

// NewCoordinator constructs a ROAST coordinator over participants.
func NewCoordinator(pub *PublicKeyPackage, participants []Participant) (*Coordinator, error) {
	if pub == nil || pub.MinSigners < 2 || pub.MaxSigners < pub.MinSigners || pub.MaxSigners > 65535 {
		return nil, errors.New("roast: invalid public key package")
	}
	var gk point
	if err := gk.setBytes(pub.GroupKey[:]); err != nil || gk.isSmallOrder() || !gk.isTorsionFree() {
		return nil, errors.New("roast: invalid group public key")
	}
	vssCommits, err := parseAndValidateVSSCommitments(pub.GroupKey, pub.Commitments, pub.MinSigners)
	if err != nil {
		return nil, fmt.Errorf("roast: %w", err)
	}
	pm := make(map[Identifier]Participant, len(participants))
	vpts := make(map[Identifier]point, len(participants))
	order := make([]Identifier, 0, len(participants))
	for _, p := range participants {
		if api.IsNilInterfaceOrValue(p) {
			return nil, errors.New("roast: nil participant")
		}
		if lp, ok := p.(LocalParticipant); ok && lp.Signer == nil {
			return nil, errors.New("roast: LocalParticipant has nil Signer")
		}
		if lp, ok := p.(*LocalParticipant); ok && lp.Signer == nil {
			return nil, errors.New("roast: LocalParticipant has nil Signer")
		}
		id := p.ID()
		if id == 0 || int(id) > pub.MaxSigners {
			return nil, fmt.Errorf("roast: participant identifier %d out of range", id)
		}
		if _, dup := pm[id]; dup {
			return nil, fmt.Errorf("roast: duplicate participant %d", id)
		}
		yb, ok := pub.VerifyingShares[id]
		if !ok {
			return nil, fmt.Errorf("roast: participant %d missing from public key package", id)
		}
		var yp point
		if err := yp.setBytes(yb[:]); err != nil || yp.isSmallOrder() || !yp.isTorsionFree() {
			return nil, fmt.Errorf("roast: participant %d has invalid verifying share", id)
		}
		if len(vssCommits) > 0 {
			want := evalVSSCommitments(id, vssCommits)
			if !yp.equal(&want) {
				return nil, fmt.Errorf("roast: participant %d verifying share does not match VSS commitments", id)
			}
		}
		pm[id] = p
		vpts[id] = yp
		order = append(order, id)
	}
	if len(pm) < pub.MinSigners {
		return nil, fmt.Errorf("roast: got %d participants, need >= %d", len(pm), pub.MinSigners)
	}
	slices.Sort(order)
	return &Coordinator{
		pub:          pub.Clone(),
		participants: pm,
		verifyingPts: vpts,
		order:        order,
		cached:       make(map[Identifier]readyCommitment, len(participants)),
		malicious:    make(map[Identifier]bool),
		busy:         make(map[Identifier]chan struct{}),
	}, nil
}

// Public implements crypto.Signer, returning the 32-byte Ed25519 group public key.
func (c *Coordinator) Public() stdcrypto.PublicKey {
	return c.pub.GroupPublicKey()
}

// PublicKeyPackage returns a deep copy of the coordinator's public key package.
func (c *Coordinator) PublicKeyPackage() *PublicKeyPackage { return c.pub.Clone() }

// Sign implements crypto.Signer for PureEd25519 (opts.HashFunc() == 0) with a
// bounded DefaultCoordinatorSignTimeout.
func (c *Coordinator) Sign(_ io.Reader, digest []byte, opts stdcrypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != stdcrypto.Hash(0) {
		return nil, errors.New("roast: Ed25519 cannot sign pre-hashed digests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), DefaultCoordinatorSignTimeout)
	defer cancel()
	return c.SignContext(ctx, digest)
}

// Culprits returns a sorted list of participant IDs permanently ejected after
// submitting a signature share or commitment that failed verification.
func (c *Coordinator) Culprits() []Identifier {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Identifier, 0, len(c.malicious))
	for id := range c.malicious {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func (c *Coordinator) markMalicious(id Identifier) {
	c.mu.Lock()
	c.malicious[id] = true
	c.mu.Unlock()
}

func (c *Coordinator) isMalicious(id Identifier) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.malicious[id]
}

func (c *Coordinator) busyChan(id Identifier) <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.busy[id]
}

func (c *Coordinator) tryAcquireBusy(id Identifier) (bool, chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ch, ok := c.busy[id]; ok {
		return false, ch
	}
	ch := make(chan struct{})
	c.busy[id] = ch
	return true, ch
}

func (c *Coordinator) releaseBusy(id Identifier, ch chan struct{}) {
	c.mu.Lock()
	if cur, ok := c.busy[id]; ok && cur == ch {
		delete(c.busy, id)
		close(ch)
	}
	c.mu.Unlock()
}

type roastEvent struct {
	isCommit     bool
	busyReleased bool
	id           Identifier
	sid          int
	commit       readyCommitment
	share        SignatureShare
	err          error
}

type roastSession struct {
	sid         int
	commitments []SigningCommitments
	parsed      []parsedCommitment
	prepDone    chan error
	prepared    bool
	prepErr     error
	rhos        []scalar
	rBytes      [32]byte
	challenge   scalar
	shares      map[Identifier]SignatureShare
	unverified  []SignatureShare
	aborted     bool
}

func parseReadyCommitment(rc *readyCommitment) bool {
	if rc.id == 0 || rc.commitment.ID != rc.id {
		return false
	}
	var hp, bp point
	if hp.setBytes(rc.commitment.Hiding[:]) != nil || hp.isSmallOrder() || !hp.isTorsionFree() ||
		bp.setBytes(rc.commitment.Binding[:]) != nil || bp.isSmallOrder() || !bp.isTorsionFree() {
		return false
	}
	rc.parsed = parsedCommitment{
		id:      rc.id,
		idBytes: rc.id.bytes(),
		hiding:  hp,
		binding: bp,
		raw:     rc.commitment,
	}
	return true
}

// SignContext executes the ROAST asynchronous threshold signing protocol over
// msg, returning a verified 64-byte RFC 8032 Ed25519 signature as soon as any
// t honest responsive participants finish a session. At most n - t + 1 sessions
// are opened per call (preventing ROS/Wagner parallel-session inflation).
func (c *Coordinator) SignContext(ctx context.Context, msg []byte) ([]byte, error) {
	c.signMu.Lock()
	defer c.signMu.Unlock()

	runCtx, cancel := context.WithCancel(ctx)
	t := c.pub.MinSigners
	n := len(c.order)
	maxSessions := n - t + 1
	msgCopy := slices.Clone(msg)

	// Buffer is sized to hold every possible Commit and Sign reply across all
	// maxSessions so worker goroutines never block on send or drop a fresh
	// unused commitment during teardown.
	events := make(chan roastEvent, n*(2*maxSessions+4))

	dropped := make(map[Identifier]bool, n)
	inFlight := make(map[Identifier]bool, n)
	waitingBusy := make(map[Identifier]bool, n)
	ready := make([]readyCommitment, 0, n)

	// saveUnused cancels in-flight RPCs and retains only already-queued unused
	// commitments without blocking on hung/Byzantine participants that ignore
	// context cancellation. The buffered events channel lets late goroutines
	// finish without blocking, and late post-return commits are discarded.
	saveUnused := func() {
		cancel()
		for _, rc := range ready {
			if !c.isMalicious(rc.id) && rc.parsed.id == rc.id {
				c.cached[rc.id] = rc
			}
		}
		for {
			select {
			case ev := <-events:
				if ev.isCommit && ev.err == nil && !c.isMalicious(ev.id) {
					rc := ev.commit
					if parseReadyCommitment(&rc) {
						c.cached[ev.id] = rc
					}
				}
			default:
				return
			}
		}
	}
	defer saveUnused()

	watchBusy := func(id Identifier, done <-chan struct{}) {
		if waitingBusy[id] {
			return
		}
		waitingBusy[id] = true
		go func() {
			select {
			case <-done:
				select {
				case events <- roastEvent{id: id, busyReleased: true}:
				case <-runCtx.Done():
				}
			case <-runCtx.Done():
			}
		}()
	}

	requestCommit := func(id Identifier) {
		if inFlight[id] || waitingBusy[id] || dropped[id] || c.isMalicious(id) {
			return
		}
		if done := c.busyChan(id); done != nil {
			// A prior cancelled call's goroutine for this participant has not
			// returned yet. Wait for it to release instead of spawning a second
			// RPC goroutine (bounding permanently hung participants to 1 total,
			// while still allowing honest prefetches finishing moments later).
			watchBusy(id, done)
			return
		}
		if cached, ok := c.cached[id]; ok {
			delete(c.cached, id)
			ready = append(ready, cached)
			return
		}
		ok, done := c.tryAcquireBusy(id)
		if !ok {
			watchBusy(id, done)
			return
		}
		p := c.participants[id]
		inFlight[id] = true
		go func() {
			released := false
			defer func() {
				if !released {
					c.releaseBusy(id, done)
				}
			}()
			comm, tok, err := p.Commit(runCtx)
			released = true
			c.releaseBusy(id, done)
			events <- roastEvent{isCommit: true, id: id, commit: readyCommitment{id: id, commitment: comm, token: tok}, err: err}
		}()
	}

	requestSign := func(sid int, rc readyCommitment, comms []SigningCommitments) {
		ok, done := c.tryAcquireBusy(rc.id)
		if !ok {
			watchBusy(rc.id, done)
			return
		}
		p := c.participants[rc.id]
		inFlight[rc.id] = true
		go func() {
			released := false
			defer func() {
				if !released {
					c.releaseBusy(rc.id, done)
				}
			}()
			sh, err := p.Sign(runCtx, rc.token, comms, msgCopy)
			released = true
			c.releaseBusy(rc.id, done)
			events <- roastEvent{sid: sid, id: rc.id, share: sh, err: err}
		}()
	}

	for _, id := range c.order {
		if c.isMalicious(id) {
			delete(c.cached, id)
			dropped[id] = true
			continue
		}
		requestCommit(id)
	}
	if n-len(dropped) < t {
		return nil, fmt.Errorf("roast: only %d non-malicious participants remain, need %d", n-len(dropped), t)
	}

	sessions := make(map[int]*roastSession, maxSessions)
	nextSID := 1

	for {
		for len(ready) >= t && len(sessions) < maxSessions {
			batch := append([]readyCommitment(nil), ready[:t]...)
			ready = ready[t:]
			comms := make([]SigningCommitments, t)
			parsedIn := make([]parsedCommitment, t)
			for i, rc := range batch {
				comms[i] = rc.commitment
				parsedIn[i] = rc.parsed
			}
			parsed, encodedList, err := sortValidatedCommitments(parsedIn, t)
			if err != nil {
				for _, rc := range batch {
					if rc.parsed.id != rc.id {
						c.markMalicious(rc.id)
						delete(c.cached, rc.id)
						dropped[rc.id] = true
					} else {
						ready = append(ready, rc)
					}
				}
				continue
			}
			sid := nextSID
			nextSID++
			sess := &roastSession{
				sid:         sid,
				commitments: comms,
				parsed:      parsed,
				prepDone:    make(chan error, 1),
				shares:      make(map[Identifier]SignatureShare, t),
			}
			sessions[sid] = sess
			// Compute binding factors and R concurrently with the participants'
			// Round-2 Sign RPCs so coordinator work overlaps signer work.
			go func(s *roastSession, p []parsedCommitment, enc []byte) {
				rhos, rb, cErr := computeBindingFactorsAndR(c.pub.GroupKey, p, enc, msgCopy)
				if cErr == nil {
					s.rhos = rhos
					s.rBytes = rb
					s.challenge = computeChallenge(rb, c.pub.GroupKey, msgCopy)
				}
				s.prepDone <- cErr
			}(sess, parsed, encodedList)
			for _, rc := range batch {
				requestSign(sid, rc, comms)
			}
		}

		if n-len(dropped) < t {
			return nil, fmt.Errorf("roast: quorum unreachable (%d dropped of %d, need %d)", len(dropped), n, t)
		}
		if len(inFlight) == 0 && len(waitingBusy) == 0 {
			return nil, fmt.Errorf("roast: exhausted active sessions without reaching %d-of-%d signature", t, n)
		}

		ensurePrepared := func(s *roastSession) (bool, error) {
			if s.prepared {
				return s.prepErr == nil, nil
			}
			select {
			case <-runCtx.Done():
				return false, runCtx.Err()
			case pErr := <-s.prepDone:
				s.prepared = true
				s.prepErr = pErr
				if pErr != nil {
					s.aborted = true
					return false, nil
				}
				return true, nil
			}
		}

		flushUnverified := func(s *roastSession) error {
			if len(s.unverified) == 0 {
				return nil
			}
			ok, ctxErr := ensurePrepared(s)
			if ctxErr != nil {
				return ctxErr
			}
			pending := s.unverified
			s.unverified = nil
			if !ok {
				// Session prep failed (e.g. degenerate R); abort only this
				// session and return responders to ready for another session.
				for _, sh := range pending {
					if !c.isMalicious(sh.ID) {
						requestCommit(sh.ID)
					}
				}
				return nil
			}
			for _, sh := range pending {
				if vErr := verifySharePrepared(c.pub, s.parsed, s.rhos, &s.challenge, sh, c.verifyingPts); vErr != nil {
					c.markMalicious(sh.ID)
					delete(c.cached, sh.ID)
					dropped[sh.ID] = true
					s.aborted = true
					continue
				}
				s.shares[sh.ID] = sh
				// Participant replied honestly; fetch a fresh Round-1 commitment so
				// it can join the next session if this one stalls (or be cached for
				// the next SignContext call if this session completes).
				requestCommit(sh.ID)
			}
			return nil
		}

		processEvent := func(ev roastEvent) ([]byte, error) {
			if ev.busyReleased {
				delete(waitingBusy, ev.id)
				requestCommit(ev.id)
				return nil, nil
			}
			delete(inFlight, ev.id)
			if ev.isCommit {
				if ev.err != nil {
					dropped[ev.id] = true
					return nil, nil
				}
				rc := ev.commit
				if !parseReadyCommitment(&rc) {
					c.markMalicious(ev.id)
					delete(c.cached, ev.id)
					dropped[ev.id] = true
					return nil, nil
				}
				ready = append(ready, rc)
				return nil, nil
			}

			sess := sessions[ev.sid]
			if ev.err != nil {
				dropped[ev.id] = true
				if sess != nil {
					sess.aborted = true
				}
				return nil, nil
			}
			if sess == nil || ev.share.ID != ev.id {
				c.markMalicious(ev.id)
				delete(c.cached, ev.id)
				dropped[ev.id] = true
				if sess != nil {
					sess.aborted = true
				}
				return nil, nil
			}
			sess.unverified = append(sess.unverified, ev.share)
			if !sess.aborted && len(sess.shares)+len(sess.unverified) == t {
				ok, ctxErr := ensurePrepared(sess)
				if ctxErr != nil {
					return nil, ctxErr
				}
				if !ok {
					return nil, flushUnverified(sess)
				}
				allShares := make([]SignatureShare, 0, t)
				for _, sh := range sess.shares {
					allShares = append(allShares, sh)
				}
				allShares = append(allShares, sess.unverified...)
				sig, aErr := aggregatePrepared(c.pub, sess.parsed, sess.rhos, sess.rBytes, &sess.challenge, msgCopy, allShares, c.verifyingPts)
				if aErr == nil {
					return sig, nil
				}
				// Aggregate failed: verify every unverified share via Feldman VSS
				// so culprits are ejected and honest responders rejoin ready.
				sess.aborted = true
				if fErr := flushUnverified(sess); fErr != nil {
					return nil, fErr
				}
				var svErr *ShareVerificationError
				if errors.As(aErr, &svErr) {
					c.markMalicious(svErr.Culprit)
					delete(c.cached, svErr.Culprit)
					dropped[svErr.Culprit] = true
				}
				return nil, nil
			}
			// If another reply is not already queued, verify immediately so an
			// honest responder can begin its next Round-1 commitment (in case a
			// partner stalls) without waiting.
			if len(events) == 0 {
				if fErr := flushUnverified(sess); fErr != nil {
					return nil, fErr
				}
			}
			return nil, nil
		}

		select {
		case <-runCtx.Done():
			return nil, runCtx.Err()
		case ev := <-events:
			if sig, pErr := processEvent(ev); pErr != nil || sig != nil {
				return sig, pErr
			}
			for len(events) > 0 {
				ev2 := <-events
				if sig, pErr := processEvent(ev2); pErr != nil || sig != nil {
					return sig, pErr
				}
			}
			for _, s := range sessions {
				if fErr := flushUnverified(s); fErr != nil {
					return nil, fErr
				}
			}
		}
	}
}
