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

package router

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	pubsub "github.com/libp2p/go-libp2p-pubsub"
	pubsub_pb "github.com/libp2p/go-libp2p-pubsub/pb"
	dto "github.com/prometheus/client_model/go"
)

// fakeMeshEventSub hands out what the test sends on next, and blocks until
// the context ends when there is nothing to hand out.
type fakeMeshEventSub struct {
	next      chan fakeNextResult
	cancelled atomic.Bool
}

type fakeNextResult struct {
	msg *pubsub.Message
	err error
}

func newFakeMeshEventSub() *fakeMeshEventSub {
	return &fakeMeshEventSub{next: make(chan fakeNextResult, 4)}
}

func (f *fakeMeshEventSub) Next(ctx context.Context) (*pubsub.Message, error) {
	select {
	case r := <-f.next:
		return r.msg, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (f *fakeMeshEventSub) Cancel() { f.cancelled.Store(true) }

type fakeOpenResult struct {
	sub meshEventSubscription
	err error
}

func meshEventsFailures(t *testing.T, stage string) float64 {
	t.Helper()
	var m dto.Metric
	if err := meshEventsSubscriptionFailuresTotal.WithLabelValues(stage).Write(&m); err != nil {
		t.Fatalf("read failures counter for stage %q: %v", stage, err)
	}
	return m.GetCounter().GetValue()
}

func receiveWithin[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

// A subscription that cannot be opened, or that ends while the router runs, is
// counted by stage and opened again; each time it comes back the router syncs
// with the control plane for the events gossip did not replay.
func TestMeshEventSubscriptionReopensAfterLoss(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	first := newFakeMeshEventSub()
	second := newFakeMeshEventSub()
	opens := make(chan fakeOpenResult, 3)
	opens <- fakeOpenResult{err: &meshEventsStageError{stage: meshEventsStageSubscribe, err: errors.New("pubsub refused")}}
	opens <- fakeOpenResult{sub: first}
	opens <- fakeOpenResult{sub: second}
	opened := make(chan meshEventSubscription, 3)
	open := func() (meshEventSubscription, error) {
		r := <-opens
		if r.err == nil {
			opened <- r.sub
		}
		return r.sub, r.err
	}
	handled := make(chan *pubsub.Message, 1)
	resynced := make(chan struct{}, 3)
	var subscribed atomic.Bool

	subscribeBefore := meshEventsFailures(t, meshEventsStageSubscribe)
	nextBefore := meshEventsFailures(t, meshEventsStageNext)

	done := make(chan struct{})
	go func() {
		defer close(done)
		runMeshEventSubscription(ctx, open,
			func(m *pubsub.Message) { handled <- m },
			func() { resynced <- struct{}{} },
			&subscribed, time.Millisecond, 4*time.Millisecond)
	}()

	if got := receiveWithin(t, opened, "the first subscription"); got != first {
		t.Fatalf("opened %v, want the first subscription", got)
	}
	receiveWithin(t, resynced, "a sync after the failed open")
	if got := meshEventsFailures(t, meshEventsStageSubscribe) - subscribeBefore; got != 1 {
		t.Errorf("subscribe failures = %v, want 1", got)
	}

	want := &pubsub.Message{Message: &pubsub_pb.Message{Data: []byte("event")}}
	first.next <- fakeNextResult{msg: want}
	if got := receiveWithin(t, handled, "the delivered event"); got != want {
		t.Errorf("handled %v, want the delivered message", got)
	}

	first.next <- fakeNextResult{err: errors.New("subscription cancelled")}
	if got := receiveWithin(t, opened, "the second subscription"); got != second {
		t.Fatalf("opened %v, want the second subscription", got)
	}
	receiveWithin(t, resynced, "a sync after the lost subscription")
	if !first.cancelled.Load() {
		t.Error("the lost subscription was not cancelled")
	}
	if got := meshEventsFailures(t, meshEventsStageNext) - nextBefore; got != 1 {
		t.Errorf("next failures = %v, want 1", got)
	}
	if !subscribed.Load() {
		t.Error("subscribed = false while the second subscription is held, want true")
	}

	cancel()
	receiveWithin(t, done, "the listener to stop")
	if subscribed.Load() {
		t.Error("subscribed = true after shutdown, want false")
	}
	if got := meshEventsFailures(t, meshEventsStageNext) - nextBefore; got != 1 {
		t.Errorf("next failures = %v after shutdown, want 1: a shutdown is not a failure", got)
	}
	select {
	case <-resynced:
		t.Error("synced with the control plane on shutdown")
	default:
	}
}

// Shutting down while the subscription is healthy stops the listener
// without counting a failure or syncing.
func TestMeshEventSubscriptionStopsQuietlyOnShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	sub := newFakeMeshEventSub()
	opened := make(chan struct{}, 1)
	open := func() (meshEventSubscription, error) {
		opened <- struct{}{}
		return sub, nil
	}
	var resyncs atomic.Int32
	var subscribed atomic.Bool
	before := meshEventsFailures(t, meshEventsStageNext)

	done := make(chan struct{})
	go func() {
		defer close(done)
		runMeshEventSubscription(ctx, open, func(*pubsub.Message) {}, func() { resyncs.Add(1) }, &subscribed, time.Millisecond, time.Millisecond)
	}()
	receiveWithin(t, opened, "the subscription")
	cancel()
	receiveWithin(t, done, "the listener to stop")

	if got := meshEventsFailures(t, meshEventsStageNext) - before; got != 0 {
		t.Errorf("next failures = %v, want 0", got)
	}
	if got := resyncs.Load(); got != 0 {
		t.Errorf("synced %d times, want 0", got)
	}
	if !sub.cancelled.Load() {
		t.Error("the subscription was not cancelled on shutdown")
	}
}

func TestMeshEventsStage(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"subscribe", &meshEventsStageError{stage: meshEventsStageSubscribe, err: errors.New("x")}, meshEventsStageSubscribe},
		{"wrapped next", errors.Join(errors.New("outer"), &meshEventsStageError{stage: meshEventsStageNext, err: errors.New("x")}), meshEventsStageNext},
		{"unnamed", errors.New("x"), meshEventsStageNext},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := meshEventsStage(tt.err); got != tt.want {
				t.Errorf("meshEventsStage(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

// A listener whose context has already ended opens nothing and syncs
// nothing: shutdown does not start a spurious subscription.
func TestMeshEventSubscriptionDoesNotOpenAfterShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var opens, resyncs atomic.Int32
	var subscribed atomic.Bool
	open := func() (meshEventSubscription, error) {
		opens.Add(1)
		return newFakeMeshEventSub(), nil
	}

	runMeshEventSubscription(ctx, open, func(*pubsub.Message) {}, func() { resyncs.Add(1) }, &subscribed, time.Millisecond, time.Millisecond)

	if got := opens.Load(); got != 0 {
		t.Errorf("opened %d subscriptions after shutdown, want 0", got)
	}
	if got := resyncs.Load(); got != 0 {
		t.Errorf("synced %d times after shutdown, want 0", got)
	}
}

func TestMeshEventsRetryDelay(t *testing.T) {
	const retryMin, retryMax = time.Second, 30 * time.Second
	for _, tc := range []struct {
		name      string
		delay     time.Duration
		delivered bool
		held      time.Duration
		want      time.Duration
	}{
		{"delivered an event", retryMax, true, time.Millisecond, retryMin},
		{"quiet but held for the maximum wait", retryMax, false, retryMax, retryMin},
		{"quiet and held longer", 8 * time.Second, false, time.Hour, retryMin},
		{"quiet and lost quickly", 8 * time.Second, false, time.Second, 8 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := meshEventsRetryDelay(tc.delay, retryMin, retryMax, tc.delivered, tc.held); got != tc.want {
				t.Errorf("meshEventsRetryDelay(%v, delivered=%v, held=%v) = %v, want %v", tc.delay, tc.delivered, tc.held, got, tc.want)
			}
		})
	}
}
