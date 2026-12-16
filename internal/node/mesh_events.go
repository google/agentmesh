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
	"time"

	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// The step at which the subscription to the mesh events topic failed.
const (
	meshEventsStageJoin      = "join"
	meshEventsStageSubscribe = "subscribe"
	meshEventsStageNext      = "next"
)

// How long the node waits before it opens the subscription again: the wait
// doubles on every failure up to the maximum, and starts over once a
// subscription has delivered an event.
const (
	meshEventsRetryMin = time.Second
	meshEventsRetryMax = 30 * time.Second
)

var (
	meshEventsSubscribed = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "agentmesh_node_mesh_events_subscribed",
		Help: "1 while the node holds its subscription to the control plane's mesh events (bans, key rotations, policy updates), 0 while it is opening one again",
	})

	meshEventsSubscriptionFailuresTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "agentmesh_node_mesh_events_subscription_failures_total",
			Help: "Times the subscription to the control plane's mesh events could not be opened or ended while the node was running, by stage (join, subscribe, next); each is retried",
		},
		[]string{"stage"},
	)
)

func init() {
	for _, stage := range []string{meshEventsStageJoin, meshEventsStageSubscribe, meshEventsStageNext} {
		meshEventsSubscriptionFailuresTotal.WithLabelValues(stage)
	}
}

// meshEventSubscription is the part of a *pubsub.Subscription the listener
// uses.
type meshEventSubscription interface {
	Next(ctx context.Context) (*pubsub.Message, error)
	Cancel()
}

// meshEventsStageError names the step an attempt to open the subscription
// failed at.
type meshEventsStageError struct {
	stage string
	err   error
}

func (e *meshEventsStageError) Error() string { return e.stage + ": " + e.err.Error() }
func (e *meshEventsStageError) Unwrap() error { return e.err }

// meshEventsStage returns the stage err failed at, "next" when it names none.
func meshEventsStage(err error) string {
	var se *meshEventsStageError
	if errors.As(err, &se) {
		return se.stage
	}
	return meshEventsStageNext
}

// runMeshEventSubscription holds a subscription to the mesh events topic
// until ctx ends. A subscription that cannot be opened, or that ends while
// ctx is live, is logged, counted and opened again after a backoff, so the
// node never stops hearing bans, key rotations and policy updates without a
// trace. Events published while it was down are not replayed by gossip, so
// resynced is called once a subscription is back after a failure.
func runMeshEventSubscription(ctx context.Context, open func() (meshEventSubscription, error), handle func(*pubsub.Message), resynced func(), retryMin, retryMax time.Duration) {
	delay := retryMin
	failed := false
	for {
		sub, err := open()
		if err == nil {
			meshEventsSubscribed.Set(1)
			if failed {
				logger.Infow("[Mesh Event] subscription to mesh events restored, syncing with the control plane for what was missed")
				resynced()
			}
			var delivered bool
			delivered, err = consumeMeshEvents(ctx, sub, handle)
			sub.Cancel()
			meshEventsSubscribed.Set(0)
			if delivered {
				delay = retryMin
			}
		}
		if ctx.Err() != nil {
			return
		}
		failed = true
		stage := meshEventsStage(err)
		meshEventsSubscriptionFailuresTotal.WithLabelValues(stage).Inc()
		logger.Errorw("[Mesh Event] subscription to mesh events lost; bans, key rotations and policy updates reach this node only at the next control plane sync until it is back",
			"stage", stage, "error", err, "retry_in", delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = min(delay*2, retryMax)
	}
}

// consumeMeshEvents hands every message on sub to handle until Next fails,
// and reports whether any message arrived.
func consumeMeshEvents(ctx context.Context, sub meshEventSubscription, handle func(*pubsub.Message)) (bool, error) {
	delivered := false
	for {
		msg, err := sub.Next(ctx)
		if err != nil {
			return delivered, &meshEventsStageError{stage: meshEventsStageNext, err: err}
		}
		delivered = true
		handle(msg)
	}
}
