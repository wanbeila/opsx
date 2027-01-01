// Copyright 2026 The opsx Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package metrics

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/prometheus/prometheus/prompb"
	"google.golang.org/grpc/metadata"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

const backfillMetadataKey = "opsx-backfill"

const (
	// DefaultBackfillRate is the maximum number of samples per second
	// that Backfill sends, so a recovering control plane is not flooded
	// by agents replaying their outage backlog (D-17).
	DefaultBackfillRate = 1000

	// backfillDownsampleAfter is the age beyond which buffered samples
	// are reduced to one point per minute before replay (D-17).
	backfillDownsampleAfter = 2 * time.Hour

	// pushTimeout bounds one live or backfill PushMetrics RPC so a
	// stalled session cannot block the process-level collect loop.
	pushTimeout = 10 * time.Second
)

// errNoSession is returned when a batch is collected while no control
// plane session is attached. The caller writes the batch to the WAL.
var errNoSession = errors.New("metrics: no control-plane session")

// testBackfillAfterSeal, when set, runs after the WAL is sealed and
// before the sealed segment list is read. Tests use it to write a new
// segment in the seal-to-scan window.
var testBackfillAfterSeal func()

// Pusher collects host metrics every interval and pushes them to the
// control plane over a PushMetrics stream. A batch whose push fails is
// buffered in the WAL instead of being retried in place; the next
// successful push starts a rate-limited backfill of the backlog.
// Real-time traffic always takes priority: backfill runs in its own
// goroutine on a separate stream.
type Pusher struct {
	client    agentv1.ControlServiceClient
	collector Collector
	wal       *WAL
	interval  time.Duration
	log       *slog.Logger

	// BackfillRate caps Backfill at this many samples per second.
	// Zero uses DefaultBackfillRate.
	BackfillRate int

	// Forward, when set, supplies the role and the relay byte counter
	// appended to each host batch. Target stays "agent".
	Forward func() (role string, n int64)

	mu          sync.Mutex
	backfilling bool
	sendCtx     context.Context
	attachID    uint64
}

// NewPusher creates a Pusher. interval <= 0 falls back to
// DefaultInterval; a nil logger falls back to slog.Default().
func NewPusher(client agentv1.ControlServiceClient, collector Collector, wal *WAL, interval time.Duration, logger *slog.Logger) *Pusher {
	if interval <= 0 {
		interval = DefaultInterval
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Pusher{
		client:    client,
		collector: collector,
		wal:       wal,
		interval:  interval,
		log:       logger,
	}
}

// Attach binds a session sender. The returned detach only clears this
// attachment: a later Attach keeps the newer session even if an older
// detach runs afterwards. Live pushes use ctx for cancellation and
// pushTimeout for each RPC.
func (p *Pusher) Attach(ctx context.Context, client agentv1.ControlServiceClient) (detach func()) {
	p.mu.Lock()
	p.attachID++
	id := p.attachID
	p.client = client
	p.sendCtx = ctx
	p.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.attachID == id {
				p.client = nil
				p.sendCtx = nil
			}
		})
	}
}

// session returns the currently attached client and its send context.
func (p *Pusher) session() (agentv1.ControlServiceClient, context.Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.client, p.sendCtx
}

// Run collects and pushes one batch every interval until ctx is
// cancelled, then returns nil. Collection and push failures are logged
// and do not stop the loop; failed pushes are buffered in the WAL.
func (p *Pusher) Run(ctx context.Context) error {
	tick := time.NewTicker(p.interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			p.round(ctx)
		}
	}
}

// round runs one collect-push cycle. A push failure buffers the batch
// in the WAL (also on shutdown, so no in-flight batch is lost); a
// successful push with a non-empty WAL starts a backfill goroutine.
func (p *Pusher) round(ctx context.Context) {
	batch, err := p.collector.Collect(ctx)
	if err != nil {
		if ctx.Err() == nil {
			p.log.Warn("metrics: collect failed", "err", err)
		}
		return
	}
	if batch != nil && p.Forward != nil {
		role, n := p.Forward()
		AppendForwardSample(batch, role, n)
	}
	if batch == nil || len(batch.Samples) == 0 {
		return
	}
	if err := p.PushTarget(ctx, *batch, "agent"); err != nil {
		if ctx.Err() == nil {
			p.log.Warn("metrics: push failed, batch buffered in WAL", "err", err)
		}
		return
	}
}

// AppendForwardSample adds relay_forward_bytes when role is relay.
func AppendForwardSample(b *Batch, role string, n int64) {
	if role != "relay" || b == nil {
		return
	}
	b.Samples = append(b.Samples, Sample{
		Name: "relay_forward_bytes", Value: float64(n), Timestamp: time.Now(),
	})
}

// PushTarget sends one batch on a PushMetrics stream tagged with target
// for the control plane's per-target series limit. A failed send is
// written to the WAL. A successful send with a non-empty WAL starts a
// backfill. Host collection uses the target "agent".
func (p *Pusher) PushTarget(ctx context.Context, b Batch, target string) error {
	if err := p.push(ctx, b, target); err != nil {
		b.Target = target
		if werr := p.wal.Write(b); werr != nil {
			p.log.Error("metrics: WAL write failed, batch dropped",
				"time", time.Now().UTC(), "reason", werr, "count", len(b.Samples), "target", target)
		}
		return err
	}
	if p.wal.TotalBytes() > 0 {
		p.startBackfill(ctx)
	}
	return nil
}

// push opens a fresh PushMetrics stream, sends one batch and waits for
// the server's Ack, which implies the batch was fully processed.
func (p *Pusher) push(ctx context.Context, b Batch, target string) error {
	client, sendCtx := p.session()
	if client == nil {
		return errNoSession
	}
	if sendCtx != nil {
		ctx = sendCtx
	}
	ctx, cancel := context.WithTimeout(ctx, pushTimeout)
	defer cancel()
	stream, err := client.PushMetrics(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	msg := &agentv1.MetricsBatch{Timeseries: toWireSeries(ToTimeSeries(b)), Target: target}
	p.attachBacklog(msg)
	if err := stream.Send(msg); err != nil {
		_ = stream.CloseSend()
		return fmt.Errorf("send: %w", err)
	}
	if _, err := stream.CloseAndRecv(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	return nil
}

// startBackfill launches Backfill in the background. Backfill itself
// ignores the call while another backfill is already running.
func (p *Pusher) startBackfill(ctx context.Context) {
	if _, sendCtx := p.session(); sendCtx != nil {
		ctx = sendCtx
	}
	go func() {
		if err := p.Backfill(ctx); err != nil && ctx.Err() == nil {
			p.log.Warn("metrics: backfill failed", "err", err)
		}
	}()
}

// Backfill replays the WAL backlog over a new PushMetrics stream,
// rate-limited to BackfillRate samples per second, and drains the
// replayed segments once the server has acknowledged them. Samples
// older than two hours are downsampled to one point per minute by the
// reader. It is a no-op while another backfill is running, so the
// reconnect path and Run's automatic trigger never replay twice.
func (p *Pusher) Backfill(ctx context.Context) error {
	p.mu.Lock()
	if p.backfilling {
		p.mu.Unlock()
		return nil
	}
	p.backfilling = true
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.backfilling = false
		p.mu.Unlock()
	}()

	// Seal the backlog before scanning: batches buffered after the
	// seal land in a fresh segment that Drain will not delete, and
	// the sealed files can be removed even while the WAL stays open
	// for writing (Windows forbids deleting open files).
	sealed, err := p.wal.seal()
	if err != nil {
		return fmt.Errorf("seal WAL: %w", err)
	}
	// Pin only for this replay. A lost ACK, read error, or failed Drain
	// must not leave the WAL sealed, or age and size eviction stall.
	defer p.wal.unseal()
	if testBackfillAfterSeal != nil {
		testBackfillAfterSeal()
	}
	reader, err := newWALReaderSealed(p.wal.dir, sealed)
	if err != nil {
		return fmt.Errorf("scan WAL: %w", err)
	}
	batches, err := reader.ReadAll(ctx, time.Now(), backfillDownsampleAfter)
	if err != nil {
		return fmt.Errorf("read WAL: %w", err)
	}
	if len(batches) > 0 {
		if err := p.replay(ctx, batches); err != nil {
			return err
		}
	}
	if err := reader.Drain(ctx); err != nil {
		return fmt.Errorf("drain WAL: %w", err)
	}
	p.wal.syncAfterDrain()
	return nil
}

// replay sends the decoded batches on one stream, chunked so that no
// more than BackfillRate samples are sent per second. Each chunk
// carries the current backlog description for the control plane's
// backfill scheduling.
func (p *Pusher) replay(ctx context.Context, batches []Batch) error {
	client, sendCtx := p.session()
	if client == nil {
		return errNoSession
	}
	if sendCtx != nil {
		ctx = sendCtx
	}
	ctx = metadata.AppendToOutgoingContext(ctx, backfillMetadataKey, "1")
	stream, err := client.PushMetrics(ctx)
	if err != nil {
		return fmt.Errorf("open backfill stream: %w", err)
	}
	rate := p.BackfillRate
	if rate <= 0 {
		rate = DefaultBackfillRate
	}
	lim := &sampleLimiter{rate: rate}
	for _, b := range batches {
		series := toWireSeries(ToTimeSeries(b))
		// ToTimeSeries emits exactly one sample per series, so the
		// series count equals the sample count.
		for len(series) > 0 {
			n := min(len(series), rate)
			if err := lim.acquire(ctx, n); err != nil {
				_ = stream.CloseSend()
				return err
			}
			msg := &agentv1.MetricsBatch{Timeseries: series[:n], Target: b.Target}
			p.attachBacklog(msg)
			if err := stream.Send(msg); err != nil {
				_ = stream.CloseSend()
				return fmt.Errorf("backfill send: %w", err)
			}
			series = series[n:]
		}
	}
	if _, err := stream.CloseAndRecv(); err != nil {
		return fmt.Errorf("backfill close: %w", err)
	}
	return nil
}

// attachBacklog describes the current WAL backlog on an outgoing batch
// so the control plane can schedule backfill (wal_bytes / wal_oldest_ts).
func (p *Pusher) attachBacklog(msg *agentv1.MetricsBatch) {
	msg.WalBytes = p.wal.TotalBytes()
	if oldest := p.wal.OldestTimestamp(); !oldest.IsZero() {
		msg.WalOldestTs = oldest.UnixMilli()
	}
}

// toWireSeries converts the remote_write representation to the
// ControlService wire messages; labels and samples map one-to-one and
// timestamps stay Unix milliseconds.
func toWireSeries(series []*prompb.TimeSeries) []*agentv1.TimeSeries {
	out := make([]*agentv1.TimeSeries, 0, len(series))
	for _, ts := range series {
		ws := &agentv1.TimeSeries{
			Labels:  make([]*agentv1.Label, 0, len(ts.Labels)),
			Samples: make([]*agentv1.Sample, 0, len(ts.Samples)),
		}
		for _, l := range ts.Labels {
			ws.Labels = append(ws.Labels, &agentv1.Label{Name: l.Name, Value: l.Value})
		}
		for _, s := range ts.Samples {
			ws.Samples = append(ws.Samples, &agentv1.Sample{Value: s.Value, Timestamp: s.Timestamp})
		}
		out = append(out, ws)
	}
	return out
}

// sampleLimiter enforces a fixed-window rate limit of rate samples per
// second for backfill traffic. Callers chunk their sends to at most
// rate samples, so acquire waits at most one window.
type sampleLimiter struct {
	rate        int
	windowStart time.Time
	used        int
}

func (l *sampleLimiter) acquire(ctx context.Context, n int) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now()
		if now.Sub(l.windowStart) >= time.Second {
			l.windowStart = now
			l.used = 0
		}
		if l.used+n <= l.rate {
			l.used += n
			return nil
		}
		timer := time.NewTimer(time.Second - now.Sub(l.windowStart))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
