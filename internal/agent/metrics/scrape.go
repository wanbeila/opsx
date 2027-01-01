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
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

const scrapeTimeout = 5 * time.Second

const scrapeUpMetric = "opsx_scrape_up"

// Scraper pulls Prometheus text from the control plane's loopback targets
// and pushes each success through the same WAL-backed Pusher as host metrics.
type Scraper struct {
	nodeID string
	pusher *Pusher
	log    *slog.Logger
	client *http.Client

	mu      sync.Mutex
	targets []*agentv1.ScrapeTarget
}

// NewScraper builds a scraper. A nil pusher skips the push (tests). A nil
// logger falls back to slog.Default().
func NewScraper(nodeID string, pusher *Pusher, logger *slog.Logger) *Scraper {
	if logger == nil {
		logger = slog.Default()
	}
	return &Scraper{
		nodeID: nodeID,
		pusher: pusher,
		log:    logger,
		client: &http.Client{
			Timeout: scrapeTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return fmt.Errorf("scrape: redirects are not followed")
			},
		},
	}
}

// Replace swaps the whole target set. interval_seconds below 5 is stored
// as 15. Removed targets are no longer scraped.
func (s *Scraper) Replace(targets []*agentv1.ScrapeTarget) {
	next := make([]*agentv1.ScrapeTarget, 0, len(targets))
	for _, t := range targets {
		if t == nil {
			continue
		}
		cp := &agentv1.ScrapeTarget{
			Id: t.GetId(), Url: t.GetUrl(), Job: t.GetJob(),
			Instance: t.GetInstance(), Version: t.GetVersion(),
			IntervalSeconds: t.GetIntervalSeconds(),
		}
		if cp.IntervalSeconds < 5 {
			cp.IntervalSeconds = 15
		}
		next = append(next, cp)
	}
	s.mu.Lock()
	s.targets = next
	s.mu.Unlock()
}

func (s *Scraper) current() []*agentv1.ScrapeTarget {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*agentv1.ScrapeTarget, len(s.targets))
	copy(out, s.targets)
	return out
}

// ScrapeCurrent scrapes every current target once. A target that fails is
// logged and still reports opsx_scrape_up=0; host metrics are not involved.
func (s *Scraper) ScrapeCurrent(ctx context.Context) error {
	for _, t := range s.current() {
		s.scrapeTarget(ctx, t)
	}
	return nil
}

// scrapeTarget fetches one target and always pushes a reserved scrape
// result. Failures keep the original target labels and loopback checks.
func (s *Scraper) scrapeTarget(ctx context.Context, t *agentv1.ScrapeTarget) {
	at := time.Now()
	batch, err := s.ScrapeOnce(ctx, t)
	ok := err == nil
	if err != nil && ctx.Err() == nil {
		s.log.Warn("metrics: scrape failed", "target", t.GetId(), "url", t.GetUrl(), "err", err)
	}
	if !ok {
		batch = Batch{NodeID: s.nodeID}
	}
	if batch.NodeID == "" {
		batch.NodeID = s.nodeID
	}
	batch.Samples = append(batch.Samples, scrapeOutcome(t, at, ok))
	s.pushBatch(ctx, batch, t.GetId())
}

// scrapeOutcome builds the reserved opsx_scrape_up sample for one target.
// Success is 1; timeout, non-success status and parse failure are 0.
func scrapeOutcome(t *agentv1.ScrapeTarget, at time.Time, ok bool) Sample {
	value := 0.0
	if ok {
		value = 1
	}
	labels := map[string]string{
		"job": t.GetJob(), "instance": t.GetInstance(),
		"version": t.GetVersion(), "target": t.GetId(),
	}
	if dep, found := deploymentFromTargetID(t.GetId()); found {
		labels["deployment"] = dep
	}
	return Sample{Name: scrapeUpMetric, Labels: labels, Timestamp: at, Value: value}
}

// pushBatch sends one scrape result through the shared pusher. Session
// disconnects no longer cancel this loop; a failed or offline send is
// written to the WAL by PushTarget.
func (s *Scraper) pushBatch(ctx context.Context, batch Batch, target string) {
	if s.pusher == nil || len(batch.Samples) == 0 {
		return
	}
	pushCtx, cancel := context.WithTimeout(ctx, scrapeTimeout)
	defer cancel()
	if err := s.pusher.PushTarget(pushCtx, batch, target); err != nil && ctx.Err() == nil {
		s.log.Warn("metrics: scrape push failed", "target", target, "err", err)
	}
}

// Run scrapes each target on its own interval until ctx is cancelled.
func (s *Scraper) Run(ctx context.Context) error {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	next := map[string]time.Time{}
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-tick.C:
			current := s.current()
			seen := make(map[string]bool, len(current))
			for _, t := range current {
				seen[t.GetId()] = true
				due, ok := next[t.GetId()]
				if ok && now.Before(due) {
					continue
				}
				next[t.GetId()] = now.Add(time.Duration(t.GetIntervalSeconds()) * time.Second)
				s.scrapeTarget(ctx, t)
			}
			for id := range next {
				if !seen[id] {
					delete(next, id)
				}
			}
		}
	}
}

// ScrapeOnce fetches one loopback target and returns a Batch. The sample
// labels are job, instance, version and target. node_id is applied later
// by ToTimeSeries from Batch.NodeID.
func (s *Scraper) ScrapeOnce(ctx context.Context, t *agentv1.ScrapeTarget) (Batch, error) {
	u, err := loopbackScrapeURL(t.GetUrl())
	if err != nil {
		return Batch{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Batch{}, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return Batch{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return Batch{}, fmt.Errorf("scrape: status %d", resp.StatusCode)
	}
	parser := expfmt.NewTextParser(model.LegacyValidation)
	fams, err := parser.TextToMetricFamilies(resp.Body)
	if err != nil {
		return Batch{}, fmt.Errorf("scrape: parse: %w", err)
	}
	batch := Batch{NodeID: s.nodeID}
	for name, fam := range fams {
		if name == scrapeUpMetric {
			continue
		}
		for _, m := range fam.GetMetric() {
			value, ok := scrapeValue(m)
			if !ok {
				continue
			}
			labels := map[string]string{
				"job": t.GetJob(), "instance": t.GetInstance(),
				"version": t.GetVersion(), "target": t.GetId(),
			}
			if dep, ok := deploymentFromTargetID(t.GetId()); ok {
				labels["deployment"] = dep
			}
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "" || lp.GetName() == "node_id" {
					continue
				}
				if _, reserved := labels[lp.GetName()]; reserved {
					continue
				}
				labels[lp.GetName()] = lp.GetValue()
			}
			batch.Samples = append(batch.Samples, Sample{
				Name: name, Labels: labels, Timestamp: time.Now(), Value: value,
			})
		}
	}
	return batch, nil
}

// deploymentFromTargetID reads the deployment id from a target id of the
// form deployment/node/index. Other ids stay unlabeled.
func deploymentFromTargetID(id string) (string, bool) {
	dep, rest, ok := strings.Cut(id, "/")
	if !ok || dep == "" || !strings.Contains(rest, "/") {
		return "", false
	}
	return dep, true
}

func scrapeValue(m *dto.Metric) (float64, bool) {
	switch {
	case m.GetGauge() != nil:
		return m.GetGauge().GetValue(), true
	case m.GetCounter() != nil:
		return m.GetCounter().GetValue(), true
	case m.GetUntyped() != nil:
		return m.GetUntyped().GetValue(), true
	default:
		return 0, false
	}
}

func loopbackScrapeURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("scrape: url: %w", err)
	}
	if u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
		return nil, fmt.Errorf("scrape: only http://127.0.0.1 and http://localhost are allowed")
	}
	return u, nil
}
