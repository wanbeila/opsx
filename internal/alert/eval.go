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

// Package alert evaluates builtin rules against the store and the TSDB.
package alert

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/promql"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/license"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/tsdb"
)

// AlertSender is called when an alert should be delivered.
type AlertSender interface {
	Notify(ctx context.Context, alert store.Alert) error
}

// Evaluator runs one pass of the builtin rules.
type Evaluator struct {
	store    *store.Store
	db       *tsdb.DB
	notifier AlertSender
	log      *slog.Logger

	mu      sync.Mutex
	pending map[string]time.Time
	scrapes map[string]scrapeState
}

// scrapeState is the latest live scrape observation for one node target.
type scrapeState struct {
	nodeID    string
	target    string
	at        time.Time
	ok        bool
	failSince time.Time
}

const scrapeStaleAfter = 45 * time.Second

// NewEvaluator builds an evaluator. A nil logger uses slog.Default.
// A nil notifier records alerts without sending.
func NewEvaluator(st *store.Store, db *tsdb.DB, notifier AlertSender, logger *slog.Logger) *Evaluator {
	if logger == nil {
		logger = slog.Default()
	}
	return &Evaluator{store: st, db: db, notifier: notifier, log: logger, pending: map[string]time.Time{}, scrapes: map[string]scrapeState{}}
}

// BuiltinRules are the spec 07 section 4.1 rules. backup_failed and
// license_expiry are seeded disabled. license_expiry is turned on by
// RunOnce once a license file is stored.
func BuiltinRules() []store.Rule {
	return []store.Rule{
		{ID: "agent_offline", Name: "agent 离线", Kind: "offline", Enabled: true, Builtin: true},
		{ID: "disk_usage", Name: "磁盘使用率", Kind: "promql", Expr: `max by (node_id, mountpoint) (100 * disk_used_bytes / disk_total_bytes) > 85`, Enabled: true, Builtin: true},
		{ID: "service_unhealthy", Name: "服务不健康", Kind: "unhealthy", Expr: "up == 0", For: 60 * time.Second, Enabled: true, Builtin: true},
		{ID: "service_restarts", Name: "服务反复重启", Kind: "promql", Expr: "changes(process_start_time_seconds[10m]) > 3", Enabled: true, Builtin: true},
		{ID: "backup_failed", Name: "备份失败", Kind: "backup", Enabled: false, Builtin: true},
		{ID: "cert_expiry", Name: "证书即将过期", Kind: "cert", Threshold: "30d", Enabled: true, Builtin: true},
		{ID: "license_expiry", Name: "产品授权即将过期", Kind: "license", Enabled: false, Builtin: true},
		{ID: "clock_skew", Name: "时间偏差", Kind: "clock", Threshold: "2s", Enabled: true, Builtin: true},
		{ID: "policy_denial", Name: "agent 拒绝了越权请求", Kind: "policy", Enabled: true, Builtin: true},
		{ID: "series_dropped", Name: "指标序列超限", Kind: "series", Enabled: true, Builtin: true},
		{ID: "scrape_failed", Name: "指标抓取失败", Kind: "scrape", For: 60 * time.Second, Enabled: true, Builtin: true},
	}
}

// retryNotifier is implemented by Dispatcher so each evaluation can
// send channel receipts whose retry time has arrived.
type retryNotifier interface {
	RetryDue(ctx context.Context, now time.Time) error
}

// RunOnce evaluates enabled rules at now. A rule whose PromQL does not
// parse is logged and skipped. The pass still returns nil.
func (e *Evaluator) RunOnce(ctx context.Context, now time.Time) error {
	ctx = withNotifyNow(ctx, now)
	if err := e.store.SeedBuiltinRules(ctx, BuiltinRules()); err != nil {
		return err
	}
	if err := e.evaluateLicense(ctx, now); err != nil {
		return err
	}
	rules, err := e.store.ListAlertRules(ctx)
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if !rule.Enabled || rule.Kind == "series" || rule.Kind == "backup" || rule.Kind == "license" {
			continue
		}
		if err := e.evalRule(ctx, rule, now); err != nil {
			e.log.Warn("alert: rule skipped", "rule", rule.ID, "err", err)
		}
	}
	if r, ok := e.notifier.(retryNotifier); ok {
		if err := r.RetryDue(ctx, now); err != nil {
			e.log.Warn("alert: retry due", "err", err)
		}
	}
	return nil
}

// evaluateLicense raises or resolves the license reminder when a license
// file is stored. The builtin rule stays disabled until then, matching
// the seed. The generic loop still skips kind license so this is the
// only place that writes that alert.
func (e *Evaluator) evaluateLicense(ctx context.Context, now time.Time) error {
	var n int
	if err := e.store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM licenses`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	if err := e.store.SetAlertRuleEnabled(ctx, "license_expiry", true); err != nil {
		return err
	}
	return license.Evaluate(ctx, &license.ControlPlane{Store: e.store}, now)
}

// NoteSeriesDrop opens one firing alert per node and target. Repeating
// the same pair does not create another row.
// ObserveScrape records one live scrape result. Replay, stale and failed
// writes never call this; RunOnce decides fire, hold and recovery.
func (e *Evaluator) ObserveScrape(nodeID, target string, at time.Time, ok bool) {
	if nodeID == "" || target == "" || at.IsZero() {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.scrapes == nil {
		e.scrapes = map[string]scrapeState{}
	}
	key := scrapeKey(nodeID, target)
	prev := e.scrapes[key]
	next := scrapeState{nodeID: nodeID, target: target, at: at, ok: ok}
	if ok {
		e.scrapes[key] = next
		return
	}
	if prev.failSince.IsZero() || prev.at.IsZero() || at.Sub(prev.at) > scrapeStaleAfter {
		next.failSince = at
	} else {
		next.failSince = prev.failSince
	}
	e.scrapes[key] = next
}

func scrapeKey(nodeID, target string) string {
	return nodeID + "\x00" + target
}

func (e *Evaluator) NoteSeriesDrop(nodeID, target string, dropped int) {
	if dropped <= 0 {
		return
	}
	labels := map[string]string{"node_id": nodeID, "target": target}
	fp := fingerprint("series_dropped", labels)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	e.fire(ctx, "series_dropped", fp, labels, map[string]string{"dropped": strconv.Itoa(dropped)}, time.Now())
}

func (e *Evaluator) evalRule(ctx context.Context, rule store.Rule, now time.Time) error {
	switch rule.Kind {
	case "offline":
		return e.evalOffline(ctx, rule, now)
	case "clock":
		return e.evalClock(ctx, rule, now)
	case "cert":
		return e.evalCert(ctx, rule, now)
	case "policy":
		return e.evalPolicy(ctx, rule, now)
	case "promql":
		return e.evalPromQL(ctx, rule, now, rule.For)
	case "unhealthy":
		return e.evalUnhealthy(ctx, rule, now)
	case "scrape":
		return e.evalScrape(ctx, rule, now)
	default:
		return nil
	}
}

// evalScrape fires scrape_failed after a continuous fresh failure window.
// Unknown or stale observations neither start a new alert nor recover an
// existing one. Offline nodes keep scrape_failed unchanged so disconnects
// cannot fabricate failure or recovery.
func (e *Evaluator) evalScrape(ctx context.Context, rule store.Rule, now time.Time) error {
	nodes, err := e.store.ListNodes(ctx)
	if err != nil {
		return err
	}
	offline := map[string]bool{}
	for _, n := range nodes {
		if n.Status == store.StatusOffline {
			offline[n.ID] = true
		}
	}

	hold := rule.For
	if hold <= 0 {
		hold = 60 * time.Second
	}

	e.mu.Lock()
	snapshot := make([]scrapeState, 0, len(e.scrapes))
	for key, obs := range e.scrapes {
		if !obs.ok && !obs.at.IsZero() && now.Sub(obs.at) > scrapeStaleAfter {
			obs.failSince = time.Time{}
			e.scrapes[key] = obs
		}
		snapshot = append(snapshot, obs)
	}
	e.mu.Unlock()

	active := map[string]map[string]string{}
	recoverable := map[string]struct{}{}
	for _, obs := range snapshot {
		if offline[obs.nodeID] {
			continue
		}
		if obs.at.IsZero() || now.Sub(obs.at) > scrapeStaleAfter {
			continue
		}
		labels := map[string]string{"node_id": obs.nodeID, "target": obs.target}
		fp := fingerprint(rule.ID, labels)
		if obs.ok {
			recoverable[fp] = struct{}{}
			continue
		}
		failSince := obs.failSince
		if failSince.IsZero() {
			continue
		}
		if !now.Before(failSince.Add(hold)) {
			active[fp] = labels
		}
	}
	for fp, lbls := range active {
		e.fire(ctx, rule.ID, fp, lbls, nil, now)
	}
	for _, state := range []string{store.AlertFiring, store.AlertSuppressed} {
		rows, err := e.store.ListAlertsByRule(ctx, rule.ID, state)
		if err != nil {
			return err
		}
		for _, alert := range rows {
			if _, ok := recoverable[alert.Fingerprint]; !ok {
				continue
			}
			if _, still := active[alert.Fingerprint]; still {
				continue
			}
			prev := alert.State
			notified := !alert.NotifiedAt.IsZero()
			alert.State = store.AlertResolved
			alert.EndsAt = now
			if err := e.store.PutAlert(ctx, alert); err != nil {
				return err
			}
			if e.notifier == nil || prev != store.AlertFiring || !notified {
				continue
			}
			var lbls map[string]string
			_ = json.Unmarshal([]byte(alert.Labels), &lbls)
			sup, supErr := e.isSuppressed(ctx, lbls, now)
			if supErr != nil || sup {
				continue
			}
			e.notifyResolved(ctx, alert, now)
		}
	}
	return nil
}

func (e *Evaluator) evalOffline(ctx context.Context, rule store.Rule, now time.Time) error {
	nodes, err := e.store.ListNodes(ctx)
	if err != nil {
		return err
	}
	active := map[string]map[string]string{}
	for _, n := range nodes {
		if n.Status != store.StatusOffline {
			continue
		}
		labels := map[string]string{"node_id": n.ID}
		active[fingerprint(rule.ID, labels)] = labels
	}
	return e.sync(ctx, rule.ID, active, now)
}

func (e *Evaluator) evalClock(ctx context.Context, rule store.Rule, now time.Time) error {
	nodes, err := e.store.ListNodes(ctx)
	if err != nil {
		return err
	}
	active := map[string]map[string]string{}
	for _, n := range nodes {
		skew := n.ClockSkew
		if skew < 0 {
			skew = -skew
		}
		if skew <= 2*time.Second {
			continue
		}
		labels := map[string]string{"node_id": n.ID}
		active[fingerprint(rule.ID, labels)] = labels
	}
	return e.sync(ctx, rule.ID, active, now)
}

func (e *Evaluator) evalCert(ctx context.Context, rule store.Rule, now time.Time) error {
	nodes, err := e.store.ListNodes(ctx)
	if err != nil {
		return err
	}
	active := map[string]map[string]string{}
	for _, n := range nodes {
		if n.CertNotAfter.IsZero() || n.CertNotAfter.UnixMilli() == 0 {
			continue
		}
		if n.CertNotAfter.After(now.Add(30 * 24 * time.Hour)) {
			continue
		}
		labels := map[string]string{"node_id": n.ID}
		active[fingerprint(rule.ID, labels)] = labels
	}
	return e.sync(ctx, rule.ID, active, now)
}

func (e *Evaluator) evalUnhealthy(ctx context.Context, rule store.Rule, now time.Time) error {
	failed, err := e.failedLabels(ctx, rule)
	if err != nil {
		return err
	}
	active, seen, ok, err := e.promMatches(ctx, rule, now, rule.For)
	if err != nil {
		return err
	}
	if !ok {
		active = map[string]map[string]string{}
		seen = map[string]struct{}{}
	}
	for fp, lbls := range failed {
		active[fp] = lbls
		seen[fp] = struct{}{}
	}
	if rule.For > 0 {
		e.prunePending(rule.ID, seen)
	}
	return e.sync(ctx, rule.ID, active, now)
}

func (e *Evaluator) failedLabels(ctx context.Context, rule store.Rule) (map[string]map[string]string, error) {
	nodes, err := e.store.ListDeploymentNodesByStatus(ctx, store.DeploymentNodeStatusFailed)
	if err != nil {
		return nil, err
	}
	active := map[string]map[string]string{}
	for _, n := range nodes {
		labels := map[string]string{"deployment": n.DeploymentID, "node_id": n.NodeID}
		active[fingerprint(rule.ID, labels)] = labels
	}
	return active, nil
}

func (e *Evaluator) evalPolicy(ctx context.Context, rule store.Rule, now time.Time) error {
	cursor, err := e.store.AlertCursor(ctx, rule.ID)
	if err != nil {
		return err
	}
	entries, err := audit.ListAction(ctx, e.store, "policy.denial", time.UnixMilli(cursor))
	if err != nil {
		return err
	}
	var maxTS int64
	for _, entry := range entries {
		nodeID := strings.TrimPrefix(entry.Actor, "node:")
		labels := map[string]string{"node_id": nodeID, "audit_id": strconv.FormatInt(entry.ID, 10)}
		e.fire(ctx, rule.ID, fingerprint(rule.ID, labels), labels, nil, now)
		if ts := entry.Timestamp.UnixMilli(); ts > maxTS {
			maxTS = ts
		}
	}
	if maxTS > cursor {
		return e.store.SetAlertCursor(ctx, rule.ID, maxTS)
	}
	return nil
}

func (e *Evaluator) evalPromQL(ctx context.Context, rule store.Rule, now time.Time, hold time.Duration) error {
	active, seen, ok, err := e.promMatches(ctx, rule, now, hold)
	if err != nil || !ok {
		return err
	}
	if hold > 0 {
		e.prunePending(rule.ID, seen)
	}
	return e.sync(ctx, rule.ID, active, now)
}

func (e *Evaluator) promMatches(ctx context.Context, rule store.Rule, now time.Time, hold time.Duration) (map[string]map[string]string, map[string]struct{}, bool, error) {
	active := map[string]map[string]string{}
	seen := map[string]struct{}{}
	if e.db == nil || rule.Expr == "" {
		return active, seen, false, nil
	}
	val, err := e.db.InstantQuery(ctx, rule.Expr, now)
	if err != nil {
		return nil, nil, false, err
	}
	vec, ok := val.(promql.Vector)
	if !ok {
		return active, seen, false, nil
	}
	for _, sample := range vec {
		lbls := map[string]string{}
		sample.Metric.Range(func(l labels.Label) {
			if l.Name != "__name__" {
				lbls[l.Name] = l.Value
			}
		})
		fp := fingerprint(rule.ID, lbls)
		seen[fp] = struct{}{}
		if hold > 0 && !e.held(rule.ID, fp, now, hold) {
			continue
		}
		active[fp] = lbls
	}
	return active, seen, true, nil
}

func (e *Evaluator) prunePending(ruleID string, seen map[string]struct{}) {
	e.mu.Lock()
	defer e.mu.Unlock()
	prefix := ruleID + "|"
	for key := range e.pending {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		if _, ok := seen[strings.TrimPrefix(key, prefix)]; !ok {
			delete(e.pending, key)
		}
	}
}

func (e *Evaluator) held(ruleID, fp string, now time.Time, hold time.Duration) bool {
	key := ruleID + "|" + fp
	e.mu.Lock()
	defer e.mu.Unlock()
	first, ok := e.pending[key]
	if !ok {
		e.pending[key] = now
		return false
	}
	return !now.Before(first.Add(hold))
}

func (e *Evaluator) sync(ctx context.Context, ruleID string, active map[string]map[string]string, now time.Time) error {
	for fp, lbls := range active {
		e.fire(ctx, ruleID, fp, lbls, nil, now)
	}
	for _, state := range []string{store.AlertFiring, store.AlertSuppressed} {
		rows, err := e.store.ListAlertsByRule(ctx, ruleID, state)
		if err != nil {
			return err
		}
		for _, alert := range rows {
			if _, ok := active[alert.Fingerprint]; ok {
				continue
			}
			prev := alert.State
			notified := !alert.NotifiedAt.IsZero()
			alert.State = store.AlertResolved
			alert.EndsAt = now
			if err := e.store.PutAlert(ctx, alert); err != nil {
				return err
			}
			if e.notifier == nil || prev != store.AlertFiring || !notified {
				continue
			}
			var lbls map[string]string
			_ = json.Unmarshal([]byte(alert.Labels), &lbls)
			sup, supErr := e.isSuppressed(ctx, lbls, now)
			if supErr != nil || sup {
				continue
			}
			e.notifyResolved(ctx, alert, now)
		}
	}
	return nil
}

func (e *Evaluator) fire(ctx context.Context, ruleID, fp string, lbls, ann map[string]string, now time.Time) {
	raw, _ := json.Marshal(lbls)
	annRaw := []byte("{}")
	if ann != nil {
		annRaw, _ = json.Marshal(ann)
	}
	sup, err := e.isSuppressed(ctx, lbls, now)
	if err != nil {
		e.log.Warn("alert: suppression lookup", "rule", ruleID, "err", err)
		return
	}
	existing, err := e.store.GetAlertByFingerprint(ctx, fp)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		e.log.Warn("alert: load firing", "rule", ruleID, "err", err)
		return
	}
	found := err == nil
	alert := store.Alert{
		ID: fp, RuleID: ruleID, Fingerprint: fp, Labels: string(raw), Annotations: string(annRaw), StartsAt: now,
	}
	if found && existing.State != store.AlertResolved {
		alert.StartsAt = existing.StartsAt
		alert.NotifiedAt = existing.NotifiedAt
	}
	if sup {
		alert.State = store.AlertSuppressed
		if err := e.store.PutAlert(ctx, alert); err != nil {
			e.log.Warn("alert: store suppressed", "rule", ruleID, "err", err)
		}
		return
	}
	alert.State = store.AlertFiring
	send := !found || existing.State != store.AlertFiring || existing.NotifiedAt.IsZero() || !now.Before(existing.NotifiedAt.Add(notifyRepeat))
	if err := e.store.PutAlert(ctx, alert); err != nil {
		e.log.Warn("alert: store firing", "rule", ruleID, "err", err)
		return
	}
	if send && e.notifier != nil {
		if err := e.notifier.Notify(ctx, alert); err != nil {
			return
		}
		stored, err := e.store.GetAlertByFingerprint(ctx, fp)
		if err != nil {
			e.log.Warn("alert: load notified", "rule", ruleID, "err", err)
			return
		}
		switch {
		case stored.NotifiedAt.IsZero():
			// Generic notifiers report success without writing NotifiedAt.
			alert.NotifiedAt = now
		case alert.NotifiedAt.IsZero() || stored.NotifiedAt.After(alert.NotifiedAt):
			alert.NotifiedAt = stored.NotifiedAt
		default:
			// Notify returned nil without a new send; keep the previous window.
			return
		}
		if err := e.store.PutAlert(ctx, alert); err != nil {
			e.log.Warn("alert: store notified", "rule", ruleID, "err", err)
		}
	}
}

func (e *Evaluator) notifyResolved(ctx context.Context, alert store.Alert, now time.Time) {
	_ = e.notifier.Notify(withNotifyNow(ctx, now), alert)
}

func (e *Evaluator) isSuppressed(ctx context.Context, lbls map[string]string, now time.Time) (bool, error) {
	silences, err := e.store.ListActiveSilences(ctx, now)
	if err != nil {
		return false, err
	}
	for _, sil := range silences {
		if labelMatch(sil.Matchers, lbls) {
			return true, nil
		}
	}
	windows, err := e.store.ListActiveMaintenance(ctx, now)
	if err != nil {
		return false, err
	}
	for _, m := range windows {
		switch m.TargetType {
		case "node":
			if lbls["node_id"] == m.TargetID {
				return true, nil
			}
		case "deployment":
			if lbls["deployment"] == m.TargetID {
				return true, nil
			}
		}
	}
	return false, nil
}

func fingerprint(ruleID string, lbls map[string]string) string {
	keys := make([]string, 0, len(lbls))
	for k := range lbls {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	h.Write([]byte(ruleID))
	for _, k := range keys {
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write([]byte(lbls[k]))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
