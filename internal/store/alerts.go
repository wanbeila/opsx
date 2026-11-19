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

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Alert states.
const (
	AlertFiring     = "firing"
	AlertResolved   = "resolved"
	AlertSuppressed = "suppressed"
)

// Rule is one alert rule. Builtin rules are seeded and keep a caller's
// enabled flag across later seeds.
type Rule struct {
	ID, Name, Kind, Expr, Threshold string
	For                             time.Duration
	Enabled, Builtin                bool
}

// Alert is one firing, resolved, or suppressed instance.
type Alert struct {
	ID, RuleID, Fingerprint, State, Labels, Annotations string
	StartsAt, EndsAt, NotifiedAt                        time.Time
}

// SeedBuiltinRules inserts rules that are not already present. An existing
// builtin row keeps its enabled flag.
func (s *Store) SeedBuiltinRules(ctx context.Context, rules []Rule) error {
	for _, rule := range rules {
		res, err := s.db.ExecContext(ctx,
			`INSERT INTO alert_rules (id, name, kind, expr, threshold, for_seconds, enabled, builtin)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(id) DO NOTHING`,
			rule.ID, rule.Name, rule.Kind, rule.Expr, rule.Threshold,
			int(rule.For/time.Second), boolToInt(rule.Enabled), boolToInt(rule.Builtin))
		if err != nil {
			return fmt.Errorf("store: seed alert rule %q: %w", rule.ID, err)
		}
		if _, err := res.RowsAffected(); err != nil {
			return fmt.Errorf("store: seed alert rule %q: %w", rule.ID, err)
		}
	}
	return nil
}

// ListAlertRules returns every rule, builtin id order not required.
func (s *Store) ListAlertRules(ctx context.Context) ([]Rule, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, kind, expr, threshold, for_seconds, enabled, builtin FROM alert_rules ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("store: list alert rules: %w", err)
	}
	defer rows.Close()
	var out []Rule
	for rows.Next() {
		var rule Rule
		var forSeconds, enabled, builtin int
		if err := rows.Scan(&rule.ID, &rule.Name, &rule.Kind, &rule.Expr, &rule.Threshold, &forSeconds, &enabled, &builtin); err != nil {
			return nil, fmt.Errorf("store: list alert rules: %w", err)
		}
		rule.For = time.Duration(forSeconds) * time.Second
		rule.Enabled = enabled != 0
		rule.Builtin = builtin != 0
		out = append(out, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list alert rules: %w", err)
	}
	return out, nil
}

// SetAlertRuleEnabled changes the enabled flag. Missing ids return ErrNotFound.
func (s *Store) SetAlertRuleEnabled(ctx context.Context, id string, enabled bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE alert_rules SET enabled = ? WHERE id = ?`, boolToInt(enabled), id)
	return checkUpdated(res, err, "set alert rule enabled", id)
}

// UpsertFiringAlert inserts a firing alert or leaves an existing firing
// row in place. It reports whether this call created the row.
func (s *Store) UpsertFiringAlert(ctx context.Context, alert Alert) (created bool, err error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO alerts (id, rule_id, fingerprint, state, labels, annotations, starts_at, ends_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 0)
		 ON CONFLICT(fingerprint) DO NOTHING`,
		alert.ID, alert.RuleID, alert.Fingerprint, AlertFiring, alert.Labels, alert.Annotations, alert.StartsAt.UnixMilli())
	if err != nil {
		return false, fmt.Errorf("store: upsert alert %q: %w", alert.Fingerprint, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: upsert alert %q: %w", alert.Fingerprint, err)
	}
	return n == 1, nil
}

// ListAlertsByRule returns alerts of one rule in one state.
func (s *Store) ListAlertsByRule(ctx context.Context, ruleID, state string) ([]Alert, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, rule_id, fingerprint, state, labels, annotations, starts_at, ends_at, notified_at
		 FROM alerts WHERE rule_id = ? AND state = ? ORDER BY starts_at`, ruleID, state)
	if err != nil {
		return nil, fmt.Errorf("store: list alerts %q: %w", ruleID, err)
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		alert, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, alert)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list alerts %q: %w", ruleID, err)
	}
	return out, nil
}

// ResolveAlert marks one firing alert resolved.
func (s *Store) ResolveAlert(ctx context.Context, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alerts SET state = ?, ends_at = ? WHERE id = ?`, AlertResolved, at.UnixMilli(), id)
	if err != nil {
		return fmt.Errorf("store: resolve alert %q: %w", id, err)
	}
	return nil
}

// AlertCursor returns the stored watermark for a rule, or 0.
func (s *Store) AlertCursor(ctx context.Context, ruleID string) (int64, error) {
	var cursor int64
	err := s.db.QueryRowContext(ctx, `SELECT cursor FROM alert_cursors WHERE rule_id = ?`, ruleID).Scan(&cursor)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("store: alert cursor %q: %w", ruleID, err)
	}
	return cursor, nil
}

// SetAlertCursor stores the watermark for a rule.
func (s *Store) SetAlertCursor(ctx context.Context, ruleID string, cursor int64) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO alert_cursors (rule_id, cursor) VALUES (?, ?)
		 ON CONFLICT(rule_id) DO UPDATE SET cursor = excluded.cursor`, ruleID, cursor)
	if err != nil {
		return fmt.Errorf("store: set alert cursor %q: %w", ruleID, err)
	}
	return nil
}

type alertScanner interface {
	Scan(dest ...any) error
}

func scanAlert(row alertScanner) (Alert, error) {
	var alert Alert
	var starts, ends, notified int64
	if err := row.Scan(&alert.ID, &alert.RuleID, &alert.Fingerprint, &alert.State, &alert.Labels, &alert.Annotations, &starts, &ends, &notified); err != nil {
		return Alert{}, err
	}
	alert.StartsAt = time.UnixMilli(starts)
	if ends > 0 {
		alert.EndsAt = time.UnixMilli(ends)
	}
	if notified > 0 {
		alert.NotifiedAt = time.UnixMilli(notified)
	}
	return alert, nil
}
