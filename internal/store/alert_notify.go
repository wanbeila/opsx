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

// ErrSilenceExpiry is returned when a silence has no future ends_at.
var ErrSilenceExpiry = errors.New("silence ends_at must be in the future")

// Silence suppresses notifications whose labels match Matchers until EndsAt.
type Silence struct {
	ID, Matchers, Comment, CreatedBy string
	StartsAt, EndsAt                 time.Time
}

// AlertChannel is one notification destination. Config and MatchLabels are JSON.
type AlertChannel struct {
	ID, Kind, Name, Config, MatchLabels string
}

// Maintenance suppresses alerts labeled with the node or deployment id
// until Until.
type Maintenance struct {
	TargetType, TargetID, Reason string
	Until                        time.Time
}

// UpsertSilence inserts or replaces a silence. ends_at must be after now.
func (s *Store) UpsertSilence(ctx context.Context, sil Silence, now time.Time) error {
	if sil.EndsAt.IsZero() || !sil.EndsAt.After(now) {
		return ErrSilenceExpiry
	}
	if sil.StartsAt.IsZero() {
		sil.StartsAt = now
	}
	if sil.Matchers == "" {
		sil.Matchers = "{}"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO alert_silences (id, matchers, comment, created_by, starts_at, ends_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   matchers = excluded.matchers,
		   comment = excluded.comment,
		   created_by = excluded.created_by,
		   starts_at = excluded.starts_at,
		   ends_at = excluded.ends_at`,
		sil.ID, sil.Matchers, sil.Comment, sil.CreatedBy, sil.StartsAt.UnixMilli(), sil.EndsAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: upsert silence %q: %w", sil.ID, err)
	}
	return nil
}

// ListActiveSilences returns silences whose window contains now.
func (s *Store) ListActiveSilences(ctx context.Context, now time.Time) ([]Silence, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, matchers, comment, created_by, starts_at, ends_at
		 FROM alert_silences WHERE starts_at <= ? AND ends_at > ? ORDER BY ends_at`,
		now.UnixMilli(), now.UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("store: list silences: %w", err)
	}
	defer rows.Close()
	var out []Silence
	for rows.Next() {
		var sil Silence
		var starts, ends int64
		if err := rows.Scan(&sil.ID, &sil.Matchers, &sil.Comment, &sil.CreatedBy, &starts, &ends); err != nil {
			return nil, fmt.Errorf("store: list silences: %w", err)
		}
		sil.StartsAt = time.UnixMilli(starts)
		sil.EndsAt = time.UnixMilli(ends)
		out = append(out, sil)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list silences: %w", err)
	}
	return out, nil
}

// ListSilences returns every silence, newest end first.
func (s *Store) ListSilences(ctx context.Context) ([]Silence, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, matchers, comment, created_by, starts_at, ends_at FROM alert_silences ORDER BY ends_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("store: list silences: %w", err)
	}
	defer rows.Close()
	var out []Silence
	for rows.Next() {
		var sil Silence
		var starts, ends int64
		if err := rows.Scan(&sil.ID, &sil.Matchers, &sil.Comment, &sil.CreatedBy, &starts, &ends); err != nil {
			return nil, fmt.Errorf("store: list silences: %w", err)
		}
		sil.StartsAt = time.UnixMilli(starts)
		sil.EndsAt = time.UnixMilli(ends)
		out = append(out, sil)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list silences: %w", err)
	}
	return out, nil
}

// DeleteSilence removes one silence.
func (s *Store) DeleteSilence(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM alert_silences WHERE id = ?`, id)
	return checkUpdated(res, err, "delete silence", id)
}

// CreateAlertChannel inserts a channel. The id must be unique.
func (s *Store) CreateAlertChannel(ctx context.Context, ch AlertChannel) error {
	if ch.Config == "" {
		ch.Config = "{}"
	}
	if ch.MatchLabels == "" {
		ch.MatchLabels = "{}"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO alert_channels (id, kind, name, config, match_labels) VALUES (?, ?, ?, ?, ?)`,
		ch.ID, ch.Kind, ch.Name, ch.Config, ch.MatchLabels)
	if err != nil {
		return fmt.Errorf("store: create alert channel %q: %w", ch.ID, err)
	}
	return nil
}

// UpdateAlertChannel replaces the mutable fields of one channel.
func (s *Store) UpdateAlertChannel(ctx context.Context, ch AlertChannel) error {
	if ch.Config == "" {
		ch.Config = "{}"
	}
	if ch.MatchLabels == "" {
		ch.MatchLabels = "{}"
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE alert_channels SET kind = ?, name = ?, config = ?, match_labels = ? WHERE id = ?`,
		ch.Kind, ch.Name, ch.Config, ch.MatchLabels, ch.ID)
	return checkUpdated(res, err, "update alert channel", ch.ID)
}

// GetAlertChannel returns one channel, including its secret config.
func (s *Store) GetAlertChannel(ctx context.Context, id string) (AlertChannel, error) {
	var ch AlertChannel
	err := s.db.QueryRowContext(ctx,
		`SELECT id, kind, name, config, match_labels FROM alert_channels WHERE id = ?`, id).
		Scan(&ch.ID, &ch.Kind, &ch.Name, &ch.Config, &ch.MatchLabels)
	if errors.Is(err, sql.ErrNoRows) {
		return AlertChannel{}, ErrNotFound
	}
	if err != nil {
		return AlertChannel{}, fmt.Errorf("store: get alert channel %q: %w", id, err)
	}
	return ch, nil
}

// ListAlertChannels returns every channel, including secret config.
func (s *Store) ListAlertChannels(ctx context.Context) ([]AlertChannel, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, kind, name, config, match_labels FROM alert_channels ORDER BY name, id`)
	if err != nil {
		return nil, fmt.Errorf("store: list alert channels: %w", err)
	}
	defer rows.Close()
	var out []AlertChannel
	for rows.Next() {
		var ch AlertChannel
		if err := rows.Scan(&ch.ID, &ch.Kind, &ch.Name, &ch.Config, &ch.MatchLabels); err != nil {
			return nil, fmt.Errorf("store: list alert channels: %w", err)
		}
		out = append(out, ch)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list alert channels: %w", err)
	}
	return out, nil
}

// DeleteAlertChannel removes one channel.
func (s *Store) DeleteAlertChannel(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM alert_channels WHERE id = ?`, id)
	return checkUpdated(res, err, "delete alert channel", id)
}

// UpsertMaintenance sets or replaces the window for one target.
func (s *Store) UpsertMaintenance(ctx context.Context, m Maintenance) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO maintenance (target_type, target_id, until_ms, reason) VALUES (?, ?, ?, ?)
		 ON CONFLICT(target_type, target_id) DO UPDATE SET until_ms = excluded.until_ms, reason = excluded.reason`,
		m.TargetType, m.TargetID, m.Until.UnixMilli(), m.Reason)
	if err != nil {
		return fmt.Errorf("store: upsert maintenance %s/%s: %w", m.TargetType, m.TargetID, err)
	}
	return nil
}

// ClearMaintenance removes the window for one target. A missing row is success.
func (s *Store) ClearMaintenance(ctx context.Context, targetType, targetID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM maintenance WHERE target_type = ? AND target_id = ?`, targetType, targetID)
	if err != nil {
		return fmt.Errorf("store: clear maintenance %s/%s: %w", targetType, targetID, err)
	}
	return nil
}

// GetMaintenance returns one window.
func (s *Store) GetMaintenance(ctx context.Context, targetType, targetID string) (Maintenance, error) {
	var m Maintenance
	var until int64
	err := s.db.QueryRowContext(ctx,
		`SELECT target_type, target_id, until_ms, reason FROM maintenance WHERE target_type = ? AND target_id = ?`,
		targetType, targetID).Scan(&m.TargetType, &m.TargetID, &until, &m.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return Maintenance{}, ErrNotFound
	}
	if err != nil {
		return Maintenance{}, fmt.Errorf("store: get maintenance %s/%s: %w", targetType, targetID, err)
	}
	m.Until = time.UnixMilli(until)
	return m, nil
}

// ListActiveMaintenance returns windows that have not expired.
func (s *Store) ListActiveMaintenance(ctx context.Context, now time.Time) ([]Maintenance, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT target_type, target_id, until_ms, reason FROM maintenance WHERE until_ms > ?`, now.UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("store: list maintenance: %w", err)
	}
	defer rows.Close()
	var out []Maintenance
	for rows.Next() {
		var m Maintenance
		var until int64
		if err := rows.Scan(&m.TargetType, &m.TargetID, &until, &m.Reason); err != nil {
			return nil, fmt.Errorf("store: list maintenance: %w", err)
		}
		m.Until = time.UnixMilli(until)
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list maintenance: %w", err)
	}
	return out, nil
}

// GetAlertByFingerprint returns the stored alert or ErrNotFound.
func (s *Store) GetAlertByFingerprint(ctx context.Context, fingerprint string) (Alert, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, rule_id, fingerprint, state, labels, annotations, starts_at, ends_at, notified_at
		 FROM alerts WHERE fingerprint = ?`, fingerprint)
	alert, err := scanAlert(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Alert{}, ErrNotFound
	}
	if err != nil {
		return Alert{}, err
	}
	return alert, nil
}

// PutAlert inserts or replaces an alert identified by its fingerprint.
func (s *Store) PutAlert(ctx context.Context, alert Alert) error {
	ends, notified := int64(0), int64(0)
	if !alert.EndsAt.IsZero() {
		ends = alert.EndsAt.UnixMilli()
	}
	if !alert.NotifiedAt.IsZero() {
		notified = alert.NotifiedAt.UnixMilli()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO alerts (id, rule_id, fingerprint, state, labels, annotations, starts_at, ends_at, notified_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(fingerprint) DO UPDATE SET
		   state = excluded.state,
		   labels = excluded.labels,
		   annotations = excluded.annotations,
		   starts_at = excluded.starts_at,
		   ends_at = excluded.ends_at,
		   notified_at = excluded.notified_at`,
		alert.ID, alert.RuleID, alert.Fingerprint, alert.State, alert.Labels, alert.Annotations,
		alert.StartsAt.UnixMilli(), ends, notified)
	if err != nil {
		return fmt.Errorf("store: put alert %q: %w", alert.Fingerprint, err)
	}
	return nil
}

// ListAlerts returns alerts in the given states. An empty state list returns every alert.
func (s *Store) ListAlerts(ctx context.Context, states ...string) ([]Alert, error) {
	q := `SELECT id, rule_id, fingerprint, state, labels, annotations, starts_at, ends_at, notified_at FROM alerts`
	args := make([]any, 0, len(states))
	if len(states) > 0 {
		q += ` WHERE state IN (`
		for i, state := range states {
			if i > 0 {
				q += ","
			}
			q += "?"
			args = append(args, state)
		}
		q += `)`
	}
	q += ` ORDER BY starts_at DESC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list alerts: %w", err)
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
		return nil, fmt.Errorf("store: list alerts: %w", err)
	}
	return out, nil
}

// AlertDelivery is one channel receipt for a notification event.
// LastError is redacted and must never contain channel secrets.
type AlertDelivery struct {
	EventID, ChannelID, Fingerprint, Kind, LastError string
	StartsAt, NextAt, SucceededAt, UpdatedAt         time.Time
	Round, Attempts                                  int
}

// UpsertAlertDelivery inserts or replaces one event/channel receipt.
func (s *Store) UpsertAlertDelivery(ctx context.Context, d AlertDelivery) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO alert_deliveries (
		   event_id, channel_id, fingerprint, starts_at, kind, round, attempts, next_at, succeeded_at, last_error, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(event_id, channel_id) DO UPDATE SET
		   fingerprint = excluded.fingerprint,
		   starts_at = excluded.starts_at,
		   kind = excluded.kind,
		   round = excluded.round,
		   attempts = excluded.attempts,
		   next_at = excluded.next_at,
		   succeeded_at = excluded.succeeded_at,
		   last_error = excluded.last_error,
		   updated_at = excluded.updated_at`,
		d.EventID, d.ChannelID, d.Fingerprint, unixMilliOrZero(d.StartsAt), d.Kind, d.Round, d.Attempts,
		unixMilliOrZero(d.NextAt), unixMilliOrZero(d.SucceededAt), d.LastError, unixMilliOrZero(d.UpdatedAt))
	if err != nil {
		return fmt.Errorf("store: upsert alert delivery %q/%q: %w", d.EventID, d.ChannelID, err)
	}
	return nil
}

// GetAlertDelivery returns one event/channel receipt.
func (s *Store) GetAlertDelivery(ctx context.Context, eventID, channelID string) (AlertDelivery, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT event_id, channel_id, fingerprint, starts_at, kind, round, attempts, next_at, succeeded_at, last_error, updated_at
		 FROM alert_deliveries WHERE event_id = ? AND channel_id = ?`, eventID, channelID)
	d, err := scanAlertDelivery(row)
	if errors.Is(err, sql.ErrNoRows) {
		return AlertDelivery{}, ErrNotFound
	}
	if err != nil {
		return AlertDelivery{}, fmt.Errorf("store: get alert delivery %q/%q: %w", eventID, channelID, err)
	}
	return d, nil
}

// ListAlertDeliveries returns receipts for one fingerprint, optionally filtered by kind.
func (s *Store) ListAlertDeliveries(ctx context.Context, fingerprint, kind string) ([]AlertDelivery, error) {
	q := `SELECT event_id, channel_id, fingerprint, starts_at, kind, round, attempts, next_at, succeeded_at, last_error, updated_at
		 FROM alert_deliveries WHERE fingerprint = ?`
	args := []any{fingerprint}
	if kind != "" {
		q += ` AND kind = ?`
		args = append(args, kind)
	}
	q += ` ORDER BY channel_id, round`
	return s.queryAlertDeliveries(ctx, q, args...)
}

// ListDueAlertDeliveries returns unfinished receipts whose retry time has arrived.
func (s *Store) ListDueAlertDeliveries(ctx context.Context, now time.Time) ([]AlertDelivery, error) {
	return s.queryAlertDeliveries(ctx,
		`SELECT event_id, channel_id, fingerprint, starts_at, kind, round, attempts, next_at, succeeded_at, last_error, updated_at
		 FROM alert_deliveries
		 WHERE succeeded_at = 0 AND attempts > 0 AND attempts < 3 AND next_at > 0 AND next_at <= ?
		 ORDER BY next_at, channel_id`, now.UnixMilli())
}

// CancelPendingAlertDeliveries stops unfinished receipts for one fingerprint, start, and kind.
func (s *Store) CancelPendingAlertDeliveries(ctx context.Context, fingerprint, kind string, startsAt time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE alert_deliveries SET next_at = 0, attempts = 3, last_error = ?, updated_at = ?
		 WHERE fingerprint = ? AND kind = ? AND starts_at = ? AND succeeded_at = 0`,
		"canceled", time.Now().UnixMilli(), fingerprint, kind, startsAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: cancel alert deliveries %q: %w", fingerprint, err)
	}
	return nil
}

// DeleteExpiredAlertDeliveries removes finished receipts for alerts resolved before cutoff
// when no retry is still pending for that fingerprint.
func (s *Store) DeleteExpiredAlertDeliveries(ctx context.Context, cutoff time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM alert_deliveries
		 WHERE fingerprint IN (
		   SELECT fingerprint FROM alerts WHERE state = ? AND ends_at > 0 AND ends_at < ?
		 )
		 AND fingerprint NOT IN (
		   SELECT fingerprint FROM alert_deliveries
		   WHERE succeeded_at = 0 AND attempts < 3 AND next_at > 0
		 )`,
		AlertResolved, cutoff.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: delete expired alert deliveries: %w", err)
	}
	return nil
}

// MarkAlertNotified records the first successful notification time.
func (s *Store) MarkAlertNotified(ctx context.Context, fingerprint string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alerts SET notified_at = ? WHERE fingerprint = ?`, at.UnixMilli(), fingerprint)
	if err != nil {
		return fmt.Errorf("store: mark alert notified %q: %w", fingerprint, err)
	}
	return nil
}

func (s *Store) queryAlertDeliveries(ctx context.Context, q string, args ...any) ([]AlertDelivery, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list alert deliveries: %w", err)
	}
	defer rows.Close()
	var out []AlertDelivery
	for rows.Next() {
		d, err := scanAlertDelivery(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list alert deliveries: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list alert deliveries: %w", err)
	}
	return out, nil
}

func scanAlertDelivery(row alertScanner) (AlertDelivery, error) {
	var d AlertDelivery
	var starts, next, succeeded, updated int64
	if err := row.Scan(&d.EventID, &d.ChannelID, &d.Fingerprint, &starts, &d.Kind, &d.Round, &d.Attempts, &next, &succeeded, &d.LastError, &updated); err != nil {
		return AlertDelivery{}, err
	}
	d.StartsAt = time.UnixMilli(starts)
	if next > 0 {
		d.NextAt = time.UnixMilli(next)
	}
	if succeeded > 0 {
		d.SucceededAt = time.UnixMilli(succeeded)
	}
	if updated > 0 {
		d.UpdatedAt = time.UnixMilli(updated)
	}
	return d, nil
}

func unixMilliOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}
