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

package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

const (
	notifyRepeat      = 4 * time.Hour
	notifyMaxAttempts = 3
	deliveryFiring    = "firing"
	deliveryResolved  = "resolved"
)

// ErrNoChannel is returned when no configured channel matches the alert.
var ErrNoChannel = errors.New("alert: no matching channel")

// ErrUndelivered is returned when every matching channel failed this attempt.
var ErrUndelivered = errors.New("alert: notification not delivered")

var notifyURLPattern = regexp.MustCompile(`https?://[^\s"]+`)

type notifyNowKey struct{}

// Notifier delivers alerts to configured channels.
type Dispatcher struct {
	store  *store.Store
	client *http.Client
}

// NewNotifier builds a dispatcher with a 10s HTTP timeout.
func NewNotifier(st *store.Store) *Dispatcher {
	return &Dispatcher{store: st, client: &http.Client{Timeout: 10 * time.Second}}
}

func withNotifyNow(ctx context.Context, now time.Time) context.Context {
	return context.WithValue(ctx, notifyNowKey{}, now)
}

func notifyNow(ctx context.Context) time.Time {
	if now, ok := ctx.Value(notifyNowKey{}).(time.Time); ok && !now.IsZero() {
		return now
	}
	return time.Now()
}

// Notify implements the evaluator hook.
func (n *Dispatcher) Notify(ctx context.Context, alert store.Alert) error {
	return n.Send(ctx, alert)
}

// Send posts the alert to every channel whose match_labels accept it.
// Receipts are stored per event and channel. A match that has already
// succeeded is not sent again. The first success returns nil so a partial
// failure can stay pending.
func (n *Dispatcher) Send(ctx context.Context, alert store.Alert) error {
	return n.deliver(ctx, alert, notifyNow(ctx), false)
}

// RetryDue sends unfinished channel receipts whose retry time has arrived.
func (n *Dispatcher) RetryDue(ctx context.Context, now time.Time) error {
	if err := n.store.DeleteExpiredAlertDeliveries(ctx, now.Add(-notifyRepeat)); err != nil {
		return err
	}
	due, err := n.store.ListDueAlertDeliveries(ctx, now)
	if err != nil {
		return err
	}
	for _, rec := range due {
		if err := n.retryOne(ctx, rec, now); err != nil {
			return err
		}
	}
	return nil
}

func (n *Dispatcher) deliver(ctx context.Context, alert store.Alert, now time.Time, retryOnly bool) error {
	kind := deliveryKind(alert)
	if kind == deliveryResolved {
		if err := n.store.CancelPendingAlertDeliveries(ctx, alert.Fingerprint, deliveryFiring, alert.StartsAt); err != nil {
			return err
		}
	}
	channels, err := n.matchingChannels(ctx, alert, kind)
	if err != nil {
		return err
	}
	if len(channels) == 0 {
		return ErrNoChannel
	}
	round, opened, err := n.eventRound(ctx, alert, kind, now)
	if err != nil {
		return err
	}
	if opened {
		if err := n.store.CancelPendingAlertDeliveries(ctx, alert.Fingerprint, kind, alert.StartsAt); err != nil {
			return err
		}
	}
	eventID := deliveryEventID(alert, kind, round)
	var sent, delivered bool
	var first error
	for _, ch := range channels {
		ok, didSend, sendErr := n.deliverChannel(ctx, ch, alert, eventID, kind, round, now, retryOnly)
		if ok {
			delivered = true
		}
		if didSend {
			sent = true
		}
		if sendErr != nil && first == nil {
			first = sendErr
		}
	}
	mustSend := kind == deliveryFiring && (opened || firingReminderDue(alert, now))
	if sent {
		if kind == deliveryFiring && alert.Fingerprint != "" && (alert.NotifiedAt.IsZero() || mustSend) {
			if err := n.store.MarkAlertNotified(ctx, alert.Fingerprint, now); err != nil {
				return err
			}
		}
		return nil
	}
	if mustSend {
		if first != nil {
			return first
		}
		return ErrUndelivered
	}
	if delivered {
		return nil
	}
	if first != nil {
		return first
	}
	return ErrUndelivered
}

func (n *Dispatcher) matchingChannels(ctx context.Context, alert store.Alert, kind string) ([]store.AlertChannel, error) {
	channels, err := n.store.ListAlertChannels(ctx)
	if err != nil {
		return nil, err
	}
	labels := decodeStringMap(alert.Labels)
	var matched []store.AlertChannel
	var fired map[string]struct{}
	if kind == deliveryResolved {
		fired, err = n.firedChannels(ctx, alert)
		if err != nil {
			return nil, err
		}
	}
	for _, ch := range channels {
		if !labelMatch(ch.MatchLabels, labels) {
			continue
		}
		if kind == deliveryResolved {
			if _, ok := fired[ch.ID]; !ok {
				continue
			}
		}
		matched = append(matched, ch)
	}
	return matched, nil
}

func (n *Dispatcher) firedChannels(ctx context.Context, alert store.Alert) (map[string]struct{}, error) {
	rows, err := n.store.ListAlertDeliveries(ctx, alert.Fingerprint, deliveryFiring)
	if err != nil {
		return nil, err
	}
	out := map[string]struct{}{}
	for _, rec := range rows {
		if rec.StartsAt.Equal(alert.StartsAt) && !rec.SucceededAt.IsZero() {
			out[rec.ChannelID] = struct{}{}
		}
	}
	return out, nil
}

func (n *Dispatcher) eventRound(ctx context.Context, alert store.Alert, kind string, now time.Time) (int, bool, error) {
	rows, err := n.store.ListAlertDeliveries(ctx, alert.Fingerprint, kind)
	if err != nil {
		return 0, false, err
	}
	round := 0
	var roundStart time.Time
	seen := false
	for _, rec := range rows {
		if !rec.StartsAt.Equal(alert.StartsAt) {
			continue
		}
		if rec.Round > round {
			round = rec.Round
			roundStart = time.Time{}
			seen = false
		}
		if rec.Round != round {
			continue
		}
		seen = true
		if roundStart.IsZero() || rec.UpdatedAt.Before(roundStart) {
			roundStart = rec.UpdatedAt
		}
	}
	if !seen {
		return 0, false, nil
	}
	if kind == deliveryFiring && firingRoundDue(alert, roundStart, now) {
		return round + 1, true, nil
	}
	return round, false, nil
}

func firingReminderDue(alert store.Alert, now time.Time) bool {
	return !alert.NotifiedAt.IsZero() && !now.Before(alert.NotifiedAt.Add(notifyRepeat))
}

func firingRoundDue(alert store.Alert, roundStart, now time.Time) bool {
	if !roundStart.IsZero() && !now.Before(roundStart.Add(notifyRepeat)) {
		return true
	}
	if !firingReminderDue(alert, now) {
		return false
	}
	// Stay on a round that already started for this reminder window.
	return roundStart.IsZero() || roundStart.Before(alert.NotifiedAt.Add(notifyRepeat))
}

func (n *Dispatcher) deliverChannel(ctx context.Context, ch store.AlertChannel, alert store.Alert, eventID, kind string, round int, now time.Time, retryOnly bool) (bool, bool, error) {
	rec, err := n.store.GetAlertDelivery(ctx, eventID, ch.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, false, err
	}
	if err == nil {
		if !rec.SucceededAt.IsZero() {
			return true, false, nil
		}
		if rec.Attempts >= notifyMaxAttempts {
			return false, false, nil
		}
		if rec.Attempts > 0 && !retryOnly {
			return false, false, nil
		}
		if rec.Attempts > 0 && now.Before(rec.NextAt) {
			return false, false, nil
		}
		if retryOnly && rec.Attempts == 0 {
			return false, false, nil
		}
	} else if retryOnly {
		return false, false, nil
	}
	sendErr := n.sendOne(ctx, ch, alert, eventID)
	attempts := rec.Attempts + 1
	next := store.AlertDelivery{
		EventID: eventID, ChannelID: ch.ID, Fingerprint: alert.Fingerprint, Kind: kind,
		StartsAt: alert.StartsAt, Round: round, Attempts: attempts, UpdatedAt: now,
	}
	if sendErr != nil {
		next.LastError = redactNotifyError(sendErr)
		next.NextAt = nextRetryAt(attempts, now)
		if err := n.store.UpsertAlertDelivery(ctx, next); err != nil {
			return false, false, err
		}
		return false, false, sendErr
	}
	next.SucceededAt = now
	next.LastError = ""
	if err := n.store.UpsertAlertDelivery(ctx, next); err != nil {
		return false, false, err
	}
	return true, true, nil
}

func (n *Dispatcher) retryOne(ctx context.Context, rec store.AlertDelivery, now time.Time) error {
	alert, err := n.store.GetAlertByFingerprint(ctx, rec.Fingerprint)
	if errors.Is(err, store.ErrNotFound) {
		return n.store.CancelPendingAlertDeliveries(ctx, rec.Fingerprint, rec.Kind, rec.StartsAt)
	}
	if err != nil {
		return err
	}
	if !n.eventValid(alert, rec) {
		return n.store.CancelPendingAlertDeliveries(ctx, rec.Fingerprint, rec.Kind, rec.StartsAt)
	}
	labels := decodeStringMap(alert.Labels)
	sup, err := n.suppressed(ctx, labels, now)
	if err != nil {
		return err
	}
	if sup {
		return nil
	}
	ch, err := n.store.GetAlertChannel(ctx, rec.ChannelID)
	if errors.Is(err, store.ErrNotFound) {
		rec.Attempts = notifyMaxAttempts
		rec.NextAt = time.Time{}
		rec.LastError = "channel missing"
		rec.UpdatedAt = now
		return n.store.UpsertAlertDelivery(ctx, rec)
	}
	if err != nil {
		return err
	}
	_, sent, _ := n.deliverChannel(ctx, ch, alert, rec.EventID, rec.Kind, rec.Round, now, true)
	if sent && rec.Kind == deliveryFiring && (alert.NotifiedAt.IsZero() || firingReminderDue(alert, now)) {
		return n.store.MarkAlertNotified(ctx, alert.Fingerprint, now)
	}
	return nil
}

func (n *Dispatcher) eventValid(alert store.Alert, rec store.AlertDelivery) bool {
	if !alert.StartsAt.Equal(rec.StartsAt) {
		return false
	}
	switch rec.Kind {
	case deliveryFiring:
		// Silence and maintenance store the alert as suppressed. The firing
		// receipt stays valid so RetryDue can skip the send and resume later.
		return alert.State == store.AlertFiring || alert.State == store.AlertSuppressed
	case deliveryResolved:
		return alert.State == store.AlertResolved
	default:
		return false
	}
}

func (n *Dispatcher) suppressed(ctx context.Context, lbls map[string]string, now time.Time) (bool, error) {
	silences, err := n.store.ListActiveSilences(ctx, now)
	if err != nil {
		return false, err
	}
	for _, sil := range silences {
		if labelMatch(sil.Matchers, lbls) {
			return true, nil
		}
	}
	windows, err := n.store.ListActiveMaintenance(ctx, now)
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

func deliveryKind(alert store.Alert) string {
	if alert.State == store.AlertResolved {
		return deliveryResolved
	}
	return deliveryFiring
}

func deliveryEventID(alert store.Alert, kind string, round int) string {
	fp := alert.Fingerprint
	if fp == "" {
		fp = alert.ID
	}
	return fp + "|" + strconv.FormatInt(alert.StartsAt.UnixMilli(), 10) + "|" + kind + "|" + strconv.Itoa(round)
}

func nextRetryAt(attempts int, now time.Time) time.Time {
	switch attempts {
	case 1:
		return now.Add(30 * time.Second)
	case 2:
		return now.Add(60 * time.Second)
	default:
		return time.Time{}
	}
}

func redactNotifyError(err error) string {
	if err == nil {
		return ""
	}
	msg := notifyURLPattern.ReplaceAllString(err.Error(), "[redacted]")
	if len(msg) > 240 {
		msg = msg[:240]
	}
	return msg
}

func (n *Dispatcher) sendOne(ctx context.Context, ch store.AlertChannel, alert store.Alert, eventID string) error {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(ch.Config), &cfg); err != nil {
		return fmt.Errorf("alert: channel %s config: %w", ch.ID, err)
	}
	switch ch.Kind {
	case "webhook":
		body, err := json.Marshal(map[string]any{
			"status":      alert.State,
			"labels":      decodeStringMap(alert.Labels),
			"annotations": decodeStringMap(alert.Annotations),
			"starts_at":   alert.StartsAt,
			"event_id":    eventID,
		})
		if err != nil {
			return err
		}
		return n.postJSON(ctx, stringField(cfg, "url"), body)
	case "dingtalk", "wecom":
		body, err := json.Marshal(map[string]any{
			"msgtype": "text",
			"text":    map[string]string{"content": alertText(alert)},
		})
		if err != nil {
			return err
		}
		return n.postJSON(ctx, stringField(cfg, "url"), body)
	case "feishu":
		body, err := json.Marshal(map[string]any{
			"msg_type": "text",
			"content":  map[string]string{"text": alertText(alert)},
		})
		if err != nil {
			return err
		}
		return n.postJSON(ctx, stringField(cfg, "url"), body)
	case "email":
		return sendEmail(ctx, cfg, alert)
	default:
		return fmt.Errorf("alert: unknown channel kind %q", ch.Kind)
	}
}

func (n *Dispatcher) postJSON(ctx context.Context, url string, body []byte) error {
	if url == "" {
		return fmt.Errorf("alert: channel url is empty")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("alert: notify status %d", resp.StatusCode)
	}
	return nil
}

func sendEmail(ctx context.Context, cfg map[string]any, alert store.Alert) error {
	host := stringField(cfg, "host")
	from := stringField(cfg, "from")
	to := stringField(cfg, "to")
	if host == "" || from == "" || to == "" {
		return fmt.Errorf("alert: email channel needs host, from, and to")
	}
	port := stringField(cfg, "port")
	if port == "" {
		port = "25"
	}
	var auth smtp.Auth
	if user := stringField(cfg, "username"); user != "" {
		auth = smtp.PlainAuth("", user, stringField(cfg, "password"), host)
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return err
	}
	deadline := time.Now().Add(10 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer client.Close()
	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return err
		}
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	msg := []byte("To: " + to + "\r\nSubject: opsx alert\r\n\r\n" + alertText(alert) + "\r\n")
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return client.Quit()
}

func alertText(alert store.Alert) string {
	return fmt.Sprintf("[%s] %s %s", alert.State, alert.RuleID, alert.Labels)
}

func stringField(cfg map[string]any, key string) string {
	v, _ := cfg[key].(string)
	return v
}

func decodeStringMap(raw string) map[string]string {
	if strings.TrimSpace(raw) == "" {
		return map[string]string{}
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return map[string]string{}
	}
	return out
}

// labelMatch reports whether every key in matchJSON equals the alert label.
// An empty object matches every alert.
func labelMatch(matchJSON string, labels map[string]string) bool {
	matchJSON = strings.TrimSpace(matchJSON)
	if matchJSON == "" || matchJSON == "{}" || matchJSON == "null" {
		return true
	}
	var want map[string]string
	if err := json.Unmarshal([]byte(matchJSON), &want); err != nil {
		return false
	}
	if len(want) == 0 {
		return true
	}
	for k, v := range want {
		if labels[k] != v {
			return false
		}
	}
	return true
}
