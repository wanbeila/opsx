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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

const notifyRepeat = 4 * time.Hour

// Notifier delivers alerts to configured channels.
type Dispatcher struct {
	store  *store.Store
	client *http.Client
}

// NewNotifier builds a dispatcher with a 10s HTTP timeout.
func NewNotifier(st *store.Store) *Dispatcher {
	return &Dispatcher{store: st, client: &http.Client{Timeout: 10 * time.Second}}
}

// Notify implements the evaluator hook.
func (n *Dispatcher) Notify(ctx context.Context, alert store.Alert) error {
	return n.Send(ctx, alert)
}

// Send posts the alert to every channel whose match_labels accept it.
func (n *Dispatcher) Send(ctx context.Context, alert store.Alert) error {
	channels, err := n.store.ListAlertChannels(ctx)
	if err != nil {
		return err
	}
	labels := decodeStringMap(alert.Labels)
	var first error
	for _, ch := range channels {
		if !labelMatch(ch.MatchLabels, labels) {
			continue
		}
		if err := n.sendOne(ctx, ch, alert); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (n *Dispatcher) sendOne(ctx context.Context, ch store.AlertChannel, alert store.Alert) error {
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
