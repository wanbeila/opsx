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

package task

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

// systemdProbeFn reports whether the systemd unit is active (systemctl
// is-active exits 0 only for active units). It is a package-level
// variable so tests can mock it; it is deliberately independent of the
// systemd module's systemctl hook.
var systemdProbeFn = func(unit string) error {
	out, err := exec.Command("systemctl", "is-active", unit).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl is-active %s: %v (%s)", unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

type healthWait struct{}

// NewHealthWait returns the health.wait module, a read-only readiness
// probe loop. Args:
//
//	{"type":"http|tcp|exec|systemd",
//	 "url"(http)/"addr"(tcp host:port)/"command"(exec argv)/"unit"(systemd),
//	 "period"(interval between probes, duration string, default "5s"),
//	 "timeout"(total wait budget, duration string, default "3m"),
//	 "failures"(consecutive failures tolerated before failing, default 3)}
//
// http passes on a 2xx GET response, tcp on a successful dial, exec on
// exit code 0, systemd on an active unit. It probes until one attempt
// succeeds, the failures threshold is reached, or the total timeout
// expires, emitting one line per failed attempt. Result:
// {"type","attempts":N}. Being read-only, it is also allowed in monitor
// mode.
func NewHealthWait() Module { return healthWait{} }

func (healthWait) Name() string { return "health.wait" }

func (healthWait) DefaultTimeout() time.Duration { return 3 * time.Minute }

type healthArgs struct {
	Type     string   `json:"type"`
	URL      string   `json:"url"`
	Addr     string   `json:"addr"`
	Command  []string `json:"command"`
	Unit     string   `json:"unit"`
	Period   string   `json:"period"`
	Timeout  string   `json:"timeout"`
	Failures int      `json:"failures"`
}

func (healthWait) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	var a healthArgs
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("health.wait: parse args: %w", err)
	}
	if a.Period == "" {
		a.Period = "5s"
	}
	if a.Timeout == "" {
		a.Timeout = "3m"
	}
	if a.Failures <= 0 {
		a.Failures = 3
	}
	period, err := time.ParseDuration(a.Period)
	if err != nil || period <= 0 {
		return nil, fmt.Errorf("health.wait: invalid period %q", a.Period)
	}
	timeout, err := time.ParseDuration(a.Timeout)
	if err != nil || timeout <= 0 {
		return nil, fmt.Errorf("health.wait: invalid timeout %q", a.Timeout)
	}
	probe, err := healthProbe(a)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(timeout)
	attempts := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("health.wait: %s not ready within %s (%d attempts)", a.Type, timeout, attempts)
		}
		attempts++
		// Bound each probe by the period and the remaining budget so a
		// hanging probe cannot overshoot the total timeout.
		probeCtx, cancel := context.WithTimeout(ctx, min(remaining, period))
		err := probe(probeCtx)
		cancel()
		if err == nil {
			if emit != nil {
				emit(fmt.Sprintf("health.wait: %s ready after %d attempt(s)", a.Type, attempts))
			}
			return json.Marshal(struct {
				Type     string `json:"type"`
				Attempts int    `json:"attempts"`
			}{Type: a.Type, Attempts: attempts})
		}
		if emit != nil {
			emit(fmt.Sprintf("health.wait: %s attempt %d failed: %v", a.Type, attempts, err))
		}
		// Success exits the loop, so every failure so far is consecutive.
		if attempts >= a.Failures {
			return nil, fmt.Errorf("health.wait: %s unhealthy after %d consecutive failures: %w", a.Type, attempts, err)
		}
		wait := min(period, time.Until(deadline))
		if wait <= 0 {
			continue // loop top reports the total timeout
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// healthProbe validates the type-specific args and returns the probe
// function for one attempt.
func healthProbe(a healthArgs) (func(context.Context) error, error) {
	switch a.Type {
	case "http":
		if a.URL == "" {
			return nil, fmt.Errorf("health.wait: url is required for type http")
		}
		client := &http.Client{}
		return func(ctx context.Context) error {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
			if err != nil {
				return err
			}
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
			if resp.StatusCode < 200 || resp.StatusCode > 299 {
				return fmt.Errorf("http status %d", resp.StatusCode)
			}
			return nil
		}, nil
	case "tcp":
		if a.Addr == "" {
			return nil, fmt.Errorf("health.wait: addr is required for type tcp")
		}
		var d net.Dialer
		return func(ctx context.Context) error {
			conn, err := d.DialContext(ctx, "tcp", a.Addr)
			if err != nil {
				return err
			}
			return conn.Close()
		}, nil
	case "exec":
		if len(a.Command) == 0 {
			return nil, fmt.Errorf("health.wait: command is required for type exec")
		}
		return func(ctx context.Context) error {
			out, err := exec.CommandContext(ctx, a.Command[0], a.Command[1:]...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%v (output: %s)", err, strings.TrimSpace(string(out)))
			}
			return nil
		}, nil
	case "systemd":
		if a.Unit == "" {
			return nil, fmt.Errorf("health.wait: unit is required for type systemd")
		}
		return func(ctx context.Context) error {
			return systemdProbeFn(a.Unit)
		}, nil
	default:
		return nil, fmt.Errorf("health.wait: unknown type %q (want http, tcp, exec or systemd)", a.Type)
	}
}
