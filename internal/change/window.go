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

// Package change decides whether a site is allowed to change right now.
// A manual freeze blocks every change, including an explicit override.
// A change window blocks changes outside its hours unless the caller
// carries WithOverride. Two-person approval is left to M4 RBAC.
package change

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

const (
	settingWindow = "change_window"
	settingFreeze = "change_freeze"

	// ErrOutsideWindow is the reason CheckOverride returns when the
	// current time is outside an enabled window and the context has no
	// override mark.
	outsideWindow = "变更窗口外，需 override"
)

type overrideKey struct{}

type environmentKey struct{}

// WithEnvironment marks ctx so Check uses that environment's window and
// freeze when those fields are set. An empty window or freeze falls back
// to the site settings. An empty name leaves the site settings in effect.
func WithEnvironment(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, environmentKey{}, strings.TrimSpace(name))
}

func environmentFrom(ctx context.Context) string {
	name, _ := ctx.Value(environmentKey{}).(string)
	return strings.TrimSpace(name)
}

// Decision is the outcome of Check. NeedsOverride is set only for a
// window miss; a freeze is a hard deny and an override does not clear it.
type Decision struct {
	Allowed       bool
	Reason        string
	NeedsOverride bool
}

type windowSetting struct {
	Enabled bool   `json:"enabled"`
	Days    []int  `json:"days"`
	Start   string `json:"start"`
	End     string `json:"end"`
}

type freezeSetting struct {
	Frozen bool   `json:"frozen"`
	Reason string `json:"reason"`
}

// WithOverride marks ctx so CheckOverride allows a change that is only
// outside the window. A freeze still rejects the call.
func WithOverride(ctx context.Context) context.Context {
	return context.WithValue(ctx, overrideKey{}, true)
}

func hasOverride(ctx context.Context) bool {
	v, _ := ctx.Value(overrideKey{}).(bool)
	return v
}

// Check reads the freeze and change window. When ctx carries
// WithEnvironment, a non-empty environment window or freeze replaces the
// site setting; an empty one keeps the site result. A missing setting
// allows the change. A malformed setting fails closed.
func Check(ctx context.Context, st *store.Store, now time.Time) Decision {
	freeze, window, err := loadEffective(ctx, st)
	if err != nil {
		return Decision{Reason: err.Error()}
	}
	if freeze.Frozen {
		reason := strings.TrimSpace(freeze.Reason)
		if reason == "" {
			reason = "变更已冻结"
		}
		return Decision{Reason: reason}
	}
	if window == nil || !window.Enabled {
		return Decision{Allowed: true}
	}
	if insideWindow(*window, now) {
		return Decision{Allowed: true}
	}
	return Decision{NeedsOverride: true, Reason: outsideWindow}
}

// loadEffective returns the freeze and window that apply to ctx. An
// environment value replaces the site value only when it is non-empty.
func loadEffective(ctx context.Context, st *store.Store) (freezeSetting, *windowSetting, error) {
	var envFreeze, envWindow string
	if name := environmentFrom(ctx); name != "" {
		env, err := st.GetEnvironment(ctx, name)
		if errors.Is(err, store.ErrEnvironmentNotFound) {
			return freezeSetting{}, nil, errors.New("环境不存在")
		}
		if err != nil {
			return freezeSetting{}, nil, err
		}
		envFreeze = strings.TrimSpace(env.FreezeJSON)
		envWindow = strings.TrimSpace(env.WindowJSON)
	}
	var freeze freezeSetting
	if envFreeze != "" {
		if err := json.Unmarshal([]byte(envFreeze), &freeze); err != nil {
			return freezeSetting{}, nil, fmt.Errorf("change_freeze: %w", err)
		}
	} else {
		var err error
		freeze, err = loadFreeze(ctx, st)
		if err != nil {
			return freezeSetting{}, nil, err
		}
	}
	if envWindow != "" {
		var window windowSetting
		if err := json.Unmarshal([]byte(envWindow), &window); err != nil {
			return freezeSetting{}, nil, fmt.Errorf("change_window: %w", err)
		}
		return freeze, &window, nil
	}
	window, err := loadWindow(ctx, st)
	if err != nil {
		return freezeSetting{}, nil, err
	}
	return freeze, window, nil
}

// CheckOverride is the gate used by deploy and product services. A freeze
// is returned even when ctx carries WithOverride. A window miss is
// returned only when the override mark is absent.
func CheckOverride(ctx context.Context, st *store.Store, now time.Time) error {
	d := Check(ctx, st, now)
	if d.Allowed {
		return nil
	}
	if d.NeedsOverride && hasOverride(ctx) {
		return nil
	}
	if d.Reason == "" {
		return errors.New("变更被拒绝")
	}
	return errors.New(d.Reason)
}

// ValidateStored checks a change_window or change_freeze value with the
// same types Check uses, and rejects clocks or weekdays that would make
// an enabled window fail closed. Other keys are ignored.
func ValidateStored(key, raw string) error {
	switch key {
	case settingWindow:
		var w windowSetting
		if err := json.Unmarshal([]byte(raw), &w); err != nil {
			return fmt.Errorf("change_window: %w", err)
		}
		for _, d := range w.Days {
			if d < 0 || d > 6 {
				return fmt.Errorf("change_window: day %d is outside 0..6", d)
			}
		}
		if w.Start != "" {
			if _, ok := clockMinutes(w.Start); !ok {
				return fmt.Errorf("change_window: start %q is not HH:MM", w.Start)
			}
		} else if w.Enabled {
			return fmt.Errorf("change_window: start is required when the window is enabled")
		}
		if w.End != "" {
			if _, ok := clockMinutes(w.End); !ok {
				return fmt.Errorf("change_window: end %q is not HH:MM", w.End)
			}
		} else if w.Enabled {
			return fmt.Errorf("change_window: end is required when the window is enabled")
		}
	case settingFreeze:
		var f freezeSetting
		if err := json.Unmarshal([]byte(raw), &f); err != nil {
			return fmt.Errorf("change_freeze: %w", err)
		}
	}
	return nil
}

func loadFreeze(ctx context.Context, st *store.Store) (freezeSetting, error) {
	raw, err := st.GetSetting(ctx, settingFreeze)
	if errors.Is(err, store.ErrNotFound) {
		return freezeSetting{}, nil
	}
	if err != nil {
		return freezeSetting{}, err
	}
	var f freezeSetting
	if err := json.Unmarshal([]byte(raw), &f); err != nil {
		return freezeSetting{}, fmt.Errorf("change_freeze: %w", err)
	}
	return f, nil
}

func loadWindow(ctx context.Context, st *store.Store) (*windowSetting, error) {
	raw, err := st.GetSetting(ctx, settingWindow)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var w windowSetting
	if err := json.Unmarshal([]byte(raw), &w); err != nil {
		return nil, fmt.Errorf("change_window: %w", err)
	}
	return &w, nil
}

// insideWindow reports whether now falls in the window. Hours may cross
// midnight (22:00–06:00). The end minute is exclusive. An empty days list
// means every weekday. Equal start and end means the window is closed.
func insideWindow(w windowSetting, now time.Time) bool {
	if len(w.Days) > 0 && !containsDay(w.Days, int(now.Weekday())) {
		return false
	}
	start, ok := clockMinutes(w.Start)
	if !ok {
		return false
	}
	end, ok := clockMinutes(w.End)
	if !ok {
		return false
	}
	if start == end {
		return false
	}
	mins := now.Hour()*60 + now.Minute()
	if start < end {
		return mins >= start && mins < end
	}
	return mins >= start || mins < end
}

func containsDay(days []int, day int) bool {
	for _, d := range days {
		if d == day {
			return true
		}
	}
	return false
}

func clockMinutes(hhmm string) (int, bool) {
	parts := strings.Split(hhmm, ":")
	if len(parts) != 2 {
		return 0, false
	}
	hour, err := strconv.Atoi(parts[0])
	if err != nil || hour < 0 || hour > 23 {
		return 0, false
	}
	min, err := strconv.Atoi(parts[1])
	if err != nil || min < 0 || min > 59 {
		return 0, false
	}
	return hour*60 + min, true
}
