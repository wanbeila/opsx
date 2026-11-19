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

// Package metrics turns rendered package scrape declarations into agent
// reload calls. Host collection and the TSDB stay where they are.
package metrics

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// RenderScrapeURL builds a loopback scrape URL from an already rendered
// port and path. An empty path becomes /metrics. The port must be a
// decimal integer from 1 to 65535, and a non-empty path must start with /.
func RenderScrapeURL(port, path string) (string, error) {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("metrics: scrape port %q is not in 1..65535", port)
	}
	if path == "" {
		path = "/metrics"
	}
	if len(path) == 0 || path[0] != '/' {
		return "", fmt.Errorf("metrics: scrape path %q must start with /", path)
	}
	return fmt.Sprintf("http://127.0.0.1:%d%s", n, path), nil
}

// ScrapeJob is the companion name when the package names an exporter,
// otherwise the package name.
func ScrapeJob(packageName, companion string) string {
	if companion != "" {
		return companion
	}
	return packageName
}

// Sync pushes a node's stored scrape targets to its live agent. A missing
// session or a failed RPC is logged and does not fail the caller.
type Sync struct {
	store    *store.Store
	sessions task.SessionLookup
	log      *slog.Logger
}

// NewSync binds the store and the session lookup used to reach agents.
func NewSync(st *store.Store, sessions task.SessionLookup, logger *slog.Logger) *Sync {
	if logger == nil {
		logger = slog.Default()
	}
	return &Sync{store: st, sessions: sessions, log: logger}
}

// Push sends the node's current target set. Offline nodes and RPC errors
// leave the stored rows in place and return nil.
func (s *Sync) Push(ctx context.Context, nodeID string) error {
	if s == nil || s.sessions == nil {
		return nil
	}
	rows, err := s.store.ListScrapeTargetsByNode(ctx, nodeID)
	if err != nil {
		s.log.Warn("metrics: list scrape targets", "node", nodeID, "err", err)
		return nil
	}
	sess, ok := s.sessions.Session(nodeID)
	if !ok {
		s.log.Info("metrics: node offline, scrape targets stay stored", "node", nodeID)
		return nil
	}
	msg := &agentv1.ScrapeTargets{Targets: make([]*agentv1.ScrapeTarget, 0, len(rows))}
	for _, row := range rows {
		msg.Targets = append(msg.Targets, &agentv1.ScrapeTarget{
			Id: row.ID, Url: row.URL, Job: row.Job, Instance: row.Instance,
			Version: row.Version, IntervalSeconds: int32(row.IntervalSeconds),
		})
	}
	if _, err := sess.AgentClient().ReloadScrapeTargets(ctx, msg); err != nil {
		s.log.Warn("metrics: reload scrape targets", "node", nodeID, "err", err)
	}
	return nil
}
