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

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

// NodeUpgradeFunc dispatches an agent binary upgrade to one live node.
type NodeUpgradeFunc func(ctx context.Context, node store.Node, artifactID string) error

// AgentStageFunc replaces one node's binary. The control plane passes
// agent.Stage here. api does not import agent: agent tests already import
// the server, which imports this package.
type AgentStageFunc func(ctx context.Context, currentPath, nextPath string, sigOK bool, now time.Time) error

// AgentUpgradeNode is one server in an agent upgrade. SigOK is the
// signature result for that node's package. CurrentPath is the binary
// that Stage may replace; NextPath is the new binary.
type AgentUpgradeNode struct {
	ID          string
	CurrentPath string
	NextPath    string
	SigOK       bool
}

// AgentUpgrader runs a human-started, batched agent upgrade. Advance only
// moves the injected clock. No binary changes until Start, which is what
// POST /api/v1/agents/upgrade calls.
type AgentUpgrader struct {
	mu       sync.Mutex
	now      func() time.Time
	stage    AgentStageFunc
	nodes    []AgentUpgradeNode
	state    map[string]string
	st       *store.Store
	dispatch NodeUpgradeFunc
}

// NewAgentUpgrader returns an upgrader that reads the time from now and
// stages binaries with stage. A nil now uses time.Now. A nil stage makes
// Start refuse to run unless SetStoreAndDispatcher is configured.
func NewAgentUpgrader(now func() time.Time, stage AgentStageFunc) *AgentUpgrader {
	if now == nil {
		now = time.Now
	}
	return &AgentUpgrader{now: now, stage: stage, state: map[string]string{}}
}

// SetStoreAndDispatcher configures dynamic production target resolution from st
// and remote per-node upgrade execution via dispatch. Static nodes set via
// SetNodes still take precedence (used by unit tests).
func (u *AgentUpgrader) SetStoreAndDispatcher(st *store.Store, dispatch NodeUpgradeFunc) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.st = st
	u.dispatch = dispatch
}

// SetNodes replaces the servers that a later Start will upgrade, in batch
// order. It does not start an upgrade.
func (u *AgentUpgrader) SetNodes(nodes []AgentUpgradeNode) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.nodes = append([]AgentUpgradeNode(nil), nodes...)
}

// Advance moves the clock. It does not stage a binary or change any
// node's upgrade state.
func (u *AgentUpgrader) Advance(now time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	frozen := now
	u.now = func() time.Time { return frozen }
}

// State returns the upgrade state of a node. An empty string means the
// node has not entered an upgrade.
func (u *AgentUpgrader) State(id string) string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.state[id]
}

func (u *AgentUpgrader) setState(id, state string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.state == nil {
		u.state = map[string]string{}
	}
	u.state[id] = state
}

// AgentUpgradeResult is what Start reports after a requested upgrade.
// Stopped means a batch exceeded max_failures and later batches were not
// touched. Status is "stopped" in that case and "completed" otherwise.
type AgentUpgradeResult struct {
	Status  string
	Stopped bool
	Failed  int
}

// Start upgrades the registered nodes in batches of batch. Each node is
// staged through the injected Stage function and the injected clock. When
// a batch's failures exceed maxFailures, later batches are left untouched.
// No registered nodes is an error: the call must not look like success.
func (u *AgentUpgrader) Start(ctx context.Context, artifactID string, batch, maxFailures int) (AgentUpgradeResult, error) {
	if strings.TrimSpace(artifactID) == "" {
		return AgentUpgradeResult{}, errors.New("artifact_id is required")
	}
	if batch <= 0 {
		return AgentUpgradeResult{}, errors.New("batch must be positive")
	}
	if maxFailures < 0 {
		return AgentUpgradeResult{}, errors.New("max_failures must be >= 0")
	}

	u.mu.Lock()
	nodes := append([]AgentUpgradeNode(nil), u.nodes...)
	now := u.now()
	stage := u.stage
	st := u.st
	dispatch := u.dispatch
	u.mu.Unlock()

	// Production remote-dispatch path when no static test nodes are pinned.
	if len(nodes) == 0 && st != nil && dispatch != nil {
		if _, err := st.GetArtifactMeta(ctx, strings.TrimSpace(artifactID)); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return AgentUpgradeResult{}, fmt.Errorf("artifact %q not found in artifact store", artifactID)
			}
			return AgentUpgradeResult{}, fmt.Errorf("lookup artifact %q: %w", artifactID, err)
		}
		allNodes, err := st.ListNodes(ctx)
		if err != nil {
			return AgentUpgradeResult{}, fmt.Errorf("list nodes: %w", err)
		}
		var targets []store.Node
		for _, n := range allNodes {
			if n.AccessMode == store.AccessModeSSH || n.Status != store.StatusOnline {
				continue
			}
			targets = append(targets, n)
		}
		if len(targets) == 0 {
			return AgentUpgradeResult{}, errors.New("no online agent nodes to upgrade")
		}
		return u.runBatches(ctx, len(targets), batch, maxFailures, func(idx int) (string, error) {
			n := targets[idx]
			return n.ID, dispatch(ctx, n, strings.TrimSpace(artifactID))
		})
	}

	if len(nodes) == 0 {
		return AgentUpgradeResult{}, errors.New("no upgrade targets")
	}
	if stage == nil {
		return AgentUpgradeResult{}, errors.New("agent stage is not configured")
	}
	return u.runBatches(ctx, len(nodes), batch, maxFailures, func(idx int) (string, error) {
		node := nodes[idx]
		return node.ID, stage(ctx, node.CurrentPath, node.NextPath, node.SigOK, now)
	})
}

func (u *AgentUpgrader) runBatches(ctx context.Context, total, batch, maxFailures int, runOne func(idx int) (string, error)) (AgentUpgradeResult, error) {
	failed := 0
	stopped := false
	for i := 0; i < total; i += batch {
		if err := ctx.Err(); err != nil {
			return AgentUpgradeResult{}, err
		}
		end := i + batch
		if end > total {
			end = total
		}
		failures := 0
		for j := i; j < end; j++ {
			id, err := runOne(j)
			if err != nil {
				if id != "" {
					u.setState(id, "failed")
				}
				failures++
				failed++
				continue
			}
			if id != "" {
				u.setState(id, "upgraded")
			}
		}
		if failures > maxFailures {
			stopped = true
			break
		}
	}
	status := "completed"
	if stopped {
		status = "stopped"
	}
	return AgentUpgradeResult{Status: status, Stopped: stopped, Failed: failed}, nil
}

type agentUpgradeRequest struct {
	ArtifactID  string `json:"artifact_id"`
	Batch       int    `json:"batch"`
	MaxFailures int    `json:"max_failures"`
}

// agentUpgradeHandler serves POST /api/v1/agents/upgrade. The caller must
// already be allowed node.write. A nil upgrader reports 501.
func agentUpgradeHandler(u *AgentUpgrader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if u == nil {
			writeError(w, http.StatusNotImplemented, "agent upgrade not configured")
			return
		}
		var req agentUpgradeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		result, err := u.Start(r.Context(), req.ArtifactID, req.Batch, req.MaxFailures)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  result.Status,
			"stopped": result.Stopped,
			"failed":  result.Failed,
		})
	}
}
