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
	"encoding/json"
	"errors"
	"fmt"
)

// NodePolicySummary is the control-plane copy of an agent's local policy.
// It is a hint for approval: the agent re-reads its own policy file
// before it runs anything. GetNodePolicySummary reports false when the
// node has never reported one.
type NodePolicySummary struct {
	Mode              string   `json:"mode,omitempty"`
	Terminal          bool     `json:"terminal,omitempty"`
	PortForward       bool     `json:"port_forward,omitempty"`
	Scripts           bool     `json:"scripts,omitempty"`
	ReadonlyAllowlist []string `json:"readonly_allowlist,omitempty"`
}

func nodePolicySummaryKey(nodeID string) string {
	return "node.policy_summary." + nodeID
}

// SaveNodePolicySummary stores the agent's reported policy summary.
// The settings table already exists, so this does not need a migration.
func (s *Store) SaveNodePolicySummary(ctx context.Context, nodeID string, sum NodePolicySummary) error {
	blob, err := json.Marshal(sum)
	if err != nil {
		return fmt.Errorf("store: marshal policy summary %q: %w", nodeID, err)
	}
	if err := s.PutSetting(ctx, nodePolicySummaryKey(nodeID), string(blob)); err != nil {
		return err
	}
	return nil
}

// GetNodePolicySummary returns the stored summary. The bool is false when
// the node has never reported one.
func (s *Store) GetNodePolicySummary(ctx context.Context, nodeID string) (NodePolicySummary, bool, error) {
	val, err := s.GetSetting(ctx, nodePolicySummaryKey(nodeID))
	if errors.Is(err, ErrNotFound) {
		return NodePolicySummary{}, false, nil
	}
	if err != nil {
		return NodePolicySummary{}, false, err
	}
	var sum NodePolicySummary
	if err := json.Unmarshal([]byte(val), &sum); err != nil {
		return NodePolicySummary{}, false, fmt.Errorf("store: parse policy summary %q: %w", nodeID, err)
	}
	return sum, true, nil
}
