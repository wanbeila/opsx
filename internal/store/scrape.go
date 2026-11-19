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
	"fmt"
)

// ScrapeTarget is one rendered localhost scrape URL for a deployment on
// a node. The agent replaces its whole set when these rows change.
type ScrapeTarget struct {
	ID              string
	DeploymentID    string
	NodeID          string
	Job             string
	Instance        string
	Version         string
	URL             string
	IntervalSeconds int
}

// ReplaceScrapeTargets deletes every target for one deployment on one
// node and inserts the given rows. Targets of other nodes are left
// alone. An empty slice clears the node.
func (s *Store) ReplaceScrapeTargets(ctx context.Context, deploymentID, nodeID string, targets []ScrapeTarget) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: replace scrape targets %q/%q: %w", deploymentID, nodeID, err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM scrape_targets WHERE deployment_id = ? AND node_id = ?`,
		deploymentID, nodeID); err != nil {
		return fmt.Errorf("store: replace scrape targets %q/%q: %w", deploymentID, nodeID, err)
	}
	for _, t := range targets {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO scrape_targets (id, deployment_id, node_id, job, instance, version, url, interval_seconds)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			t.ID, t.DeploymentID, t.NodeID, t.Job, t.Instance, t.Version, t.URL, t.IntervalSeconds); err != nil {
			return fmt.Errorf("store: replace scrape targets %q/%q: %w", deploymentID, nodeID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: replace scrape targets %q/%q: %w", deploymentID, nodeID, err)
	}
	return nil
}

// ListScrapeTargetsByNode returns the rendered targets for one node in
// insertion order.
func (s *Store) ListScrapeTargetsByNode(ctx context.Context, nodeID string) ([]ScrapeTarget, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, deployment_id, node_id, job, instance, version, url, interval_seconds
		 FROM scrape_targets WHERE node_id = ? ORDER BY rowid`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("store: list scrape targets %q: %w", nodeID, err)
	}
	defer rows.Close()
	out := []ScrapeTarget{}
	for rows.Next() {
		var t ScrapeTarget
		if err := rows.Scan(&t.ID, &t.DeploymentID, &t.NodeID, &t.Job, &t.Instance, &t.Version, &t.URL, &t.IntervalSeconds); err != nil {
			return nil, fmt.Errorf("store: list scrape targets %q: %w", nodeID, err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list scrape targets %q: %w", nodeID, err)
	}
	return out, nil
}

// DeleteScrapeTargetsByDeployment removes every rendered target of one
// deployment. DeleteDeployment does the same delete inside its own
// transaction.
func (s *Store) DeleteScrapeTargetsByDeployment(ctx context.Context, deploymentID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM scrape_targets WHERE deployment_id = ?`, deploymentID); err != nil {
		return fmt.Errorf("store: delete scrape targets %q: %w", deploymentID, err)
	}
	return nil
}
