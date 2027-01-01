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
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// ErrDeploymentExists is returned when creating a deployment whose name
// is already taken by another deployment.
var ErrDeploymentExists = errors.New("deployment name already exists")

// Deployment node status values.
const (
	DeploymentNodeStatusPending    = "pending"
	DeploymentNodeStatusDeploying  = "deploying"
	DeploymentNodeStatusRunning    = "running"
	DeploymentNodeStatusStopped    = "stopped"
	DeploymentNodeStatusFailed     = "failed"
	DeploymentNodeStatusRolledBack = "rolled_back"
	DeploymentNodeStatusPushed     = "pushed"
	DeploymentNodeStatusUnknown    = "unknown"
)

// NodeInstalledApp is one application instance installed or pushed onto a node.
type NodeInstalledApp struct {
	DeploymentID    string
	Instance        string
	PackageID       string
	AppName         string
	CurrentVersion  string
	PreviousVersion string
	PendingVersion  string
	Runtime         string
	Status          string
	ReleaseDir      string
	Values          string
	UpdatedAt       time.Time
}

// DeploymentRecord is a deployment instance binding one package to a set
// of target nodes. Targets, Values, Bind and Rollout hold the JSON
// sections of the Deployment manifest verbatim. Runtime is "systemd" or
// "compose".
type DeploymentRecord struct {
	ID          string
	Name        string
	PackageID   string
	Runtime     string
	Targets     string // JSON {"group":...,"nodes":[...]}
	Values      string // JSON template values
	Bind        string // JSON port bindings
	Rollout     string // JSON {"batch":...,"max_failures":...}
	Replicas    int
	Environment string // empty on write means default
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// DeploymentNode is the rollout state of one node within a deployment.
// CurrentVersion/PreviousVersion track the release the node runs and the
// one it ran before; ReleaseDir/PreviousReleaseDir hold the matching
// on-node release directories (the rollback target of the current
// symlink). Status is pending|deploying|running|failed|rolled_back|unknown.
type DeploymentNode struct {
	DeploymentID       string
	NodeID             string
	CurrentVersion     string
	PreviousVersion    string
	Status             string
	ReleaseDir         string
	PreviousReleaseDir string
	LifecycleTaskID    string
	LifecycleAction    string
	LifecycleStatus    string
	PendingVersion     string
	UpdatedAt          time.Time
}

// PendingDelivery is a pushed candidate that has not been verified as the
// running release on one deployment node.
type PendingDelivery struct {
	DeploymentID   string
	NodeID         string
	PackageID      string
	Version        string
	ManifestSHA256 string
	ParamsRef      string
	CandidateDir   string
	CreatedAt      time.Time
}

// deploymentColumns is the canonical column list used by deployment
// queries; it must stay in sync with scanDeployment. "values" is quoted
// because it is a SQLite reserved word.
const deploymentColumns = `id, name, package_id, runtime, targets, "values", bind, rollout, replicas, created_at, updated_at, environment`

// Only task creation sets the binding. Rollout writes never copy it back.
const deploymentNodeColumns = `deployment_id, node_id, current_version, previous_version, status, release_dir, previous_release_dir, updated_at`

// deploymentNodeSelect joins read-only task progress for scanDeploymentNode.
const deploymentNodeSelect = `SELECT dn.deployment_id, dn.node_id, dn.current_version, dn.previous_version,
	dn.status, dn.release_dir, dn.previous_release_dir, dn.updated_at, dn.lifecycle_task_id,
	COALESCE(t.lifecycle_action, ''), COALESCE(t.status, ''), COALESCE(pd.version, '')
	FROM deployment_nodes dn LEFT JOIN tasks t ON t.id = dn.lifecycle_task_id
	LEFT JOIN pending_deliveries pd ON pd.deployment_id = dn.deployment_id AND pd.node_id = dn.node_id`

// CreateDeployment inserts a new deployment after checking name
// uniqueness inside the same transaction: if another deployment already
// uses the name, it returns ErrDeploymentExists.
func (s *Store) CreateDeployment(ctx context.Context, d DeploymentRecord) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: create deployment %q: %w", d.ID, err)
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM deployments WHERE name = ?`, d.Name).Scan(&exists); err != nil {
		return fmt.Errorf("store: create deployment %q: %w", d.ID, err)
	}
	if exists > 0 {
		return ErrDeploymentExists
	}
	envName, err := resolveEnvironment(ctx, tx, d.Environment)
	if err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO deployments (`+deploymentColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.Name, d.PackageID, d.Runtime, d.Targets, d.Values, d.Bind, d.Rollout, d.Replicas, d.CreatedAt.UnixMilli(), d.UpdatedAt.UnixMilli(), envName); err != nil {
		return fmt.Errorf("store: create deployment %q: %w", d.ID, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: create deployment %q: %w", d.ID, err)
	}
	return nil
}

// GetDeployment returns the deployment with the given id, or ErrNotFound.
func (s *Store) GetDeployment(ctx context.Context, id string) (DeploymentRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+deploymentColumns+` FROM deployments WHERE id = ?`, id)
	d, err := scanDeployment(row)
	if errors.Is(err, sql.ErrNoRows) {
		return DeploymentRecord{}, ErrNotFound
	}
	if err != nil {
		return DeploymentRecord{}, fmt.Errorf("store: get deployment %q: %w", id, err)
	}
	return d, nil
}

// GetDeploymentByName returns the deployment with the given unique instance
// name, or ErrNotFound.
func (s *Store) GetDeploymentByName(ctx context.Context, name string) (DeploymentRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+deploymentColumns+` FROM deployments WHERE name = ?`, name)
	d, err := scanDeployment(row)
	if errors.Is(err, sql.ErrNoRows) {
		return DeploymentRecord{}, ErrNotFound
	}
	if err != nil {
		return DeploymentRecord{}, fmt.Errorf("store: get deployment by name %q: %w", name, err)
	}
	return d, nil
}

// UpdateDeploymentTargets updates the JSON targets column of a deployment and
// refreshes updated_at.
func (s *Store) UpdateDeploymentTargets(ctx context.Context, id, targets string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE deployments SET targets = ?, updated_at = ? WHERE id = ?`,
		targets, time.Now().UnixMilli(), id)
	return checkUpdated(res, err, "update deployment targets", id)
}

// ListDeployments returns all deployments ordered newest first (ties
// broken by id descending so time-ordered UUIDv7s stay newest first).
func (s *Store) ListDeployments(ctx context.Context) ([]DeploymentRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+deploymentColumns+` FROM deployments ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, fmt.Errorf("store: list deployments: %w", err)
	}
	defer rows.Close()
	deployments := make([]DeploymentRecord, 0)
	for rows.Next() {
		d, err := scanDeployment(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list deployments: %w", err)
		}
		deployments = append(deployments, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list deployments: %w", err)
	}
	return deployments, nil
}

// DeleteDeployment removes the deployment and its per-node state in one
// transaction. It returns ErrNotFound when no deployment has the given id.
func (s *Store) DeleteDeployment(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: delete deployment %q: %w", id, err)
	}
	defer tx.Rollback()

	if err := deleteDeployment(ctx, tx, id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: delete deployment %q: %w", id, err)
	}
	return nil
}

func deleteDeployment(ctx context.Context, tx *sql.Tx, id string) error {
	res, err := tx.ExecContext(ctx, `DELETE FROM deployments WHERE id = ?`, id)
	if err := checkUpdated(res, err, "delete deployment", id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM deployment_nodes WHERE deployment_id = ?`, id); err != nil {
		return fmt.Errorf("store: delete deployment %q: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM pending_deliveries WHERE deployment_id = ?`, id); err != nil {
		return fmt.Errorf("store: delete deployment %q: %w", id, err)
	}
	for _, table := range []string{"expected_files", "drift_records", "file_patches", "scrape_targets"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE deployment_id = ?`, id); err != nil {
			return fmt.Errorf("store: delete deployment %q: %w", id, err)
		}
	}
	return nil
}

// BeginSSHLifecycle advances the target snapshot before issuing a remote
// command. A newer operation or rollout invalidates the result without
// holding a transaction or a task lock across SSH.
func (s *Store) BeginSSHLifecycle(ctx context.Context, n DeploymentNode) (DeploymentNode, error) {
	previous := n.UpdatedAt.UnixMilli()
	next := max(time.Now().UnixMilli(), previous+1)
	res, err := s.db.ExecContext(ctx, `UPDATE deployment_nodes SET updated_at = ?, lifecycle_task_id = ''
		WHERE deployment_id = ? AND node_id = ? AND updated_at = ? AND lifecycle_task_id = ?
		AND NOT EXISTS (SELECT 1 FROM tasks WHERE id = deployment_nodes.lifecycle_task_id AND status IN (?, ?))`,
		next, n.DeploymentID, n.NodeID, previous, n.LifecycleTaskID, TaskStatusPending, TaskStatusRunning)
	if err := checkUpdated(res, err, "begin SSH lifecycle", n.NodeID); err != nil {
		return DeploymentNode{}, err
	}
	n.UpdatedAt = time.UnixMilli(next)
	n.LifecycleTaskID, n.LifecycleAction, n.LifecycleStatus = "", "", ""
	return n, nil
}

// CompleteSSHLifecycle records a synchronous result for the snapshot
// returned by BeginSSHLifecycle.
func (s *Store) CompleteSSHLifecycle(ctx context.Context, n DeploymentNode, action string) (string, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	status, deleted, err := s.applyLifecycleSuccess(ctx, tx, n, action, time.Now())
	if err != nil {
		return "", false, err
	}
	if err := tx.Commit(); err != nil {
		return "", false, err
	}
	return status, deleted, nil
}

// applyLifecycleSuccess checks the Agent binding or SSH snapshot. It
// returns the new node status and whether the deployment was removed.
func (s *Store) applyLifecycleSuccess(ctx context.Context, tx *sql.Tx, n DeploymentNode, action string, now time.Time) (string, bool, error) {
	deploymentID, nodeID, taskID := n.DeploymentID, n.NodeID, n.LifecycleTaskID
	// Serialize results for this deployment before reading its current
	// targets. SQLite uses a single connection.
	query := `SELECT d.targets, dn.updated_at FROM deployments d JOIN deployment_nodes dn ON dn.deployment_id = d.id
		WHERE d.id = ? AND dn.node_id = ? AND dn.lifecycle_task_id = ?`
	if _, pg := s.db.Driver().(pgDialectDriver); pg {
		query += " FOR UPDATE"
	}
	var raw string
	var updatedAt int64
	err := tx.QueryRowContext(ctx, query, deploymentID, nodeID, taskID).Scan(&raw, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		if taskID != "" {
			// A replacement task or deployment owns the node now. Only
			// the original task's own status can change.
			return "", false, nil
		}
		return "", false, ErrNotFound
	}
	if err != nil {
		return "", false, err
	}
	if taskID == "" && updatedAt != n.UpdatedAt.UnixMilli() {
		return "", false, ErrNotFound
	}
	if action != "uninstall" {
		status := DeploymentNodeStatusRunning
		if action == "stop" {
			status = DeploymentNodeStatusStopped
		}
		res, err := tx.ExecContext(ctx, `UPDATE deployment_nodes SET status = ?, updated_at = ?
			WHERE deployment_id = ? AND node_id = ? AND lifecycle_task_id = ?`, status, max(now.UnixMilli(), updatedAt+1), deploymentID, nodeID, taskID)
		return status, false, checkUpdated(res, err, "update lifecycle node", nodeID)
	}

	res, err := tx.ExecContext(ctx, `DELETE FROM deployment_nodes
		WHERE deployment_id = ? AND node_id = ? AND lifecycle_task_id = ?`, deploymentID, nodeID, taskID)
	if err := checkUpdated(res, err, "uninstall node", nodeID); err != nil {
		return "", false, err
	}

	var remaining int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM deployment_nodes WHERE deployment_id = ?`, deploymentID).Scan(&remaining); err != nil {
		return "", false, err
	}
	if remaining == 0 {
		return "uninstalled", true, deleteDeployment(ctx, tx, deploymentID)
	}
	var targets struct {
		Group string   `json:"group,omitempty"`
		Nodes []string `json:"nodes,omitempty"`
	}
	if err := json.Unmarshal([]byte(raw), &targets); err != nil {
		return "", false, err
	}
	targets.Nodes = slices.DeleteFunc(targets.Nodes, func(id string) bool { return id == nodeID })
	updated, err := json.Marshal(targets)
	if err != nil {
		return "", false, err
	}
	res, err = tx.ExecContext(ctx, `UPDATE deployments SET targets = ?, updated_at = ? WHERE id = ?`, string(updated), now.UnixMilli(), deploymentID)
	return "uninstalled", false, checkUpdated(res, err, "update deployment targets", deploymentID)
}

// UpdateDeploymentPackage rebinds the deployment to a new package (after
// a successful upgrade) and refreshes updated_at. It returns ErrNotFound
// when no deployment has the given id.
func (s *Store) UpdateDeploymentPackage(ctx context.Context, id, packageID string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE deployments SET package_id = ?, updated_at = ? WHERE id = ?`,
		packageID, time.Now().UnixMilli(), id)
	return checkUpdated(res, err, "update deployment package", id)
}

// UpdateDeploymentValues replaces the deployment's stored values section
// (used to merge upgrade-time parameter overrides before an upgrade) and
// refreshes updated_at. It returns ErrNotFound when no deployment has the
// given id.
func (s *Store) UpdateDeploymentValues(ctx context.Context, id, values string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE deployments SET "values" = ?, updated_at = ? WHERE id = ?`,
		values, time.Now().UnixMilli(), id)
	return checkUpdated(res, err, "update deployment values", id)
}

// UpsertDeploymentNode inserts or replaces the rollout state of one node
// within a deployment, keyed by (deployment_id, node_id). An empty Status
// defaults to pending. Advance updated_at even within one millisecond so
// an in-flight SSH result cannot affect the replacement.
func (s *Store) UpsertDeploymentNode(ctx context.Context, n DeploymentNode) error {
	if n.Status == "" {
		n.Status = DeploymentNodeStatusPending
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO deployment_nodes (`+deploymentNodeColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(deployment_id, node_id) DO UPDATE SET
		   lifecycle_task_id = '',
		   current_version = excluded.current_version,
		   previous_version = excluded.previous_version,
		   status = excluded.status,
		   release_dir = excluded.release_dir,
		   previous_release_dir = excluded.previous_release_dir,
		   updated_at = CASE WHEN deployment_nodes.updated_at >= excluded.updated_at
			 THEN deployment_nodes.updated_at + 1 ELSE excluded.updated_at END`,
		n.DeploymentID, n.NodeID, n.CurrentVersion, n.PreviousVersion, n.Status, n.ReleaseDir, n.PreviousReleaseDir, n.UpdatedAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: upsert deployment node %q/%q: %w", n.DeploymentID, n.NodeID, err)
	}
	return nil
}

// GetDeploymentNode returns the rollout state of one node within a
// deployment, or ErrNotFound.
func (s *Store) GetDeploymentNode(ctx context.Context, deploymentID, nodeID string) (DeploymentNode, error) {
	row := s.db.QueryRowContext(ctx,
		deploymentNodeSelect+` WHERE dn.deployment_id = ? AND dn.node_id = ?`,
		deploymentID, nodeID)
	n, err := scanDeploymentNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return DeploymentNode{}, ErrNotFound
	}
	if err != nil {
		return DeploymentNode{}, fmt.Errorf("store: get deployment node %q/%q: %w", deploymentID, nodeID, err)
	}
	return n, nil
}

// ListDeploymentNodes returns the per-node state of a deployment ordered
// by node id.
func (s *Store) ListDeploymentNodes(ctx context.Context, deploymentID string) ([]DeploymentNode, error) {
	rows, err := s.db.QueryContext(ctx,
		deploymentNodeSelect+` WHERE dn.deployment_id = ? ORDER BY dn.node_id`,
		deploymentID)
	if err != nil {
		return nil, fmt.Errorf("store: list deployment nodes %q: %w", deploymentID, err)
	}
	defer rows.Close()
	nodes := make([]DeploymentNode, 0)
	for rows.Next() {
		n, err := scanDeploymentNode(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list deployment nodes %q: %w", deploymentID, err)
		}
		nodes = append(nodes, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list deployment nodes %q: %w", deploymentID, err)
	}
	return nodes, nil
}

// ListDeploymentNodesByStatus returns rollout rows in one status.
func (s *Store) ListDeploymentNodesByStatus(ctx context.Context, status string) ([]DeploymentNode, error) {
	rows, err := s.db.QueryContext(ctx,
		deploymentNodeSelect+` WHERE dn.status = ? ORDER BY dn.node_id`, status)
	if err != nil {
		return nil, fmt.Errorf("store: list deployment nodes status %q: %w", status, err)
	}
	defer rows.Close()
	nodes := make([]DeploymentNode, 0)
	for rows.Next() {
		n, err := scanDeploymentNode(rows)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list deployment nodes status %q: %w", status, err)
	}
	return nodes, nil
}

// ListNodeInstalledApps returns all deployed/pushed application instances on a
// given node, ordered most recently updated first.
func (s *Store) ListNodeInstalledApps(ctx context.Context, nodeID string) ([]NodeInstalledApp, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT dn.deployment_id, d.name, d.package_id, COALESCE(p.name, d.name),
		       dn.current_version, dn.previous_version, COALESCE(pd.version, ''), d.runtime, dn.status,
		       dn.release_dir, d."values", dn.updated_at
		  FROM deployment_nodes dn
		  JOIN deployments d ON d.id = dn.deployment_id
		  LEFT JOIN packages p ON p.id = d.package_id
		  LEFT JOIN pending_deliveries pd ON pd.deployment_id = dn.deployment_id AND pd.node_id = dn.node_id
		 WHERE dn.node_id = ?
		 ORDER BY dn.updated_at DESC, d.name`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("store: list node installed apps %q: %w", nodeID, err)
	}
	defer rows.Close()
	out := make([]NodeInstalledApp, 0)
	for rows.Next() {
		var item NodeInstalledApp
		var updatedAt int64
		if err := rows.Scan(
			&item.DeploymentID, &item.Instance, &item.PackageID, &item.AppName,
			&item.CurrentVersion, &item.PreviousVersion, &item.PendingVersion, &item.Runtime, &item.Status,
			&item.ReleaseDir, &item.Values, &updatedAt,
		); err != nil {
			return nil, fmt.Errorf("store: scan node installed app: %w", err)
		}
		item.UpdatedAt = time.UnixMilli(updatedAt)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list node installed apps %q: %w", nodeID, err)
	}
	return out, nil
}

// ListAllInstalledApps returns all (node, deployment) installed records across
// the fleet for catalog summary aggregation.
func (s *Store) ListAllInstalledApps(ctx context.Context) ([]struct {
	NodeID   string
	Hostname string
	NodeInstalledApp
}, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT dn.node_id, COALESCE(n.hostname, dn.node_id),
		       dn.deployment_id, d.name, d.package_id, COALESCE(p.name, d.name),
		       dn.current_version, dn.previous_version, COALESCE(pd.version, ''), d.runtime, dn.status,
		       dn.release_dir, d."values", dn.updated_at
		  FROM deployment_nodes dn
		  JOIN deployments d ON d.id = dn.deployment_id
		  LEFT JOIN packages p ON p.id = d.package_id
		  LEFT JOIN nodes n ON n.id = dn.node_id
		  LEFT JOIN pending_deliveries pd ON pd.deployment_id = dn.deployment_id AND pd.node_id = dn.node_id
		 ORDER BY dn.updated_at DESC, dn.node_id`)
	if err != nil {
		return nil, fmt.Errorf("store: list all installed apps: %w", err)
	}
	defer rows.Close()
	out := make([]struct {
		NodeID   string
		Hostname string
		NodeInstalledApp
	}, 0)
	for rows.Next() {
		var row struct {
			NodeID   string
			Hostname string
			NodeInstalledApp
		}
		var updatedAt int64
		if err := rows.Scan(
			&row.NodeID, &row.Hostname,
			&row.DeploymentID, &row.Instance, &row.PackageID, &row.AppName,
			&row.CurrentVersion, &row.PreviousVersion, &row.PendingVersion, &row.Runtime, &row.Status,
			&row.ReleaseDir, &row.Values, &updatedAt,
		); err != nil {
			return nil, fmt.Errorf("store: scan installed app: %w", err)
		}
		row.UpdatedAt = time.UnixMilli(updatedAt)
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list all installed apps: %w", err)
	}
	return out, nil
}

// DeleteDeploymentNode removes a single node's rollout state from a deployment.
func (s *Store) DeleteDeploymentNode(ctx context.Context, deploymentID, nodeID string) error {
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM pending_deliveries WHERE deployment_id = ? AND node_id = ?`,
		deploymentID, nodeID); err != nil {
		return fmt.Errorf("store: delete pending delivery %q/%q: %w", deploymentID, nodeID, err)
	}
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM deployment_nodes WHERE deployment_id = ? AND node_id = ?`,
		deploymentID, nodeID); err != nil {
		return fmt.Errorf("store: delete deployment node %q/%q: %w", deploymentID, nodeID, err)
	}
	return nil
}

// UpsertPendingDelivery stores or replaces the candidate record for one
// deployment node.
func (s *Store) UpsertPendingDelivery(ctx context.Context, p PendingDelivery) error {
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO pending_deliveries (
			deployment_id, node_id, package_id, version, manifest_sha256, params_ref, candidate_dir, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(deployment_id, node_id) DO UPDATE SET
			package_id = excluded.package_id,
			version = excluded.version,
			manifest_sha256 = excluded.manifest_sha256,
			params_ref = excluded.params_ref,
			candidate_dir = excluded.candidate_dir,
			created_at = excluded.created_at`,
		p.DeploymentID, p.NodeID, p.PackageID, p.Version, p.ManifestSHA256, p.ParamsRef, p.CandidateDir, p.CreatedAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: upsert pending delivery %q/%q: %w", p.DeploymentID, p.NodeID, err)
	}
	return nil
}

// GetPendingDelivery returns the candidate record for one deployment node.
func (s *Store) GetPendingDelivery(ctx context.Context, deploymentID, nodeID string) (PendingDelivery, error) {
	var p PendingDelivery
	var createdAt int64
	err := s.db.QueryRowContext(ctx, `
		SELECT deployment_id, node_id, package_id, version, manifest_sha256, params_ref, candidate_dir, created_at
		  FROM pending_deliveries WHERE deployment_id = ? AND node_id = ?`,
		deploymentID, nodeID).Scan(
		&p.DeploymentID, &p.NodeID, &p.PackageID, &p.Version, &p.ManifestSHA256, &p.ParamsRef, &p.CandidateDir, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return PendingDelivery{}, ErrNotFound
	}
	if err != nil {
		return PendingDelivery{}, fmt.Errorf("store: get pending delivery %q/%q: %w", deploymentID, nodeID, err)
	}
	p.CreatedAt = time.UnixMilli(createdAt)
	return p, nil
}

// DeletePendingDelivery removes the candidate record for one deployment node.
func (s *Store) DeletePendingDelivery(ctx context.Context, deploymentID, nodeID string) error {
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM pending_deliveries WHERE deployment_id = ? AND node_id = ?`,
		deploymentID, nodeID); err != nil {
		return fmt.Errorf("store: delete pending delivery %q/%q: %w", deploymentID, nodeID, err)
	}
	return nil
}

// UpdateDeploymentNodeStatusIfDeploying updates a node's rollout status for
// the named deployment when it is currently in "deploying" state. Used when a
// background deploy task completes asynchronously.
func (s *Store) UpdateDeploymentNodeStatusIfDeploying(ctx context.Context, instanceName, nodeID, nextStatus string, now time.Time) error {
	if instanceName == "" || nodeID == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE deployment_nodes
		   SET status = ?, updated_at = CASE WHEN updated_at >= ? THEN updated_at + 1 ELSE ? END
		 WHERE node_id = ?
		   AND status = ?
		   AND deployment_id IN (SELECT id FROM deployments WHERE name = ?)`,
		nextStatus, now.UnixMilli(), now.UnixMilli(), nodeID, DeploymentNodeStatusDeploying, instanceName)
	if err != nil {
		return fmt.Errorf("store: update deployment node status %q/%q: %w", instanceName, nodeID, err)
	}
	return nil
}

// scanDeployment decodes one deployments row. It accepts both *sql.Row
// and *sql.Rows.
func scanDeployment(row interface{ Scan(dest ...any) error }) (DeploymentRecord, error) {
	var d DeploymentRecord
	var createdAt, updatedAt int64
	err := row.Scan(&d.ID, &d.Name, &d.PackageID, &d.Runtime, &d.Targets, &d.Values, &d.Bind, &d.Rollout, &d.Replicas, &createdAt, &updatedAt, &d.Environment)
	if err != nil {
		return DeploymentRecord{}, err
	}
	d.CreatedAt = time.UnixMilli(createdAt)
	d.UpdatedAt = time.UnixMilli(updatedAt)
	return d, nil
}

// scanDeploymentNode decodes one deployment_nodes row. It accepts both
// *sql.Row and *sql.Rows.
func scanDeploymentNode(row interface{ Scan(dest ...any) error }) (DeploymentNode, error) {
	var n DeploymentNode
	var updatedAt int64
	err := row.Scan(&n.DeploymentID, &n.NodeID, &n.CurrentVersion, &n.PreviousVersion, &n.Status, &n.ReleaseDir, &n.PreviousReleaseDir, &updatedAt, &n.LifecycleTaskID, &n.LifecycleAction, &n.LifecycleStatus, &n.PendingVersion)
	if err != nil {
		return DeploymentNode{}, err
	}
	n.UpdatedAt = time.UnixMilli(updatedAt)
	return n, nil
}
