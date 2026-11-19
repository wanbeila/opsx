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

// Package drift schedules read-only drift.check tasks against online,
// idle nodes and turns the mismatches into drift records. Accept stores
// the on-node content as a whole-file patch; overwrite redeploys the
// current package so the rendered file replaces the manual edit.
package drift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

const (
	minInterval   = 30 * time.Second
	driftMaxBytes = 262144
	recoveredBy   = "system"
	driftStepID   = "drift.check"
	driftModule   = "drift.check"
)

// ErrDriftNotOpen is returned by Accept and Overwrite when the record
// is no longer open.
var ErrDriftNotOpen = errors.New("drift is not open")

// ErrDriftNotAcceptable is returned by Accept when the stored content
// is not a whole file: a truncated read or a missing file.
var ErrDriftNotAcceptable = errors.New("drift cannot be accepted")

// Service detects configuration drift and applies an operator's choice
// to accept it as a patch or overwrite it with a redeploy.
type Service struct {
	store    *store.Store
	tasks    *task.Service
	sessions task.SessionLookup
	deps     *deployment.Service
	log      *slog.Logger

	// PollInterval is how often RunOnce re-reads a drift.check task
	// while waiting for it to finish. Tests set a few milliseconds.
	PollInterval time.Duration
}

// NewService creates a drift service. sessions decides which nodes are
// online; a nil lookup treats every node as offline. A nil logger falls
// back to slog.Default().
func NewService(st *store.Store, tasks *task.Service, sessions task.SessionLookup, deps *deployment.Service, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		store:        st,
		tasks:        tasks,
		sessions:     sessions,
		deps:         deps,
		log:          logger,
		PollInterval: 200 * time.Millisecond,
	}
}

// CheckNow runs one drift.check. An empty nodeID checks every online
// idle node (RunOnce). A named node is checked only when it is online
// and idle; the caller is responsible for running this off the request
// goroutine when the API has already answered 202.
func (s *Service) CheckNow(ctx context.Context, nodeID string) error {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return s.RunOnce(ctx)
	}
	if !s.online(nodeID) {
		return fmt.Errorf("node %s is offline", nodeID)
	}
	busy, err := s.busy(ctx, nodeID)
	if err != nil {
		return err
	}
	if busy {
		return fmt.Errorf("node %s has a task in progress", nodeID)
	}
	files, err := s.store.ListExpectedFiles(ctx, "", nodeID)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return nil
	}
	return s.checkNode(ctx, nodeID, files)
}

// RunOnce checks every online node that has expected files and no
// pending or running task. A mismatch becomes or refreshes an open
// drift record. An expected file that matches, and that still has an
// open record, is marked overwritten by "system" — the manual edit is
// gone.
func (s *Service) RunOnce(ctx context.Context) error {
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, node := range nodes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !s.online(node.ID) {
			continue
		}
		busy, err := s.busy(ctx, node.ID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if busy {
			continue
		}
		files, err := s.store.ListExpectedFiles(ctx, "", node.ID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if len(files) == 0 {
			continue
		}
		if err := s.checkNode(ctx, node.ID, files); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Start runs RunOnce on a ticker until ctx is cancelled. Intervals
// below 30s are raised to 30s.
func (s *Service) Start(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(clampInterval(interval))
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.RunOnce(ctx); err != nil && ctx.Err() == nil {
				s.log.Error("drift: scheduled check", "err", err)
			}
		}
	}
}

// List returns drift records matching the filter.
func (s *Service) List(ctx context.Context, filter store.DriftFilter) ([]store.DriftRecord, error) {
	return s.store.ListDriftRecords(ctx, filter)
}

// Get returns one drift record.
func (s *Service) Get(ctx context.Context, id string) (store.DriftRecord, error) {
	return s.store.GetDriftRecord(ctx, id)
}

// Accept turns an open drift into a whole-file patch of the actual
// content and marks the record accepted. Later deploys keep that content.
func (s *Service) Accept(ctx context.Context, driftID, operator string) error {
	rec, err := s.store.GetDriftRecord(ctx, driftID)
	if err != nil {
		return err
	}
	if rec.Status != store.DriftStatusOpen {
		return fmt.Errorf("%w: %s is %s", ErrDriftNotOpen, driftID, rec.Status)
	}
	if rec.Truncated || rec.ActualSHA == "" {
		return fmt.Errorf("%w: %s content is truncated or the file is missing", ErrDriftNotAcceptable, driftID)
	}
	if err := s.store.UpsertFilePatch(ctx, store.FilePatch{
		DeploymentID: rec.DeploymentID,
		Path:         rec.Path,
		Content:      rec.ActualContent,
		AcceptedBy:   operator,
		CreatedAt:    time.Now(),
	}); err != nil {
		return err
	}
	if err := s.store.UpsertExpectedFile(ctx, store.ExpectedFile{
		DeploymentID: rec.DeploymentID,
		NodeID:       rec.NodeID,
		Path:         rec.Path,
		SHA256:       rec.ActualSHA,
		UpdatedAt:    time.Now(),
	}); err != nil {
		return err
	}
	return s.store.UpdateDriftStatus(ctx, driftID, store.DriftStatusAccepted, operator)
}

// Overwrite redeploys the drift's deployment (same package, so the
// rendered file replaces the manual edit) and marks the record
// overwritten. The redeploy runs first: a failed deploy leaves the
// record open.
func (s *Service) Overwrite(ctx context.Context, driftID, operator string) error {
	rec, err := s.store.GetDriftRecord(ctx, driftID)
	if err != nil {
		return err
	}
	if rec.Status != store.DriftStatusOpen {
		return fmt.Errorf("%w: %s is %s", ErrDriftNotOpen, driftID, rec.Status)
	}
	if s.deps == nil {
		return fmt.Errorf("drift %s: deployment service is not configured", driftID)
	}
	if err := s.deps.Deploy(ctx, rec.DeploymentID); err != nil {
		return err
	}
	return s.store.UpdateDriftStatus(ctx, driftID, store.DriftStatusOverwritten, operator)
}

// Patches returns the accepted file patches of a deployment.
func (s *Service) Patches(ctx context.Context, depID string) ([]store.FilePatch, error) {
	return s.store.ListFilePatches(ctx, depID)
}

// DeletePatch removes one accepted patch. The next deploy renders the
// template again.
func (s *Service) DeletePatch(ctx context.Context, depID, path string) error {
	return s.store.DeleteFilePatch(ctx, depID, path)
}

func clampInterval(d time.Duration) time.Duration {
	if d < minInterval {
		return minInterval
	}
	return d
}

func (s *Service) online(nodeID string) bool {
	if s.sessions == nil {
		return false
	}
	_, ok := s.sessions.Session(nodeID)
	return ok
}

func (s *Service) busy(ctx context.Context, nodeID string) (bool, error) {
	pending, err := s.store.ListTasks(ctx, nodeID, store.TaskStatusPending)
	if err != nil {
		return false, err
	}
	if len(pending) > 0 {
		return true, nil
	}
	running, err := s.store.ListTasks(ctx, nodeID, store.TaskStatusRunning)
	if err != nil {
		return false, err
	}
	return len(running) > 0, nil
}

func (s *Service) checkNode(ctx context.Context, nodeID string, files []store.ExpectedFile) error {
	sort.Slice(files, func(i, j int) bool {
		if files[i].Path == files[j].Path {
			return files[i].DeploymentID < files[j].DeploymentID
		}
		return files[i].Path < files[j].Path
	})
	payload := make([]checkFile, 0, len(files))
	for _, f := range files {
		payload = append(payload, checkFile{Path: f.Path, SHA256: f.SHA256})
	}
	args, err := json.Marshal(struct {
		Files    []checkFile `json:"files"`
		MaxBytes int         `json:"max_bytes"`
	}{Files: payload, MaxBytes: driftMaxBytes})
	if err != nil {
		return err
	}
	step := &agentv1.Step{Id: driftStepID, Module: driftModule, Args: args}
	created, err := s.tasks.CreateWithPreflight(ctx, nodeID, driftInstance(nodeID), []*agentv1.Step{step}, nil, nil)
	if err != nil {
		return err
	}
	final, err := s.wait(ctx, created.ID)
	if err != nil {
		return err
	}
	if final.Status != store.TaskStatusSucceeded {
		return fmt.Errorf("drift check on %s ended %s", nodeID, final.Status)
	}
	return s.ingest(ctx, nodeID, files, created.ID)
}

func (s *Service) wait(ctx context.Context, taskID string) (store.Task, error) {
	interval := s.PollInterval
	if interval <= 0 {
		interval = 200 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		t, err := s.store.GetTask(ctx, taskID)
		if err != nil {
			return store.Task{}, err
		}
		switch t.Status {
		case store.TaskStatusSucceeded, store.TaskStatusFailed, store.TaskStatusCancelled:
			return t, nil
		}
		select {
		case <-ctx.Done():
			return store.Task{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

func (s *Service) ingest(ctx context.Context, nodeID string, files []store.ExpectedFile, taskID string) error {
	events, err := s.store.TaskEvents(ctx, taskID)
	if err != nil {
		return err
	}
	var raw []byte
	for _, ev := range events {
		if ev.Type == "step_succeeded" && len(ev.Result) > 0 {
			raw = ev.Result
		}
	}
	var parsed struct {
		Mismatches []struct {
			Path      string `json:"path"`
			Expected  string `json:"expected"`
			Actual    string `json:"actual"`
			Content   string `json:"content"`
			Truncated bool   `json:"truncated"`
		} `json:"mismatches"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return fmt.Errorf("drift: parse check result: %w", err)
		}
	}
	byPath := make(map[string]store.ExpectedFile, len(files))
	for _, f := range files {
		byPath[f.Path] = f
	}
	mismatched := make(map[string]struct{}, len(parsed.Mismatches))
	now := time.Now()
	for _, m := range parsed.Mismatches {
		f, ok := byPath[m.Path]
		if !ok {
			continue
		}
		mismatched[m.Path] = struct{}{}
		id, err := uuid.NewV7()
		if err != nil {
			return err
		}
		expected := m.Expected
		if expected == "" {
			expected = f.SHA256
		}
		if err := s.store.UpsertDrift(ctx, store.DriftRecord{
			ID:            id.String(),
			DeploymentID:  f.DeploymentID,
			NodeID:        nodeID,
			Path:          m.Path,
			ExpectedSHA:   expected,
			ActualSHA:     m.Actual,
			ActualContent: m.Content,
			Truncated:     m.Truncated,
			Status:        store.DriftStatusOpen,
			DetectedAt:    now,
		}); err != nil {
			return err
		}
	}
	open, err := s.store.ListDriftRecords(ctx, store.DriftFilter{NodeID: nodeID, Status: store.DriftStatusOpen})
	if err != nil {
		return err
	}
	for _, rec := range open {
		if _, bad := mismatched[rec.Path]; bad {
			continue
		}
		if _, watched := byPath[rec.Path]; !watched {
			continue
		}
		if err := s.store.UpdateDriftStatus(ctx, rec.ID, store.DriftStatusOverwritten, recoveredBy); err != nil {
			return err
		}
	}
	if len(raw) == 0 {
		return nil
	}
	for i := range parsed.Mismatches {
		parsed.Mismatches[i].Content = ""
	}
	cleared, err := json.Marshal(parsed)
	if err != nil {
		return err
	}
	return s.store.RedactTaskEventResults(ctx, taskID, cleared)
}

func driftInstance(nodeID string) string {
	short := nodeID
	if len(short) > 8 {
		short = short[:8]
	}
	return "drift-" + short
}

type checkFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
