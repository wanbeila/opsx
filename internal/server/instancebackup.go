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

package server

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/instancebackup"
)

func (s *Server) newInstanceBackupService() *instancebackup.Service {
	return instancebackup.New(s.store, s.instanceBackupOptions())
}

func (s *Server) instanceBackupOptions() instancebackup.Options {
	dataDir := s.opts.DataDir
	return instancebackup.Options{
		LeaderContext:  s.backupLeaderContext,
		RegisterCancel: s.tasks.RegisterLocalCancel,
		Resolve:        s.resolvePostgresBackupSource,
		Dump:           s.dumpPostgres,
		CheckDump:      s.checkPostgresDump,
		RestoreNew:     s.restorePostgres,
		ArchiveRoot:    filepath.Join(dataDir, instancebackup.PostgresDestination),
		SameDisk: func(dest string) bool {
			return isInsideDir(dataDir, dest)
		},
	}
}

// Each leadership term has its own cancellation signal. Renewals must not
// restart work, and a quick re-election must not revive a demoted task.
func (s *Server) setLeader(leader bool) {
	s.leaderMu.Lock()
	defer s.leaderMu.Unlock()
	if leader && s.leaderCtx == nil {
		s.leaderCtx, s.endTerm = context.WithCancel(s.ctx)
	}
	if !leader && s.leaderCtx != nil {
		s.endTerm()
		s.leaderCtx, s.endTerm = nil, nil
	}
	s.leader.Store(leader)
}

func (s *Server) backupLeaderContext() context.Context {
	s.leaderMu.Lock()
	defer s.leaderMu.Unlock()
	if !s.leader.Load() {
		return nil
	}
	return s.leaderCtx
}

func isInsideDir(baseDir, target string) bool {
	if strings.TrimSpace(baseDir) == "" || strings.TrimSpace(target) == "" {
		return false
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return false
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
}

func (s *Server) runInstanceBackups(svc *instancebackup.Service) {
	defer s.wg.Done()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			if err := svc.RunDue(s.ctx, now); err != nil && !errors.Is(err, context.Canceled) {
				s.logger.Warn("server: scheduled instance backup", "error", err)
			}
		}
	}
}
