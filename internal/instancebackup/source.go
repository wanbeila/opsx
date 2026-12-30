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

package instancebackup

import (
	"context"
	"errors"
	"time"

	"github.com/suaniao-tech/opsx/internal/apparchive"
	"github.com/suaniao-tech/opsx/internal/store"
)

// Source carries the pinned identity and the current Compose directory.
// SSH credentials never leave the server's connection setup.
type Source struct {
	DeploymentID, NodeID, PackageID, Database, ReleaseDir, DataDir, Identity, Environment string
	AppFingerprint                                                                        string
}

var ErrForbidden = errors.New("无权访问该备份来源")

type scopeKey struct{}

// WithScope binds the API caller's access check to all reads and writes in
// this request. The internal scheduler runs without a user scope.
func WithScope(ctx context.Context, allowed func(deploymentID, nodeID string) bool) context.Context {
	return context.WithValue(ctx, scopeKey{}, allowed)
}

func inScope(ctx context.Context, deploymentID, nodeID string) bool {
	allowed, ok := ctx.Value(scopeKey{}).(func(string, string) bool)
	return !ok || allowed(deploymentID, nodeID)
}

// Check the live deployment before opening managed credentials or
// disclosing configuration errors. The persisted identity is checked
// separately so moving an instance cannot transfer access to its archives.
func (s *Service) ledgerSource(ctx context.Context, id string) (Source, string, error) {
	if ctx.Value(scopeKey{}) != nil {
		nodes, err := s.st.ListDeploymentNodes(ctx, id)
		if err != nil {
			return Source{}, "", err
		}
		if len(nodes) == 0 && !inScope(ctx, id, "") {
			return Source{}, "", ErrForbidden
		}
		for _, n := range nodes {
			if !inScope(ctx, id, n.NodeID) {
				return Source{}, "", ErrForbidden
			}
		}
	}
	src, err := s.resolve(ctx, id)
	if err != nil {
		return Source{}, "", err
	}
	if !inScope(ctx, src.DeploymentID, src.NodeID) {
		return Source{}, "", ErrForbidden
	}
	kind, err := s.dataKind(src.PackageID)
	if err != nil {
		return Source{}, "", err
	}
	if kind == KindRedisRDB && src.Database != RedisDatabase {
		return Source{}, "", errors.New("Redis 仅支持备份全部逻辑库")
	}
	if kind == KindAppTar && (!src.validFor(id) || s.inspectApp == nil ||
		(src.Database != apparchive.ScopeBind && src.Database != apparchive.ScopeVolume)) {
		return Source{}, "", errors.New("无法核对应用备份来源")
	}
	return src, kind, nil
}

func (s *Service) resolveSource(ctx context.Context, id string) (Source, error) {
	src, kind, err := s.ledgerSource(ctx, id)
	if err != nil || kind != KindAppTar {
		return src, err
	}
	probe, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	// The initial SSH probe runs before withInstanceTask has taken the
	// instance lock. A new term must not revive a demoted probe.
	var term context.Context
	if s.leaderContext != nil {
		term = s.leaderContext()
		if term == nil || term.Err() != nil {
			return Source{}, context.Canceled
		}
		stop := context.AfterFunc(term, cancel)
		defer stop()
	}
	live, err := s.inspectApp(probe, src)
	if term != nil && term.Err() != nil {
		return Source{}, context.Canceled
	}
	if err != nil {
		return Source{}, err
	}
	if probe.Err() != nil {
		return Source{}, probe.Err()
	}
	src.AppFingerprint, src.Identity = live.AppFingerprint, live.Identity
	if live != src || live.AppFingerprint == "" || live.Identity == "" {
		return Source{}, errors.New("应用备份来源已变更")
	}
	return live, nil
}

func (s *Service) dataKind(packageID string) (string, error) {
	if s.archiveKind == nil {
		return KindPostgresCustom, nil
	}
	kind, err := s.archiveKind(packageID)
	if err != nil {
		return "", err
	}
	if !IsDataKind(kind) {
		return "", errors.New("该软件包不支持实例备份")
	}
	return kind, nil
}

// Candidate contains only the fields the operator needs to identify a source.
type Candidate struct {
	DeploymentID, Name, NodeID, PackageID, Database string
}

// ListSources uses the same scoped ledger checks as schedule creation. A
// missing capability or an inaccessible deployment is omitted, including
// any diagnostic that could disclose its configuration.
func (s *Service) ListSources(ctx context.Context) ([]Candidate, error) {
	out := make([]Candidate, 0)
	if s.resolve == nil {
		return out, nil
	}
	deps, err := s.st.ListDeployments(ctx)
	if err != nil {
		return nil, err
	}
	for _, dep := range deps {
		src, _, err := s.ledgerSource(ctx, dep.ID)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil || !src.validFor(dep.ID) {
			continue
		}
		out = append(out, Candidate{DeploymentID: dep.ID, Name: dep.Name, NodeID: src.NodeID,
			PackageID: src.PackageID, Database: src.Database})
	}
	return out, nil
}

func (src Source) validFor(id string) bool {
	return id != "" && src.DeploymentID == id && src.NodeID != "" && src.PackageID != "" && src.Database != "" && src.Identity != ""
}

// Names are accepted only while explicitly saving a schedule. An execution
// always resolves the original ID and compares all persisted identities.
func (s *Service) pinSource(ctx context.Context, sch *Schedule, old Schedule) error {
	id := sch.Deployment
	// A previously pinned ID must never be interpreted as a name, even
	// during a retention-only update after the original deployment vanished.
	if id != old.DeploymentID {
		if _, err := s.st.GetDeployment(ctx, id); errors.Is(err, store.ErrNotFound) {
			if dep, err := s.st.GetDeploymentByName(ctx, id); err == nil {
				id = dep.ID
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
		} else if err != nil {
			return err
		}
	}
	src, err := s.resolveSource(ctx, id)
	if err != nil {
		return err
	}
	if !src.validFor(id) {
		return errors.New("备份来源无效")
	}
	if old.DeploymentID == id && old.SourceIdentity != "" && !old.matches(src) {
		return errors.New("原部署的备份来源已变更，请新建计划")
	}
	sch.SourceIdentity = src.Identity
	sch.Deployment, sch.DeploymentID = id, id
	sch.NodeID, sch.PackageID, sch.Database = src.NodeID, src.PackageID, src.Database
	return nil
}

func (s *Service) resolveSchedule(ctx context.Context, sch Schedule) (Source, error) {
	if sch.DeploymentID == "" || sch.NodeID == "" || sch.PackageID == "" || sch.Database == "" || sch.SourceIdentity == "" {
		return Source{}, errors.New("旧计划未固定备份来源，请重新确认并保存计划")
	}
	src, err := s.resolveSource(ctx, sch.DeploymentID)
	if err != nil {
		return Source{}, err
	}
	if !sch.matches(src) {
		return Source{}, errors.New("备份来源已变更，请新建计划")
	}
	return src, nil
}

func (sch Schedule) matches(src Source) bool {
	return src.DeploymentID == sch.DeploymentID && src.NodeID == sch.NodeID && src.PackageID == sch.PackageID &&
		src.Database == sch.Database && src.Identity == sch.SourceIdentity
}
