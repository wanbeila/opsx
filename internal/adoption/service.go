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

package adoption

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// ErrAbortClosed means the traffic switch is already confirmed, so the
// new deployment must stay.
var ErrAbortClosed = errors.New("adoption can no longer be aborted")

// Service runs one step of an adoption plan.
type Service struct {
	store *store.Store
	dep   *deployment.Service
}

// NewService binds the adoption service to the store and the deployment
// service that creates the new instance.
func NewService(st *store.Store, dep *deployment.Service) *Service {
	return &Service{store: st, dep: dep}
}

// CreateRequest selects the package and nodes for a new adoption.
type CreateRequest struct {
	ExternalName string
	PackageID    string
	Runtime      string
	NodeIDs      []string
}

// Create records a draft plan. It does not create the deployment.
func (s *Service) Create(ctx context.Context, req CreateRequest) (store.AdoptionPlan, error) {
	if len(req.NodeIDs) == 0 {
		return store.AdoptionPlan{}, errors.New("adoption: node_ids is required")
	}
	es, err := s.store.GetExternalService(ctx, req.ExternalName)
	if err != nil {
		return store.AdoptionPlan{}, err
	}
	if es.Retired {
		return store.AdoptionPlan{}, store.ErrExternalRetired
	}
	rec, err := s.store.GetPackage(ctx, req.PackageID)
	if err != nil {
		return store.AdoptionPlan{}, err
	}
	pkg, err := pkgformat.ParsePackage(rec.Manifest)
	if err != nil {
		return store.AdoptionPlan{}, err
	}
	if !packageProvides(pkg, es.Provides) {
		return store.AdoptionPlan{}, fmt.Errorf("adoption: package %q does not provide %q", req.PackageID, es.Provides)
	}
	runtime, err := selectRuntime(pkg, req.Runtime)
	if err != nil {
		return store.AdoptionPlan{}, err
	}
	now := time.Now()
	plan := store.AdoptionPlan{
		ExternalName: req.ExternalName,
		PackageID:    req.PackageID,
		Runtime:      runtime,
		NodeIDs:      req.NodeIDs,
		State:        StateDraft,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.store.CreateAdoption(ctx, plan); err != nil {
		return store.AdoptionPlan{}, err
	}
	return s.store.GetAdoption(ctx, req.ExternalName)
}

// Advance moves the plan one step. From draft it creates the deployment
// once and deploys it; a deploy error leaves the plan in draft with the
// deployment id kept. Entering done marks the external service retired.
func (s *Service) Advance(ctx context.Context, externalName string) (store.AdoptionPlan, error) {
	plan, err := s.store.GetAdoption(ctx, externalName)
	if err != nil {
		return store.AdoptionPlan{}, err
	}
	if plan.State == StateDraft {
		return s.advanceDeploy(ctx, plan)
	}
	from := plan.State
	next, ok := Advance(from)
	if !ok {
		return store.AdoptionPlan{}, fmt.Errorf("adoption: %q cannot advance from %s", externalName, from)
	}
	if next == StateDone {
		if err := s.store.SetExternalServiceRetired(ctx, externalName, true); err != nil {
			return store.AdoptionPlan{}, err
		}
	}
	plan.State = next
	plan.UpdatedAt = time.Now()
	if err := s.store.UpdateAdoptionFrom(ctx, plan, from); err != nil {
		return store.AdoptionPlan{}, err
	}
	return plan, nil
}

// Abort deletes the new deployment and marks the plan aborted. It is
// refused once the switch step has been confirmed.
func (s *Service) Abort(ctx context.Context, externalName string) (store.AdoptionPlan, error) {
	plan, err := s.store.GetAdoption(ctx, externalName)
	if err != nil {
		return store.AdoptionPlan{}, err
	}
	from := plan.State
	if !CanAbort(from) {
		return store.AdoptionPlan{}, ErrAbortClosed
	}
	plan.State = StateAborted
	plan.UpdatedAt = time.Now()
	if err := s.store.UpdateAdoptionFrom(ctx, plan, from); err != nil {
		return store.AdoptionPlan{}, err
	}
	if plan.DeploymentID != "" {
		if err := s.dep.Delete(ctx, plan.DeploymentID); err != nil && !errors.Is(err, store.ErrNotFound) {
			restore := plan
			restore.State = from
			restore.UpdatedAt = time.Now()
			if undoErr := s.store.UpdateAdoptionFrom(ctx, restore, StateAborted); undoErr != nil {
				return store.AdoptionPlan{}, errors.Join(err, undoErr)
			}
			return store.AdoptionPlan{}, err
		}
	}
	return plan, nil
}

// CheckChange reports whether a step is allowed by the change window.
func (s *Service) CheckChange(ctx context.Context) error {
	if s == nil || s.dep == nil {
		return nil
	}
	return s.dep.CheckChange(ctx)
}

// Preview returns the four steps without writing.
func (s *Service) Preview(ctx context.Context, externalName string) ([]StepView, error) {
	plan, err := s.store.GetAdoption(ctx, externalName)
	if err != nil {
		return nil, err
	}
	return Preview(plan.State), nil
}

func (s *Service) advanceDeploy(ctx context.Context, plan store.AdoptionPlan) (store.AdoptionPlan, error) {
	if plan.DeploymentID == "" {
		id := "adopt-" + plan.ExternalName
		targets, err := json.Marshal(map[string]any{"nodes": plan.NodeIDs})
		if err != nil {
			return store.AdoptionPlan{}, err
		}
		now := time.Now()
		if err := s.dep.Create(ctx, store.DeploymentRecord{
			ID:        id,
			Name:      plan.ExternalName,
			PackageID: plan.PackageID,
			Runtime:   plan.Runtime,
			Targets:   string(targets),
			Values:    "{}",
			Bind:      "{}",
			Rollout:   `{"batch":1,"max_failures":0}`,
			Replicas:  len(plan.NodeIDs),
			CreatedAt: now,
			UpdatedAt: now,
		}); err != nil {
			return store.AdoptionPlan{}, err
		}
		plan.DeploymentID = id
		plan.UpdatedAt = now
		if err := s.store.UpdateAdoptionFrom(ctx, plan, StateDraft); err != nil {
			if delErr := s.dep.Delete(ctx, id); delErr != nil && !errors.Is(delErr, store.ErrNotFound) {
				return store.AdoptionPlan{}, errors.Join(err, delErr)
			}
			return store.AdoptionPlan{}, err
		}
	}
	if err := s.dep.Deploy(context.WithoutCancel(ctx), plan.DeploymentID); err != nil {
		return plan, err
	}
	plan.State = StateAwaitingData
	plan.UpdatedAt = time.Now()
	if err := s.store.UpdateAdoptionFrom(ctx, plan, StateDraft); err != nil {
		return store.AdoptionPlan{}, err
	}
	return plan, nil
}

func packageProvides(pkg *pkgformat.Package, want string) bool {
	if len(pkg.Provides) == 0 {
		return pkg.Metadata.Name == want
	}
	for _, name := range pkg.Provides {
		if name == want {
			return true
		}
	}
	return false
}

func selectRuntime(pkg *pkgformat.Package, requested string) (string, error) {
	_, systemd := pkg.Runtimes["systemd"]
	_, compose := pkg.Runtimes["compose"]
	switch {
	case systemd && compose:
		if requested != "systemd" && requested != "compose" {
			return "", errors.New("adoption: runtime is required")
		}
		return requested, nil
	case systemd:
		if requested != "" && requested != "systemd" {
			return "", errors.New("adoption: runtime is not declared by the package")
		}
		return "systemd", nil
	case compose:
		if requested != "" && requested != "compose" {
			return "", errors.New("adoption: runtime is not declared by the package")
		}
		return "compose", nil
	default:
		return "", errors.New("adoption: package has no systemd or compose runtime")
	}
}
