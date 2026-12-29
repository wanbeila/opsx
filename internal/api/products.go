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
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/approval"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/env"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/product"
	"github.com/suaniao-tech/opsx/internal/store"
)

// bundleView is one registered product version. Manifest carries the
// stored bundle.yaml verbatim so the install wizard can parse the
// components/topologies/stages out of it.
type bundleView struct {
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	Manifest  string    `json:"manifest"`
}

// productComponentView is the JSON representation of one component's
// rollout state within an installed product.
type productComponentView struct {
	Component       string `json:"component"`
	DeploymentID    string `json:"deployment_id"`
	CurrentVersion  string `json:"current_version"`
	PreviousVersion string `json:"previous_version"`
	Status          string `json:"status"`
}

// productView is the JSON representation of an installed product,
// returned bare (no wrapper) by install/get and inside {"products":...}
// by list, per the UI contract (web/src/api/client.ts ProductView).
// Values/Bindings/Replacements/Placement are the stored JSON sections
// rendered as parsed objects.
type productView struct {
	Name          string                 `json:"name"`
	BundleVersion string                 `json:"bundle_version"`
	Topology      string                 `json:"topology"`
	Status        string                 `json:"status"`
	CurrentStage  string                 `json:"current_stage"`
	Error         string                 `json:"error"`
	CreatedAt     time.Time              `json:"created_at"`
	UpdatedAt     time.Time              `json:"updated_at"`
	Components    []productComponentView `json:"components"`
	Values        json.RawMessage        `json:"values"`
	Bindings      json.RawMessage        `json:"bindings"`
	Replacements  json.RawMessage        `json:"replacements"`
	Placement     json.RawMessage        `json:"placement"`
}

// newProductView converts a stored product and its component state to
// the API representation. Empty or corrupt JSON sections fall back to
// empty objects so responses always carry parsed objects.
func newProductView(p store.InstalledProduct, comps []store.ProductComponent) productView {
	views := make([]productComponentView, 0, len(comps))
	for _, c := range comps {
		views = append(views, productComponentView{
			Component:       c.Component,
			DeploymentID:    c.DeploymentID,
			CurrentVersion:  c.CurrentVersion,
			PreviousVersion: c.PreviousVersion,
			Status:          c.Status,
		})
	}
	return productView{
		Name:          p.Name,
		BundleVersion: p.BundleVersion,
		Topology:      p.Topology,
		Status:        p.Status,
		CurrentStage:  p.CurrentStage,
		Error:         p.Error,
		CreatedAt:     p.CreatedAt,
		UpdatedAt:     p.UpdatedAt,
		Components:    views,
		Values:        deploymentSection(p.Values, "{}"),
		Bindings:      deploymentSection(p.Bindings, "{}"),
		Replacements:  deploymentSection(p.Replacements, "{}"),
		Placement:     deploymentSection(p.Placement, "{}"),
	}
}

// backupRequestView is one external database an upgrade pauses for
// (D-35), per the UI contract (web/src/api/client.ts BackupRequest).
type backupRequestView struct {
	Component       string `json:"component"`
	ExternalService string `json:"external_service"`
	Database        string `json:"database"`
}

// newBackupRequestViews converts service backup requests to the API
// representation, normalizing nil to an empty list.
func newBackupRequestViews(reqs []product.BackupRequest) []backupRequestView {
	views := make([]backupRequestView, 0, len(reqs))
	for _, r := range reqs {
		views = append(views, backupRequestView{
			Component:       r.Component,
			ExternalService: r.ExternalService,
			Database:        r.Database,
		})
	}
	return views
}

// planComponentView previews one component's upgrade.
type planComponentView struct {
	Component           string              `json:"component"`
	FromVersion         string              `json:"from_version"`
	ToVersion           string              `json:"to_version"`
	IndependentRollback bool                `json:"independent_rollback"`
	Rollback            string              `json:"rollback"`
	NewRequiredParams   []string            `json:"new_required_params"`
	Backups             []backupRequestView `json:"backups"`
}

// planStageView is one stage of the upgrade timeline; BoundaryAfter
// marks the stage after which the rollback boundary sits (D-31).
type planStageView struct {
	Name          string              `json:"name"`
	Components    []planComponentView `json:"components"`
	BoundaryAfter bool                `json:"boundary_after"`
}

// upgradePlanView is the full upgrade preview, per the UI contract
// (web/src/api/client.ts UpgradePlan).
type upgradePlanView struct {
	Product        string              `json:"product"`
	FromVersion    string              `json:"from_version"`
	ToVersion      string              `json:"to_version"`
	Stages         []planStageView     `json:"stages"`
	RouteConflicts []routeConflictView `json:"route_conflicts"`
}

// newUpgradePlanView converts a service upgrade plan to the API
// representation, normalizing nil lists to empty arrays.
func newUpgradePlanView(plan *product.UpgradePlan) upgradePlanView {
	stages := make([]planStageView, 0, len(plan.Stages))
	for _, s := range plan.Stages {
		comps := make([]planComponentView, 0, len(s.Components))
		for _, c := range s.Components {
			params := c.NewRequiredParams
			if params == nil {
				params = []string{}
			}
			comps = append(comps, planComponentView{
				Component:           c.Component,
				FromVersion:         c.FromVersion,
				ToVersion:           c.ToVersion,
				IndependentRollback: c.IndependentRollback,
				Rollback:            c.Rollback,
				NewRequiredParams:   params,
				Backups:             newBackupRequestViews(c.Backups),
			})
		}
		stages = append(stages, planStageView{Name: s.Name, Components: comps, BoundaryAfter: s.BoundaryAfter})
	}
	return upgradePlanView{
		Product:        plan.Product,
		FromVersion:    plan.FromVersion,
		ToVersion:      plan.ToVersion,
		Stages:         stages,
		RouteConflicts: newRouteConflictViews(plan.RouteConflicts),
	}
}

// installProductRequest is the body of POST /api/v1/products/install.
// Placement overrides the topology's automatic node allocation,
// Replacements substitutes replaceable_by_external components with
// registered external services, Values supplies per-component parameter
// values and Bindings overrides the bundle's default bindings.
type installProductRequest struct {
	Bundle       string                       `json:"bundle"`
	Version      string                       `json:"version"`
	Topology     string                       `json:"topology"`
	Placement    map[string][]string          `json:"placement"`
	Replacements map[string]string            `json:"replacements"`
	Values       map[string]map[string]any    `json:"values"`
	Bindings     map[string]map[string]string `json:"bindings"`
	Environment  string                       `json:"environment"`
}

// upgradeProductRequest is the body of POST
// /api/v1/products/{name}/upgrade. Values optionally supplies the plan's
// new required parameters; they are merged into the component
// deployments' stored values before the upgrade runs.
type upgradeProductRequest struct {
	Version string                    `json:"version"`
	Values  map[string]map[string]any `json:"values"`
}

// confirmBackupRequest is the body of POST
// /api/v1/products/{name}/confirm-backup.
type confirmBackupRequest struct {
	Component string `json:"component"`
	BackupID  string `json:"backup_id"`
}

// listBundlesHandler serves GET /api/v1/bundles: every registered
// product version with its stored bundle.yaml, wrapped as
// {"bundles": [...]}. Bundles are store-backed, so the endpoint works
// without any service wired in.
func listBundlesHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		records, err := st.ListProductBundles(r.Context())
		if err != nil {
			slog.Error("api: list product bundles", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]bundleView, 0, len(records))
		for _, rec := range records {
			views = append(views, bundleView{
				Name:      rec.Name,
				Version:   rec.Version,
				CreatedAt: rec.CreatedAt,
				Manifest:  rec.Manifest,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"bundles": views})
	}
}

// listProductsHandler serves GET /api/v1/products: every installed
// product (newest first) with its component state, wrapped as
// {"products": [...]}. When no product service is configured the
// endpoint reports 501.
func listProductsHandler(svc *product.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "product service not configured")
			return
		}
		products, err := svc.List(r.Context())
		if err != nil {
			slog.Error("api: list products", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]productView, 0, len(products))
		for _, p := range products {
			_, comps, err := svc.Get(r.Context(), p.Name)
			if err != nil {
				slog.Error("api: list product components", "product", p.Name, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			views = append(views, newProductView(p, comps))
		}
		writeJSON(w, http.StatusOK, map[string]any{"products": views})
	}
}

// getProductHandler serves GET /api/v1/products/{name}: the bare product
// object including its component state (same shape as install). Unknown
// names yield 404. When no product service is configured the endpoint
// reports 501.
func getProductHandler(svc *product.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "product service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		p, comps, err := svc.Get(r.Context(), name)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "product not found")
			return
		}
		if err != nil {
			slog.Error("api: get product", "product", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, newProductView(*p, comps))
	}
}

// installProductHandler serves POST /api/v1/products/install: it expands
// the registered bundle into component Deployments and rolls them out
// synchronously (small bundles install in seconds; async install is
// deferred to P6). Success yields 201 with the bare product object; a
// duplicate product name yields 409, an unregistered bundle 404, gateway
// route conflicts 409 and validation or stage failures 400 (a failed
// stage persists the product as failed for diagnosis). When no product
// service is configured the endpoint reports 501.
//
// The AuditLog middleware already records product.install for this
// route; the handler must not write an audit entry itself.
func installProductHandler(svc *product.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "product service not configured")
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		var req installProductRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.Bundle = strings.TrimSpace(req.Bundle)
		req.Version = strings.TrimSpace(req.Version)
		req.Topology = strings.TrimSpace(req.Topology)
		envName := strings.TrimSpace(req.Environment)
		if envName == "" {
			envName = "default"
		}
		if !isDeliveryModeAllowed(r.Context(), st, "direct") {
			writeError(w, http.StatusForbidden, "direct delivery is disabled by control-plane delivery policy")
			return
		}
		r = requestInEnvironment(r, envName)
		ctx, ok := authorizeChange(w, r, st, svc.CheckChange, "product", "")
		if !ok {
			return
		}
		if req.Bundle == "" {
			writeError(w, http.StatusBadRequest, "bundle is required")
			return
		}
		if req.Version == "" {
			writeError(w, http.StatusBadRequest, "version is required")
			return
		}
		if req.Topology == "" {
			writeError(w, http.StatusBadRequest, "topology is required")
			return
		}
		if err := env.CheckPromotion(r.Context(), st, envName, req.Bundle, req.Version); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !gateProductScript(w, r, svc, st, req.Bundle, req.Bundle, req.Version, raw) {
			return
		}
		p, err := svc.Install(ctx, req.Bundle, req.Version, product.InstallOptions{
			Topology:     req.Topology,
			Placement:    req.Placement,
			Replacements: req.Replacements,
			Values:       req.Values,
			Bindings:     req.Bindings,
			Environment:  envName,
		})
		if err != nil {
			switch {
			case errors.Is(err, store.ErrProductExists):
				writeError(w, http.StatusConflict, err.Error())
			case errors.Is(err, store.ErrNotFound):
				writeError(w, http.StatusNotFound, err.Error())
			case strings.Contains(err.Error(), "gateway route conflict"):
				writeError(w, http.StatusConflict, err.Error())
			default:
				slog.Error("api: install product", "bundle", req.Bundle, "version", req.Version, "error", err)
				writeError(w, http.StatusBadRequest, err.Error())
			}
			return
		}
		_, comps, err := svc.Get(r.Context(), p.Name)
		if err != nil {
			slog.Error("api: get installed product components", "product", p.Name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusCreated, newProductView(*p, comps))
	}
}

// deleteProductHandler serves DELETE /api/v1/products/{name}: it removes
// a failed or installing product and cascade-deletes its component
// Deployments. Success yields 204; a running (or upgrading /
// awaiting_backup) product yields 409 and unknown names 404. When no
// product service is configured the endpoint reports 501.
//
// The AuditLog middleware already records product.delete for this
// route; the handler must not write an audit entry itself.
func deleteProductHandler(svc *product.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "product service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		p, _, err := svc.Get(r.Context(), name)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "product not found")
			return
		}
		if err != nil {
			slog.Error("api: get product for delete", "product", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if p.Status != store.ProductStatusFailed && p.Status != store.ProductStatusInstalling {
			writeError(w, http.StatusConflict, fmt.Sprintf("product: cannot delete %q in status %q; only failed or installing products may be deleted", name, p.Status))
			return
		}
		if err := svc.Delete(r.Context(), name); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "product not found")
				return
			}
			slog.Error("api: delete product", "product", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// upgradeProductHandler serves POST /api/v1/products/{name}/upgrade
// {version, values?}: it starts the staged upgrade asynchronously and
// answers 202 {"status":"upgrading"}; the UI polls the product state
// until it settles. Optional values are merged into the component
// deployments' stored values first, so the plan's new required
// parameters take effect in the upgrade. A missing version yields 400,
// unknown products or unregistered bundle versions 404, a non
// running/failed product 409 and values referencing unknown or
// externally replaced components 400. Upgrade errors (preflight and
// boundary rollback outcomes) are logged, not returned. When no product
// service is configured the endpoint reports 501.
//
// The AuditLog middleware already records product.upgrade for this
// route; the handler must not write an audit entry itself.
func upgradeProductHandler(svc *product.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "product service not configured")
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		var req upgradeProductRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.Version = strings.TrimSpace(req.Version)
		if req.Version == "" {
			writeError(w, http.StatusBadRequest, "version is required")
			return
		}
		name := chi.URLParam(r, "name")
		p, comps, err := svc.Get(r.Context(), name)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "product not found")
			return
		}
		if err != nil {
			slog.Error("api: get product for upgrade", "product", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if p.Status != store.ProductStatusRunning && p.Status != store.ProductStatusFailed {
			writeError(w, http.StatusConflict, fmt.Sprintf("product: cannot upgrade %q in status %q; only running or failed products may be upgraded", name, p.Status))
			return
		}
		bundleName, err := svc.BundleName(r.Context(), name)
		if err != nil {
			slog.Error("api: bundle name for upgrade", "product", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if _, err := st.GetProductBundle(r.Context(), bundleName, req.Version); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, fmt.Sprintf("bundle %s/%s is not registered", bundleName, req.Version))
				return
			}
			slog.Error("api: get bundle for upgrade", "product", name, "version", req.Version, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !gateProductScript(w, r, svc, st, bundleName, name, req.Version, raw) {
			return
		}
		r = r.WithContext(svc.ContextFor(r.Context(), name))
		ctx, ok := authorizeChange(w, r, st, svc.CheckChange, "product", name)
		if !ok {
			return
		}
		if len(req.Values) > 0 {
			if err := mergeUpgradeValues(r.Context(), st, comps, req.Values); err != nil {
				if errors.Is(err, errUpgradeValuesInvalid) {
					writeError(w, http.StatusBadRequest, err.Error())
					return
				}
				slog.Error("api: merge upgrade values", "product", name, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
		}
		go func() {
			if err := svc.Upgrade(context.WithoutCancel(ctx), name, req.Version); err != nil {
				slog.Error("api: product upgrade failed", "product", name, "version", req.Version, "error", err)
			}
		}()
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "upgrading"})
	}
}

// gateProductScript requires an approval when any component package in
// the bundle declares hooks. A bundle without hooks proceeds. Lookup
// failures stop the handler before it installs or changes saved values.
// bundleName is the registered bundle. approvalSubject is the stored
// product id for an upgrade (agora@test versus agora@prod) and the
// bundle name for an install, so two environments do not share one
// open script approval.
func gateProductScript(w http.ResponseWriter, r *http.Request, svc *product.Service, st *store.Store, bundleName, approvalSubject, version string, body []byte) bool {
	scripted, err := svc.AnyHooks(r.Context(), bundleName, version)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return false
		}
		slog.Error("api: read product hooks", "bundle", bundleName, "version", version, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return false
	}
	if !scripted {
		return true
	}
	payload, err := approval.BindPayload("product", approvalSubject+"@"+version, body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return requireReadyApproval(w, r, st, "package.script", payload)
}

// errUpgradeValuesInvalid marks upgrade values that reference an unknown
// or externally replaced component; the handler maps it to 400.
var errUpgradeValuesInvalid = errors.New("invalid upgrade values")

// mergeUpgradeValues merges per-component parameter overrides into the
// stored values of the component Deployments before an upgrade, so new
// required parameters reported by the plan actually reach the rendered
// release. Existing keys are kept unless overridden. Components are
// processed in sorted order for deterministic errors.
func mergeUpgradeValues(ctx context.Context, st *store.Store, comps []store.ProductComponent, values map[string]map[string]any) error {
	byComp := make(map[string]store.ProductComponent, len(comps))
	for _, c := range comps {
		byComp[c.Component] = c
	}
	for _, comp := range sortedKeys(values) {
		c, ok := byComp[comp]
		if !ok {
			return fmt.Errorf("%w: component %q is not part of the product", errUpgradeValuesInvalid, comp)
		}
		if c.DeploymentID == "" {
			return fmt.Errorf("%w: component %q is externally replaced; values do not apply", errUpgradeValuesInvalid, comp)
		}
		rec, err := st.GetDeployment(ctx, c.DeploymentID)
		if err != nil {
			return err
		}
		merged := map[string]any{}
		if trimmed := strings.TrimSpace(rec.Values); trimmed != "" && trimmed != "null" {
			if err := json.Unmarshal([]byte(trimmed), &merged); err != nil {
				return fmt.Errorf("parse stored values of component %q: %w", comp, err)
			}
		}
		for k, v := range values[comp] {
			merged[k] = v
		}
		blob, err := json.Marshal(merged)
		if err != nil {
			return fmt.Errorf("encode values of component %q: %w", comp, err)
		}
		if err := st.UpdateDeploymentValues(ctx, c.DeploymentID, string(blob)); err != nil {
			return err
		}
	}
	return nil
}

// resumeProductHandler serves POST /api/v1/products/{name}/resume: it
// continues a failed upgrade from the failed stage asynchronously and
// answers 202 {"status":"upgrading"}. Only failed products may be
// resumed (409 otherwise); an awaiting_backup product must confirm its
// backups first (D-35, 409). Unknown names yield 404. Resume errors are
// logged, not returned. When no product service is configured the
// endpoint reports 501.
//
// The AuditLog middleware already records product.resume for this
// route; the handler must not write an audit entry itself.
func resumeProductHandler(svc *product.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "product service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		p, _, err := svc.Get(r.Context(), name)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "product not found")
			return
		}
		if err != nil {
			slog.Error("api: get product for resume", "product", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if p.Status == store.ProductStatusAwaitingBackup {
			writeError(w, http.StatusConflict, fmt.Sprintf("product: %q 等待备份确认，须先确认备份再继续（D-35）", name))
			return
		}
		if p.Status != store.ProductStatusFailed {
			writeError(w, http.StatusConflict, fmt.Sprintf("product: cannot resume %q in status %q; only failed products may be resumed", name, p.Status))
			return
		}
		r = r.WithContext(svc.ContextFor(r.Context(), name))
		ctx, ok := authorizeChange(w, r, st, svc.CheckChange, "product", name)
		if !ok {
			return
		}
		go func() {
			if err := svc.Resume(context.WithoutCancel(ctx), name); err != nil {
				slog.Error("api: product resume failed", "product", name, "error", err)
			}
		}()
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "upgrading"})
	}
}

// productPlanHandler serves GET /api/v1/products/{name}/plan?version=:
// the zero-side-effect upgrade preview (stage timeline with the rollback
// boundary marked, per-component version changes, new required
// parameters, pending external backups and route conflicts). A missing
// version yields 400, unknown products or bundle versions 404 and
// preflight failures 400. When no product service is configured the
// endpoint reports 501.
func productPlanHandler(svc *product.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "product service not configured")
			return
		}
		version := strings.TrimSpace(r.URL.Query().Get("version"))
		if version == "" {
			writeError(w, http.StatusBadRequest, "version is required")
			return
		}
		name := chi.URLParam(r, "name")
		plan, err := svc.Plan(r.Context(), name, version)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "product or bundle version not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, newUpgradePlanView(plan))
	}
}

// pendingBackupsHandler serves GET
// /api/v1/products/{name}/pending-backups: the external backups still
// awaiting confirmation, wrapped as {"backups": [...]}. Only an
// awaiting_backup product has pending backups (409 otherwise); unknown
// names yield 404. When no product service is configured the endpoint
// reports 501.
func pendingBackupsHandler(svc *product.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "product service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		p, _, err := svc.Get(r.Context(), name)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "product not found")
			return
		}
		if err != nil {
			slog.Error("api: get product for pending backups", "product", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if p.Status != store.ProductStatusAwaitingBackup {
			writeError(w, http.StatusConflict, fmt.Sprintf("product: %q is not awaiting backup confirmation (status %q)", name, p.Status))
			return
		}
		reqs, err := svc.PendingBackups(r.Context(), name)
		if err != nil {
			slog.Error("api: list pending backups", "product", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"backups": newBackupRequestViews(reqs)})
	}
}

// confirmProductBackupHandler serves POST
// /api/v1/products/{name}/confirm-backup {component, backup_id}: it
// records one external backup confirmation (operator = the session
// username) and, once every awaiting component is confirmed, continues
// the upgrade synchronously. Success yields 204; missing fields 400,
// unknown products/components 404 and state conflicts 409.
//
// Unlike the other product routes, the audit entry is written HERE (not
// by the AuditLog middleware, which skips this route): the
// product.confirm_backup record must carry the operator explicitly
// alongside backup_id and component in its params (D-35). Every outcome
// is audited with the matching result vocabulary.
func confirmProductBackupHandler(svc *product.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "product service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		r = r.WithContext(svc.ContextFor(r.Context(), name))
		ctx, ok := authorizeChange(w, r, st, svc.CheckChange, "product", name)
		if !ok {
			return
		}
		r = r.WithContext(ctx)
		operator := ""
		if sess := SessionFromContext(r.Context()); sess != nil {
			operator = sess.Username
		}
		var req confirmBackupRequest
		status, msg := confirmProductBackup(r, svc, name, operator, &req)
		auditConfirmBackup(r, st, operator, name, req.Component, req.BackupID, status)
		if status == http.StatusNoContent {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeError(w, status, msg)
	}
}

// confirmProductBackup validates and executes one backup confirmation,
// returning the HTTP status and (on failure) the error message. The
// request fields are decoded into req so the caller can audit them even
// when validation fails.
func confirmProductBackup(r *http.Request, svc *product.Service, name, operator string, req *confirmBackupRequest) (int, string) {
	if err := json.NewDecoder(r.Body).Decode(req); err != nil {
		return http.StatusBadRequest, "invalid request body"
	}
	req.Component = strings.TrimSpace(req.Component)
	req.BackupID = strings.TrimSpace(req.BackupID)
	if req.Component == "" {
		return http.StatusBadRequest, "component is required"
	}
	if req.BackupID == "" {
		return http.StatusBadRequest, "backup_id is required"
	}
	if operator == "" {
		return http.StatusUnauthorized, "unauthorized"
	}
	p, comps, err := svc.Get(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		return http.StatusNotFound, "product not found"
	}
	if err != nil {
		slog.Error("api: get product for backup confirmation", "product", name, "error", err)
		return http.StatusInternalServerError, "internal error"
	}
	if p.Status != store.ProductStatusAwaitingBackup {
		return http.StatusConflict, fmt.Sprintf("product: %q is not awaiting backup confirmation (status %q)", name, p.Status)
	}
	var comp *store.ProductComponent
	for i := range comps {
		if comps[i].Component == req.Component {
			comp = &comps[i]
			break
		}
	}
	if comp == nil {
		return http.StatusNotFound, "component not found"
	}
	if comp.Status != store.ProductComponentStatusAwaitingBackup {
		return http.StatusConflict, fmt.Sprintf("product: component %q of %q is not awaiting backup confirmation (status %q)", req.Component, name, comp.Status)
	}
	if err := svc.ConfirmBackup(r.Context(), name, req.Component, req.BackupID, operator); err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			return http.StatusNotFound, "product or component not found"
		case strings.Contains(err.Error(), "conflict"):
			return http.StatusConflict, err.Error()
		default:
			return http.StatusBadRequest, err.Error()
		}
	}
	return http.StatusNoContent, ""
}

// auditConfirmBackup writes the product.confirm_backup audit entry with
// the operator, component and backup identifier in its params. A failing
// audit write is logged but never alters the confirmation response.
func auditConfirmBackup(r *http.Request, st *store.Store, operator, name, component, backupID string, status int) {
	actor := operator
	if actor == "" {
		actor = "anonymous"
	}
	params, err := json.Marshal(map[string]string{
		"operator":  operator,
		"component": component,
		"backup_id": backupID,
	})
	if err != nil {
		params = []byte("{}")
	}
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     "product.confirm_backup",
		TargetType: "product",
		TargetID:   name,
		Params:     string(params),
		Result:     auditResult(status),
	}
	if err := audit.Log(r.Context(), st, entry); err != nil {
		slog.Error("api: write audit log", "action", "product.confirm_backup", "error", err)
	}
}

// rollbackProductComponentHandler serves POST
// /api/v1/products/{name}/components/{component}/rollback: it switches
// the component's deployment back to its previous version asynchronously
// and answers 202 {"status":"rolling_back"}. The service's gates are
// prechecked synchronously so the UI gets an immediate verdict: unknown
// products/components 404, a non running/failed product, an externally
// replaced component, a missing previous version or the rollback
// boundary gate (D-31: past the boundary only independent_rollback
// components may roll back) 409. Rollout errors are logged, not
// returned. When no product service is configured the endpoint reports
// 501.
//
// The AuditLog middleware already records product.rollback for this
// route; the handler must not write an audit entry itself.
func rollbackProductComponentHandler(svc *product.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "product service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		component := chi.URLParam(r, "component")
		p, comps, err := svc.Get(r.Context(), name)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "product not found")
			return
		}
		if err != nil {
			slog.Error("api: get product for rollback", "product", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if p.Status != store.ProductStatusRunning && p.Status != store.ProductStatusFailed {
			writeError(w, http.StatusConflict, fmt.Sprintf("product: cannot roll back components of %q in status %q", name, p.Status))
			return
		}
		var comp *store.ProductComponent
		for i := range comps {
			if comps[i].Component == component {
				comp = &comps[i]
				break
			}
		}
		if comp == nil {
			writeError(w, http.StatusNotFound, "component not found")
			return
		}
		if comp.DeploymentID == "" {
			writeError(w, http.StatusConflict, fmt.Sprintf("product: component %q of %q is externally replaced; nothing to roll back", component, name))
			return
		}
		if comp.PreviousVersion == "" {
			writeError(w, http.StatusConflict, fmt.Sprintf("product: component %q of %q has no previous version to roll back to", component, name))
			return
		}
		bundleName, err := svc.BundleName(r.Context(), name)
		if err != nil {
			slog.Error("api: bundle name for rollback", "product", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		blocked, err := rollbackBoundaryBlocked(r.Context(), st, p, comps, component, bundleName)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "product bundle not found")
				return
			}
			slog.Error("api: precheck rollback boundary", "product", name, "component", component, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if blocked {
			writeError(w, http.StatusConflict, fmt.Sprintf("product: component %q of %q 越过回滚边界，只能修复后继续或恢复备份", component, name))
			return
		}
		r = r.WithContext(svc.ContextFor(r.Context(), name))
		ctx, ok := authorizeChange(w, r, st, svc.CheckChange, "product", name)
		if !ok {
			return
		}
		go func() {
			if err := svc.RollbackComponent(context.WithoutCancel(ctx), name, component); err != nil {
				slog.Error("api: product component rollback failed", "product", name, "component", component, "error", err)
			}
		}()
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "rolling_back"})
	}
}

// rollbackBoundaryBlocked mirrors the product service's rollback
// boundary gate (upgrade.go RollbackComponent) so the handler can answer
// 409 synchronously before dispatching the asynchronous rollback; the
// service revalidates every gate inside the goroutine. A running product
// completed every stage of its current bundle; a failed product is
// governed by the in-flight target bundle (when recoverable from the
// component state) stopped at CurrentStage. Past the boundary only
// independent_rollback components may be rolled back (D-31).
func rollbackBoundaryBlocked(ctx context.Context, st *store.Store, p *store.InstalledProduct, comps []store.ProductComponent, component, bundleName string) (bool, error) {
	version := p.BundleVersion
	if p.Status == store.ProductStatusFailed {
		if target, ok := recoverUpgradeTarget(ctx, st, p, comps, bundleName); ok {
			version = target
		}
	}
	rec, err := st.GetProductBundle(ctx, bundleName, version)
	if err != nil {
		return false, err
	}
	bundle, err := pkgformat.ParseBundle([]byte(rec.Manifest))
	if err != nil {
		return false, fmt.Errorf("parse bundle %s/%s: %w", bundleName, version, err)
	}
	bc, ok := bundle.Components[component]
	if !ok {
		return false, fmt.Errorf("component %q is not part of bundle %s/%s", component, bundleName, version)
	}
	boundary := bundle.BoundaryStage()
	if boundary == "" {
		return false, nil // no boundary declared: everything is before it
	}
	boundaryIdx := -1
	for i, stage := range bundle.Stages {
		if stage.Name == boundary {
			boundaryIdx = i
			break
		}
	}
	if boundaryIdx < 0 {
		return false, nil
	}
	stageIdx := len(bundle.Stages) // running: every stage completed
	if p.Status == store.ProductStatusFailed {
		for i, stage := range bundle.Stages {
			if stage.Name == p.CurrentStage {
				stageIdx = i
				break
			}
		}
	}
	return stageIdx > boundaryIdx && !bc.IndependentRollback, nil
}

// recoverUpgradeTarget mirrors the product service's resumeTargetVersion:
// the in-flight upgrade's target is the one registered bundle (other
// than the installed version) whose component versions match every
// upgraded component's current version. It reports false when the target
// is unrecoverable or ambiguous, leaving the current bundle to govern.
func recoverUpgradeTarget(ctx context.Context, st *store.Store, p *store.InstalledProduct, comps []store.ProductComponent, bundleName string) (string, bool) {
	var signals []store.ProductComponent
	for _, c := range comps {
		if c.DeploymentID != "" && c.PreviousVersion != "" {
			signals = append(signals, c)
		}
	}
	if len(signals) == 0 {
		return "", false
	}
	bundles, err := st.ListProductBundles(ctx)
	if err != nil {
		return "", false
	}
	var candidates []string
	for _, rec := range bundles {
		if rec.Name != bundleName || rec.Version == p.BundleVersion {
			continue
		}
		bundle, err := pkgformat.ParseBundle([]byte(rec.Manifest))
		if err != nil {
			continue
		}
		match := true
		for _, c := range signals {
			bc, ok := bundle.Components[c.Component]
			if !ok || bc.Version != c.CurrentVersion {
				match = false
				break
			}
		}
		if match {
			candidates = append(candidates, rec.Version)
		}
	}
	if len(candidates) == 1 {
		return candidates[0], true
	}
	return "", false
}

// sortedKeys returns the keys of m in sorted order for deterministic
// iteration and error reporting.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
