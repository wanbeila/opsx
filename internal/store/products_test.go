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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMigrationsCreateProductsTables(t *testing.T) {
	s := openTestStore(t)
	requireTable(t, s, "product_bundles")
	requireTable(t, s, "installed_products")
	requireTable(t, s, "product_components")
	requireTable(t, s, "gateway_routes")

	bundleCols := tableColumns(t, s, "product_bundles")
	for _, name := range []string{"name", "version", "manifest", "created_at"} {
		require.Contains(t, bundleCols, name, "product_bundles must have column %s", name)
		require.True(t, bundleCols[name].notNull, "product_bundles.%s must be NOT NULL", name)
	}
	require.Equal(t, 1, bundleCols["name"].pk, "name must be part of the composite primary key")
	require.Equal(t, 2, bundleCols["version"].pk, "version must be part of the composite primary key")
	require.Equal(t, "INTEGER", bundleCols["created_at"].typ, "created_at must store Unix milliseconds")

	prodCols := tableColumns(t, s, "installed_products")
	for _, name := range []string{
		"name", "bundle_version", "topology", "status", "current_stage",
		"values", "bindings", "replacements", "placement", "error",
		"created_at", "updated_at",
	} {
		require.Contains(t, prodCols, name, "installed_products must have column %s", name)
	}
	require.Equal(t, 1, prodCols["name"].pk, "name must be the primary key")
	for _, name := range []string{
		"bundle_version", "topology", "status", "current_stage",
		"values", "bindings", "replacements", "placement", "error",
		"created_at", "updated_at",
	} {
		require.True(t, prodCols[name].notNull, "installed_products.%s must be NOT NULL", name)
	}
	require.Equal(t, "INTEGER", prodCols["created_at"].typ, "created_at must store Unix milliseconds")
	require.Equal(t, "INTEGER", prodCols["updated_at"].typ, "updated_at must store Unix milliseconds")

	compCols := tableColumns(t, s, "product_components")
	for _, name := range []string{
		"product_name", "component", "deployment_id",
		"current_version", "previous_version", "status",
	} {
		require.Contains(t, compCols, name, "product_components must have column %s", name)
		require.True(t, compCols[name].notNull, "product_components.%s must be NOT NULL", name)
	}
	require.Equal(t, 1, compCols["product_name"].pk, "product_name must be part of the composite primary key")
	require.Equal(t, 2, compCols["component"].pk, "component must be part of the composite primary key")

	routeCols := tableColumns(t, s, "gateway_routes")
	for _, name := range []string{"name", "host", "path", "port", "upstream", "created_at", "updated_at"} {
		require.Contains(t, routeCols, name, "gateway_routes must have column %s", name)
	}
	require.Equal(t, 1, routeCols["name"].pk, "name must be the primary key")
	for _, name := range []string{"host", "path", "port", "upstream", "created_at", "updated_at"} {
		require.True(t, routeCols[name].notNull, "gateway_routes.%s must be NOT NULL", name)
	}
	require.Equal(t, "INTEGER", routeCols["port"].typ)
	require.Equal(t, "INTEGER", routeCols["created_at"].typ, "created_at must store Unix milliseconds")
	require.Equal(t, "INTEGER", routeCols["updated_at"].typ, "updated_at must store Unix milliseconds")
}

func TestBundleRegistryCRUD(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	_, err := s.GetProductBundle(ctx, "opsx", "1.0.0")
	require.ErrorIs(t, err, ErrNotFound)

	b := ProductBundleRecord{
		Name:      "opsx",
		Version:   "1.0.0",
		Manifest:  "apiVersion: opsx.io/v1\nkind: Bundle\nmetadata:\n  name: opsx\n",
		CreatedAt: now,
	}
	require.NoError(t, s.PutProductBundle(ctx, b))
	got, err := s.GetProductBundle(ctx, b.Name, b.Version)
	require.NoError(t, err)
	require.Equal(t, b, got, "all bundle fields must round-trip")

	// Putting the same (name, version) again overwrites the record.
	revised := b
	revised.Manifest = "apiVersion: opsx.io/v1\nkind: Bundle\n# revised\n"
	revised.CreatedAt = now.Add(time.Second)
	require.NoError(t, s.PutProductBundle(ctx, revised))
	got, err = s.GetProductBundle(ctx, b.Name, b.Version)
	require.NoError(t, err)
	require.Equal(t, revised, got, "upsert must overwrite the same primary key")
	list, err := s.ListProductBundles(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1, "upsert must not create a second row")

	// A different version of the same product coexists; newest first.
	next := ProductBundleRecord{
		Name:      "opsx",
		Version:   "1.1.0",
		Manifest:  "apiVersion: opsx.io/v1\nkind: Bundle\n# 1.1.0\n",
		CreatedAt: now.Add(2 * time.Second),
	}
	require.NoError(t, s.PutProductBundle(ctx, next))
	list, err = s.ListProductBundles(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "1.1.0", list[0].Version, "list must be ordered newest first")
	require.Equal(t, "1.0.0", list[1].Version)

	// A fresh store lists an empty slice, not nil.
	empty := openTestStore(t)
	list, err = empty.ListProductBundles(ctx)
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestInstalledProductCRUD(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	_, err := s.GetInstalledProduct(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	p := InstalledProduct{
		Name:          "opsx",
		BundleVersion: "1.0.0",
		Topology:      "single",
		Status:        ProductStatusInstalling,
		CurrentStage:  "backend",
		Values:        `{"system-server":{"port":8080}}`,
		Bindings:      `{"system-server":{"postgres":"ext-pg"}}`,
		Replacements:  `{"postgres":"ext-pg"}`,
		Placement:     `{"system-server":["n1"]}`,
		Error:         "",
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	require.NoError(t, s.CreateInstalledProduct(ctx, p))
	got, err := s.GetInstalledProduct(ctx, p.Name)
	require.NoError(t, err)
	require.Equal(t, p, got, "all product fields must round-trip")

	// A second product with the same name is rejected, not inserted.
	err = s.CreateInstalledProduct(ctx, p)
	require.ErrorIs(t, err, ErrProductExists)
	list, err := s.ListInstalledProducts(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)

	// A different name is accepted; listing is newest first.
	other := p
	other.Name = "other"
	other.CreatedAt = now.Add(time.Second)
	other.UpdatedAt = now.Add(time.Second)
	require.NoError(t, s.CreateInstalledProduct(ctx, other))
	list, err = s.ListInstalledProducts(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "other", list[0].Name, "list must be ordered newest first")
	require.Equal(t, "opsx", list[1].Name)

	// Updating persists the mutable fields and preserves created_at.
	p.Values = `{"system-server":{"port":9090}}`
	p.UpdatedAt = now.Add(2 * time.Second)
	require.NoError(t, s.UpdateInstalledProduct(ctx, p))
	got, err = s.GetInstalledProduct(ctx, p.Name)
	require.NoError(t, err)
	require.Equal(t, p, got)
	require.Equal(t, now.UnixMilli(), got.CreatedAt.UnixMilli(), "created_at must be preserved")

	require.ErrorIs(t, s.UpdateInstalledProduct(ctx, InstalledProduct{Name: "missing"}), ErrNotFound)

	// Deleting removes the product; a second delete reports ErrNotFound.
	require.NoError(t, s.DeleteInstalledProduct(ctx, p.Name))
	_, err = s.GetInstalledProduct(ctx, p.Name)
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, s.DeleteInstalledProduct(ctx, p.Name), ErrNotFound)
	list, err = s.ListInstalledProducts(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "other", list[0].Name)
}

func TestProductStatusTransitions(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	// An empty status defaults to installing.
	p := InstalledProduct{
		Name:          "opsx",
		BundleVersion: "1.0.0",
		Topology:      "single",
		Values:        `{}`,
		Bindings:      `{}`,
		Replacements:  `{}`,
		Placement:     `{}`,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	require.NoError(t, s.CreateInstalledProduct(ctx, p))
	got, err := s.GetInstalledProduct(ctx, p.Name)
	require.NoError(t, err)
	require.Equal(t, ProductStatusInstalling, got.Status)
	p.Status = ProductStatusInstalling

	transitions := []struct {
		status string
		stage  string
		errMsg string
	}{
		{ProductStatusRunning, "", ""},
		{ProductStatusUpgrading, "backend", ""},
		{ProductStatusAwaitingBackup, "backend", ""},
		{ProductStatusFailed, "backend", "component system-server deploy failed"},
		{ProductStatusRunning, "", ""},
	}
	for i, tr := range transitions {
		p.Status = tr.status
		p.CurrentStage = tr.stage
		p.Error = tr.errMsg
		p.UpdatedAt = now.Add(time.Duration(i+1) * time.Second)
		require.NoError(t, s.UpdateInstalledProduct(ctx, p))
		got, err := s.GetInstalledProduct(ctx, p.Name)
		require.NoError(t, err)
		require.Equal(t, p, got, "status transition must round-trip")
		require.Equal(t, now.UnixMilli(), got.CreatedAt.UnixMilli(), "created_at must be preserved")
	}

	// A successful upgrade advances the bundle version.
	p.BundleVersion = "1.1.0"
	p.UpdatedAt = now.Add(10 * time.Second)
	require.NoError(t, s.UpdateInstalledProduct(ctx, p))
	got, err = s.GetInstalledProduct(ctx, p.Name)
	require.NoError(t, err)
	require.Equal(t, "1.1.0", got.BundleVersion)
	require.Equal(t, ProductStatusRunning, got.Status)
	require.Empty(t, got.Error, "error must be clearable")
}

func TestProductComponentUpsert(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	_, err := s.GetProductComponent(ctx, "opsx", "system-server")
	require.ErrorIs(t, err, ErrNotFound)

	// First report: an empty status defaults to pending.
	c := ProductComponent{
		ProductName: "opsx",
		Component:   "system-server",
	}
	require.NoError(t, s.UpsertProductComponent(ctx, c))
	got, err := s.GetProductComponent(ctx, c.ProductName, c.Component)
	require.NoError(t, err)
	c.Status = ProductComponentStatusPending
	require.Equal(t, c, got, "all component fields must round-trip")

	// The same key updates in place instead of creating a second row.
	c.DeploymentID = "dep-1"
	c.CurrentVersion = "1.0.0-1"
	c.Status = ProductComponentStatusDeploying
	require.NoError(t, s.UpsertProductComponent(ctx, c))
	got, err = s.GetProductComponent(ctx, c.ProductName, c.Component)
	require.NoError(t, err)
	require.Equal(t, c, got)
	list, err := s.ListProductComponents(ctx, "opsx")
	require.NoError(t, err)
	require.Len(t, list, 1)

	// Rollback swaps current/previous versions.
	c.Status = ProductComponentStatusRolledBack
	c.CurrentVersion = "0.9.0-1"
	c.PreviousVersion = "1.0.0-1"
	require.NoError(t, s.UpsertProductComponent(ctx, c))
	got, err = s.GetProductComponent(ctx, c.ProductName, c.Component)
	require.NoError(t, err)
	require.Equal(t, c, got)

	// A second component is independent; listing is per product, by name.
	require.NoError(t, s.UpsertProductComponent(ctx, ProductComponent{
		ProductName:    "opsx",
		Component:      "system-web",
		DeploymentID:   "dep-2",
		CurrentVersion: "1.0.0-1",
		Status:         ProductComponentStatusRunning,
	}))
	list, err = s.ListProductComponents(ctx, "opsx")
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "system-server", list[0].Component, "list must be ordered by component name")
	require.Equal(t, "system-web", list[1].Component)

	list, err = s.ListProductComponents(ctx, "missing")
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestGatewayRouteCRUD(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	_, err := s.GetGatewayRoute(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	r := GatewayRouteRecord{
		Name:      "docs",
		Host:      "docs.example.com",
		Path:      "/docs/",
		Port:      8081,
		Upstream:  "system-web",
		CreatedAt: now,
		UpdatedAt: now,
	}
	require.NoError(t, s.CreateGatewayRoute(ctx, r))
	got, err := s.GetGatewayRoute(ctx, r.Name)
	require.NoError(t, err)
	require.Equal(t, r, got, "all route fields must round-trip")

	// A second route with the same name is rejected, not inserted.
	err = s.CreateGatewayRoute(ctx, r)
	require.ErrorIs(t, err, ErrGatewayRouteExists)
	list, err := s.ListGatewayRoutes(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)

	// An empty host means the default (same-machine) gateway.
	api := GatewayRouteRecord{
		Name:      "api",
		Host:      "",
		Path:      "/system-api/",
		Port:      8080,
		Upstream:  "system-server",
		CreatedAt: now.Add(time.Second),
		UpdatedAt: now.Add(time.Second),
	}
	require.NoError(t, s.CreateGatewayRoute(ctx, api))
	list, err = s.ListGatewayRoutes(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "api", list[0].Name, "list must be ordered by name")
	require.Equal(t, "docs", list[1].Name)
	require.Empty(t, list[0].Host)

	require.NoError(t, s.DeleteGatewayRoute(ctx, r.Name))
	_, err = s.GetGatewayRoute(ctx, r.Name)
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, s.DeleteGatewayRoute(ctx, r.Name), ErrNotFound)
	list, err = s.ListGatewayRoutes(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "api", list[0].Name)
}

func TestProductDeleteCascadesComponents(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	product := InstalledProduct{
		Name:          "opsx",
		BundleVersion: "1.0.0",
		Topology:      "single",
		Status:        ProductStatusFailed,
		Values:        `{}`,
		Bindings:      `{}`,
		Replacements:  `{}`,
		Placement:     `{}`,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	require.NoError(t, s.CreateInstalledProduct(ctx, product))
	other := product
	other.Name = "other"
	require.NoError(t, s.CreateInstalledProduct(ctx, other))

	for _, c := range []ProductComponent{
		{ProductName: "opsx", Component: "system-server", DeploymentID: "dep-1", Status: ProductComponentStatusRunning},
		{ProductName: "opsx", Component: "system-web", DeploymentID: "dep-2", Status: ProductComponentStatusFailed},
		{ProductName: "other", Component: "system-server", DeploymentID: "dep-3", Status: ProductComponentStatusRunning},
	} {
		require.NoError(t, s.UpsertProductComponent(ctx, c))
	}

	require.NoError(t, s.DeleteInstalledProduct(ctx, "opsx"))
	_, err := s.GetInstalledProduct(ctx, "opsx")
	require.ErrorIs(t, err, ErrNotFound)

	comps, err := s.ListProductComponents(ctx, "opsx")
	require.NoError(t, err)
	require.Empty(t, comps, "components must be deleted with the product")
	_, err = s.GetProductComponent(ctx, "opsx", "system-server")
	require.ErrorIs(t, err, ErrNotFound)

	// Another product's components are untouched.
	comps, err = s.ListProductComponents(ctx, "other")
	require.NoError(t, err)
	require.Len(t, comps, 1)
	require.Equal(t, "dep-3", comps[0].DeploymentID)
}
