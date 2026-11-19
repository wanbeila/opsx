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
	"errors"
	"fmt"
	"time"
)

// ErrBundleExists reports a duplicate product bundle (name, version).
// PutProductBundle upserts instead of returning it; the sentinel is
// available for callers that need create-only semantics.
var ErrBundleExists = errors.New("product bundle version already exists")

// ErrProductExists is returned when creating an installed product whose
// name is already taken by another product.
var ErrProductExists = errors.New("product name already exists")

// ErrGatewayRouteExists is returned when creating a gateway route whose
// name is already taken by another route.
var ErrGatewayRouteExists = errors.New("gateway route name already exists")

// Installed product status values.
const (
	ProductStatusInstalling     = "installing"
	ProductStatusRunning        = "running"
	ProductStatusUpgrading      = "upgrading"
	ProductStatusAwaitingBackup = "awaiting_backup"
	ProductStatusFailed         = "failed"
)

// Product component status values.
const (
	ProductComponentStatusPending        = "pending"
	ProductComponentStatusDeploying      = "deploying"
	ProductComponentStatusRunning        = "running"
	ProductComponentStatusFailed         = "failed"
	ProductComponentStatusRolledBack     = "rolled_back"
	ProductComponentStatusAwaitingBackup = "awaiting_backup"
)

// ProductBundleRecord is one registered bundle version. Manifest holds
// the bundle.yaml content verbatim; the primary key is (Name, Version).
type ProductBundleRecord struct {
	Name      string
	Version   string
	Manifest  string
	CreatedAt time.Time
}

// InstalledProduct is the orchestration state of one installed product.
// Values, Bindings, Replacements and Placement hold JSON sections as
// strings (component values, binding overrides, component-to-external
// service replacements and component-to-node placement). CurrentStage
// names the stage being executed (or the failed stage to resume from);
// Error holds the failure reason, empty when healthy. Status is
// installing|running|upgrading|awaiting_backup|failed.
type InstalledProduct struct {
	Name          string
	BundleVersion string
	Topology      string
	Status        string
	CurrentStage  string
	Values        string
	Bindings      string
	Replacements  string
	Placement     string
	Error         string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// ProductComponent is the rollout state of one component within an
// installed product, mirroring DeploymentNode. CurrentVersion and
// PreviousVersion track the package release the component runs and the
// one it ran before. Status is
// pending|deploying|running|failed|rolled_back|awaiting_backup.
type ProductComponent struct {
	ProductName     string
	Component       string
	DeploymentID    string
	CurrentVersion  string
	PreviousVersion string
	Status          string
}

// GatewayRouteRecord is a customer-registered custom gateway route. An
// empty Host means the default (same-machine) gateway; Upstream names the
// target component or upstream address.
type GatewayRouteRecord struct {
	Name      string
	Host      string
	Path      string
	Port      int
	Upstream  string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// productBundleColumns is the canonical column list used by product
// bundle queries; it must stay in sync with scanProductBundle.
const productBundleColumns = `name, version, manifest, created_at`

// installedProductColumns is the canonical column list used by installed
// product queries; it must stay in sync with scanInstalledProduct.
// "values" is quoted because it is a SQLite reserved word.
const installedProductColumns = `name, bundle_version, topology, status, current_stage, "values", bindings, replacements, placement, error, created_at, updated_at`

// productComponentColumns is the canonical column list used by product
// component queries; it must stay in sync with scanProductComponent.
const productComponentColumns = `product_name, component, deployment_id, current_version, previous_version, status`

// gatewayRouteColumns is the canonical column list used by gateway route
// queries; it must stay in sync with scanGatewayRoute.
const gatewayRouteColumns = `name, host, path, port, upstream, created_at, updated_at`

// PutProductBundle registers a bundle version, overwriting the manifest
// and created_at when the same (name, version) is put again.
func (s *Store) PutProductBundle(ctx context.Context, b ProductBundleRecord) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO product_bundles (`+productBundleColumns+`) VALUES (?, ?, ?, ?)
		 ON CONFLICT(name, version) DO UPDATE SET
		   manifest = excluded.manifest,
		   created_at = excluded.created_at`,
		b.Name, b.Version, b.Manifest, b.CreatedAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: put product bundle %q/%q: %w", b.Name, b.Version, err)
	}
	return nil
}

// GetProductBundle returns the registered bundle version, or ErrNotFound.
func (s *Store) GetProductBundle(ctx context.Context, name, version string) (ProductBundleRecord, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+productBundleColumns+` FROM product_bundles WHERE name = ? AND version = ?`,
		name, version)
	b, err := scanProductBundle(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ProductBundleRecord{}, ErrNotFound
	}
	if err != nil {
		return ProductBundleRecord{}, fmt.Errorf("store: get product bundle %q/%q: %w", name, version, err)
	}
	return b, nil
}

// ListProductBundles returns all registered bundle versions ordered
// newest first (ties broken by name and version).
func (s *Store) ListProductBundles(ctx context.Context) ([]ProductBundleRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+productBundleColumns+` FROM product_bundles ORDER BY created_at DESC, name, version`)
	if err != nil {
		return nil, fmt.Errorf("store: list product bundles: %w", err)
	}
	defer rows.Close()
	bundles := make([]ProductBundleRecord, 0)
	for rows.Next() {
		b, err := scanProductBundle(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list product bundles: %w", err)
		}
		bundles = append(bundles, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list product bundles: %w", err)
	}
	return bundles, nil
}

// CreateInstalledProduct inserts a new installed product after checking
// name uniqueness inside the same transaction: if another product already
// uses the name, it returns ErrProductExists. An empty Status defaults to
// installing.
func (s *Store) CreateInstalledProduct(ctx context.Context, p InstalledProduct) error {
	if p.Status == "" {
		p.Status = ProductStatusInstalling
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: create installed product %q: %w", p.Name, err)
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM installed_products WHERE name = ?`, p.Name).Scan(&exists); err != nil {
		return fmt.Errorf("store: create installed product %q: %w", p.Name, err)
	}
	if exists > 0 {
		return ErrProductExists
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO installed_products (`+installedProductColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Name, p.BundleVersion, p.Topology, p.Status, p.CurrentStage, p.Values, p.Bindings, p.Replacements, p.Placement, p.Error, p.CreatedAt.UnixMilli(), p.UpdatedAt.UnixMilli()); err != nil {
		return fmt.Errorf("store: create installed product %q: %w", p.Name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: create installed product %q: %w", p.Name, err)
	}
	return nil
}

// GetInstalledProduct returns the installed product with the given name,
// or ErrNotFound.
func (s *Store) GetInstalledProduct(ctx context.Context, name string) (InstalledProduct, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+installedProductColumns+` FROM installed_products WHERE name = ?`, name)
	p, err := scanInstalledProduct(row)
	if errors.Is(err, sql.ErrNoRows) {
		return InstalledProduct{}, ErrNotFound
	}
	if err != nil {
		return InstalledProduct{}, fmt.Errorf("store: get installed product %q: %w", name, err)
	}
	return p, nil
}

// ListInstalledProducts returns all installed products ordered newest
// first (ties broken by name).
func (s *Store) ListInstalledProducts(ctx context.Context) ([]InstalledProduct, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+installedProductColumns+` FROM installed_products ORDER BY created_at DESC, name`)
	if err != nil {
		return nil, fmt.Errorf("store: list installed products: %w", err)
	}
	defer rows.Close()
	products := make([]InstalledProduct, 0)
	for rows.Next() {
		p, err := scanInstalledProduct(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list installed products: %w", err)
		}
		products = append(products, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list installed products: %w", err)
	}
	return products, nil
}

// UpdateInstalledProduct refreshes the mutable fields of an installed
// product (bundle version, topology, status, stage, JSON sections and
// error), preserving created_at. It returns ErrNotFound when no product
// has the given name.
func (s *Store) UpdateInstalledProduct(ctx context.Context, p InstalledProduct) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE installed_products SET bundle_version = ?, topology = ?, status = ?, current_stage = ?,
		   "values" = ?, bindings = ?, replacements = ?, placement = ?, error = ?, updated_at = ?
		 WHERE name = ?`,
		p.BundleVersion, p.Topology, p.Status, p.CurrentStage, p.Values, p.Bindings, p.Replacements, p.Placement, p.Error, p.UpdatedAt.UnixMilli(), p.Name)
	return checkUpdated(res, err, "update installed product", p.Name)
}

// DeleteInstalledProduct removes the installed product and its component
// state in one transaction. It returns ErrNotFound when no product has
// the given name.
func (s *Store) DeleteInstalledProduct(ctx context.Context, name string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: delete installed product %q: %w", name, err)
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `DELETE FROM installed_products WHERE name = ?`, name)
	if err := checkUpdated(res, err, "delete installed product", name); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM product_components WHERE product_name = ?`, name); err != nil {
		return fmt.Errorf("store: delete installed product %q: %w", name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: delete installed product %q: %w", name, err)
	}
	return nil
}

// UpsertProductComponent inserts or replaces the rollout state of one
// component within an installed product, keyed by (product_name,
// component). An empty Status defaults to pending.
func (s *Store) UpsertProductComponent(ctx context.Context, c ProductComponent) error {
	if c.Status == "" {
		c.Status = ProductComponentStatusPending
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO product_components (`+productComponentColumns+`) VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(product_name, component) DO UPDATE SET
		   deployment_id = excluded.deployment_id,
		   current_version = excluded.current_version,
		   previous_version = excluded.previous_version,
		   status = excluded.status`,
		c.ProductName, c.Component, c.DeploymentID, c.CurrentVersion, c.PreviousVersion, c.Status)
	if err != nil {
		return fmt.Errorf("store: upsert product component %q/%q: %w", c.ProductName, c.Component, err)
	}
	return nil
}

// GetProductComponent returns the rollout state of one component within
// an installed product, or ErrNotFound.
func (s *Store) GetProductComponent(ctx context.Context, productName, component string) (ProductComponent, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+productComponentColumns+` FROM product_components WHERE product_name = ? AND component = ?`,
		productName, component)
	c, err := scanProductComponent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ProductComponent{}, ErrNotFound
	}
	if err != nil {
		return ProductComponent{}, fmt.Errorf("store: get product component %q/%q: %w", productName, component, err)
	}
	return c, nil
}

// ListProductComponents returns the component state of an installed
// product ordered by component name.
func (s *Store) ListProductComponents(ctx context.Context, productName string) ([]ProductComponent, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+productComponentColumns+` FROM product_components WHERE product_name = ? ORDER BY component`,
		productName)
	if err != nil {
		return nil, fmt.Errorf("store: list product components %q: %w", productName, err)
	}
	defer rows.Close()
	components := make([]ProductComponent, 0)
	for rows.Next() {
		c, err := scanProductComponent(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list product components %q: %w", productName, err)
		}
		components = append(components, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list product components %q: %w", productName, err)
	}
	return components, nil
}

// CreateGatewayRoute inserts a new custom gateway route after checking
// name uniqueness inside the same transaction: if another route already
// uses the name, it returns ErrGatewayRouteExists.
func (s *Store) CreateGatewayRoute(ctx context.Context, r GatewayRouteRecord) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: create gateway route %q: %w", r.Name, err)
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM gateway_routes WHERE name = ?`, r.Name).Scan(&exists); err != nil {
		return fmt.Errorf("store: create gateway route %q: %w", r.Name, err)
	}
	if exists > 0 {
		return ErrGatewayRouteExists
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO gateway_routes (`+gatewayRouteColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		r.Name, r.Host, r.Path, r.Port, r.Upstream, r.CreatedAt.UnixMilli(), r.UpdatedAt.UnixMilli()); err != nil {
		return fmt.Errorf("store: create gateway route %q: %w", r.Name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: create gateway route %q: %w", r.Name, err)
	}
	return nil
}

// GetGatewayRoute returns the gateway route with the given name, or
// ErrNotFound.
func (s *Store) GetGatewayRoute(ctx context.Context, name string) (GatewayRouteRecord, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+gatewayRouteColumns+` FROM gateway_routes WHERE name = ?`, name)
	r, err := scanGatewayRoute(row)
	if errors.Is(err, sql.ErrNoRows) {
		return GatewayRouteRecord{}, ErrNotFound
	}
	if err != nil {
		return GatewayRouteRecord{}, fmt.Errorf("store: get gateway route %q: %w", name, err)
	}
	return r, nil
}

// ListGatewayRoutes returns all custom gateway routes ordered by name.
func (s *Store) ListGatewayRoutes(ctx context.Context) ([]GatewayRouteRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+gatewayRouteColumns+` FROM gateway_routes ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: list gateway routes: %w", err)
	}
	defer rows.Close()
	routes := make([]GatewayRouteRecord, 0)
	for rows.Next() {
		r, err := scanGatewayRoute(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list gateway routes: %w", err)
		}
		routes = append(routes, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list gateway routes: %w", err)
	}
	return routes, nil
}

// DeleteGatewayRoute removes the gateway route with the given name. It
// returns ErrNotFound when no route has the given name.
func (s *Store) DeleteGatewayRoute(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM gateway_routes WHERE name = ?`, name)
	return checkUpdated(res, err, "delete gateway route", name)
}

// scanProductBundle decodes one product_bundles row. It accepts both
// *sql.Row and *sql.Rows.
func scanProductBundle(row interface{ Scan(dest ...any) error }) (ProductBundleRecord, error) {
	var b ProductBundleRecord
	var createdAt int64
	err := row.Scan(&b.Name, &b.Version, &b.Manifest, &createdAt)
	if err != nil {
		return ProductBundleRecord{}, err
	}
	b.CreatedAt = time.UnixMilli(createdAt)
	return b, nil
}

// scanInstalledProduct decodes one installed_products row. It accepts
// both *sql.Row and *sql.Rows.
func scanInstalledProduct(row interface{ Scan(dest ...any) error }) (InstalledProduct, error) {
	var p InstalledProduct
	var createdAt, updatedAt int64
	err := row.Scan(&p.Name, &p.BundleVersion, &p.Topology, &p.Status, &p.CurrentStage, &p.Values, &p.Bindings, &p.Replacements, &p.Placement, &p.Error, &createdAt, &updatedAt)
	if err != nil {
		return InstalledProduct{}, err
	}
	p.CreatedAt = time.UnixMilli(createdAt)
	p.UpdatedAt = time.UnixMilli(updatedAt)
	return p, nil
}

// scanProductComponent decodes one product_components row. It accepts
// both *sql.Row and *sql.Rows.
func scanProductComponent(row interface{ Scan(dest ...any) error }) (ProductComponent, error) {
	var c ProductComponent
	err := row.Scan(&c.ProductName, &c.Component, &c.DeploymentID, &c.CurrentVersion, &c.PreviousVersion, &c.Status)
	if err != nil {
		return ProductComponent{}, err
	}
	return c, nil
}

// scanGatewayRoute decodes one gateway_routes row. It accepts both
// *sql.Row and *sql.Rows.
func scanGatewayRoute(row interface{ Scan(dest ...any) error }) (GatewayRouteRecord, error) {
	var r GatewayRouteRecord
	var createdAt, updatedAt int64
	err := row.Scan(&r.Name, &r.Host, &r.Path, &r.Port, &r.Upstream, &createdAt, &updatedAt)
	if err != nil {
		return GatewayRouteRecord{}, err
	}
	r.CreatedAt = time.UnixMilli(createdAt)
	r.UpdatedAt = time.UnixMilli(updatedAt)
	return r, nil
}
