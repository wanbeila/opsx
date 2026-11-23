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

package deployment

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/store"
)

// resolveContext builds the full template rendering context of one node:
// real parameter values (defaults + deployment values + injected secrets),
// referenced config groups, bound dependency outputs (.Deps) and same-node
// system components (.Needs), plus the node/site/instance identity. It is
// the data source that turns render.ValidateContext placeholders into the
// values a package actually renders with (spec 03 sections 5-9, 14).
//
// The second return value lists every secret plaintext used while rendering
// this node — secret parameter values (including the string leaves of map
// values such as tls-cert/pkcs12 and both keys of a rotate:dual secret) and
// decrypted external-service secretRef outputs. Task 8+9 register these for
// masking so they never surface in previews, logs or the API.
//
// Resolution fails closed: a required dependency without a binding, a
// provides/version mismatch, a missing config group, a missing need or a
// secret without a value all return an error rather than rendering empty.
// The dependency services (secrets/cfg/ext) are only consulted when the
// package declares secret params, uses or requires, so a nil service keeps
// legacy packages working.
func (s *Service) resolveContext(ctx context.Context, dep store.DeploymentRecord, node store.Node, pkg *pkgformat.Package) (render.ValidateContext, []string, error) {
	nodeInfo, platform := s.resolveNodeInfo(ctx, node.ID, node.Hostname)
	arch := platformArch(platform)

	rctx := render.NewValidateContext(pkg, arch)
	rctx.Node = nodeInfo
	rctx.Arch = arch
	layout := deploy.NewLayout(pkg, dep.Name)
	rctx.Instance = render.InstanceInfo{Name: layout.Instance, Release: layout.Release, Shared: layout.Shared, Current: layout.Current}
	rctx.Site = s.siteInfo(ctx)

	values, err := parseValues(dep.Values)
	if err != nil {
		return render.ValidateContext{}, nil, err
	}
	if err := pkgformat.ValidateValues(pkg.Params, values); err != nil {
		return render.ValidateContext{}, nil, fmt.Errorf("deployment %s: %w", dep.Name, err)
	}
	for k, v := range values {
		rctx.Params[k] = v
	}

	var secrets []string
	paramSecrets, err := s.resolveSecretParams(ctx, dep, pkg, values, rctx.Params)
	if err != nil {
		return render.ValidateContext{}, nil, err
	}
	secrets = append(secrets, paramSecrets...)

	if err := s.resolveConfig(ctx, dep, pkg, rctx.Config); err != nil {
		return render.ValidateContext{}, nil, err
	}

	depSecrets, err := s.resolveDeps(ctx, dep, pkg, rctx.Deps)
	if err != nil {
		return render.ValidateContext{}, nil, err
	}
	secrets = append(secrets, depSecrets...)

	if err := s.resolveNeeds(ctx, dep, pkg, node.ID, rctx.Needs); err != nil {
		return render.ValidateContext{}, nil, err
	}
	members, err := s.loadClusterMembers(ctx, dep.ID)
	if err != nil {
		return render.ValidateContext{}, nil, err
	}
	rctx.Members = members

	return rctx, dedupStrings(secrets), nil
}

// resolveSecretParams injects every secret parameter into params and returns
// the collected plaintexts. Generated secrets are ensured once and reused;
// user-provided secrets (no generate kind) are stored via SetUserValue. A
// secret with neither a generator nor a user value is rejected. rotate:dual
// secrets arrive as map{current,previous} from sitesecret.Get.
func (s *Service) resolveSecretParams(ctx context.Context, dep store.DeploymentRecord, pkg *pkgformat.Package, values map[string]any, params map[string]any) ([]string, error) {
	specs, err := pkgformat.ParseParamSpecs(pkg.Params)
	if err != nil {
		return nil, fmt.Errorf("deployment %s: %w", dep.Name, err)
	}
	var secrets []string
	for _, name := range sortedMapKeys(specs) {
		spec := specs[name]
		if !spec.Secret {
			continue
		}
		if s.secrets == nil {
			return nil, fmt.Errorf("deployment %s: secret param %q requires the sitesecret service (not configured)", dep.Name, name)
		}
		scope := sitesecret.Scope{DeploymentID: dep.ID, Param: name}
		if spec.Scope == "site" {
			scope = sitesecret.Scope{SiteKey: spec.SiteKey}
		}
		if spec.Generate != "" {
			if _, err := s.secrets.Ensure(ctx, scope, spec); err != nil {
				return nil, fmt.Errorf("deployment %s: secret param %q: %w", dep.Name, name, err)
			}
		} else {
			raw, ok := values[name]
			if !ok {
				return nil, fmt.Errorf("deployment %s: secret param %q requires a user value or a generate kind", dep.Name, name)
			}
			value, ok := raw.(string)
			if !ok {
				return nil, fmt.Errorf("deployment %s: secret param %q user value must be a string, got %T", dep.Name, name, raw)
			}
			if err := s.secrets.SetUserValue(ctx, scope, spec, value); err != nil {
				return nil, fmt.Errorf("deployment %s: secret param %q: %w", dep.Name, name, err)
			}
		}
		value, err := s.secrets.Get(ctx, scope)
		if err != nil {
			return nil, fmt.Errorf("deployment %s: secret param %q: %w", dep.Name, name, err)
		}
		params[name] = value
		collectSecretStrings(value, &secrets)
	}
	return secrets, nil
}

// resolveConfig loads every config group referenced by pkg.Uses into config.
// A referenced group that does not exist is rejected.
func (s *Service) resolveConfig(ctx context.Context, dep store.DeploymentRecord, pkg *pkgformat.Package, config map[string]any) error {
	if len(pkg.Uses) == 0 {
		return nil
	}
	if s.cfg == nil {
		return fmt.Errorf("deployment %s: uses requires the config service (not configured)", dep.Name)
	}
	for _, name := range pkg.Uses {
		rec, err := s.cfg.Get(ctx, name)
		if err != nil {
			return fmt.Errorf("deployment %s: config group %q: %w", dep.Name, name, err)
		}
		values := make(map[string]any)
		if strings.TrimSpace(rec.Values) != "" {
			if err := json.Unmarshal([]byte(rec.Values), &values); err != nil {
				return fmt.Errorf("deployment %s: decode config group %q values: %w", dep.Name, name, err)
			}
		}
		config[name] = values
	}
	return nil
}

// resolveDeps resolves every pkg.Requires entry against dep.Bind into deps,
// returning the decrypted external-service secret plaintexts encountered.
// An unbound optional dependency is omitted; an unbound required one, a
// missing target, a provides mismatch or a version violation is rejected.
func (s *Service) resolveDeps(ctx context.Context, dep store.DeploymentRecord, pkg *pkgformat.Package, deps map[string]any) ([]string, error) {
	if len(pkg.Requires) == 0 {
		return nil, nil
	}
	bind, err := parseBind(dep.Bind)
	if err != nil {
		return nil, fmt.Errorf("deployment %s: %w", dep.Name, err)
	}
	var secrets []string
	for _, name := range sortedMapKeys(pkg.Requires) {
		req := pkg.Requires[name]
		target := strings.TrimSpace(bind[name])
		if target == "" {
			if req.Optional {
				continue
			}
			return nil, fmt.Errorf("deployment %s: required dependency %q is not bound", dep.Name, name)
		}
		outputs, depSecrets, err := s.resolveDepTarget(ctx, dep, req, target)
		if err != nil {
			return nil, fmt.Errorf("deployment %s: dependency %q (target %q): %w", dep.Name, name, target, err)
		}
		deps[name] = outputs
		secrets = append(secrets, depSecrets...)
	}
	return secrets, nil
}

// resolveDepTarget resolves one binding target: a live external service takes
// precedence (ext.Get), otherwise a deployment looked up by name. A retired
// external service yields to the deployment of the same name. It returns
// the target's output map and any secret plaintexts (external secretRef
// outputs). A deployment target must have exactly one running node; multiple
// running nodes are rejected (multi-instance addressing is deferred to P3).
func (s *Service) resolveDepTarget(ctx context.Context, dep store.DeploymentRecord, req pkgformat.RequireSpec, target string) (map[string]any, []string, error) {
	if s.ext != nil {
		es, err := s.ext.Get(ctx, target)
		if err == nil && !es.Retired {
			if es.Provides != req.Provides {
				return nil, nil, fmt.Errorf("provides mismatch: target provides %q, require %q", es.Provides, req.Provides)
			}
			if err := pkgformat.CheckVersion(req.Version, es.Version); err != nil {
				return nil, nil, err
			}
			outputs, err := s.ext.Outputs(ctx, target)
			if err != nil {
				return nil, nil, err
			}
			return outputs, externalSecretStrings(es.Outputs, outputs), nil
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, nil, err
		}
	}

	provider, err := s.deploymentByName(ctx, target)
	if err != nil {
		found, ferr := s.clusterMasterDeployment(ctx, dep.ID, target)
		if ferr != nil {
			return nil, nil, err
		}
		provider = found
	}
	running, err := s.runningNodes(ctx, provider.ID)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case len(running) == 0:
		return nil, nil, fmt.Errorf("target deployment %q has no running node", target)
	case len(running) > 1:
		return nil, nil, fmt.Errorf("target deployment %q runs on %d nodes; multi-instance addressing is deferred to P3", target, len(running))
	}
	dp, err := s.loadPackage(ctx, provider.PackageID, provider.Runtime)
	if err != nil {
		return nil, nil, err
	}
	if !providesMatches(dp.pkg.Provides, dp.pkg.Metadata.Name, req.Provides) {
		return nil, nil, fmt.Errorf("provides mismatch: target provides %v, require %q", dp.pkg.Provides, req.Provides)
	}
	if err := pkgformat.CheckVersion(req.Version, dp.pkg.Metadata.Version); err != nil {
		return nil, nil, err
	}
	pctx, err := s.providerContext(ctx, provider, dp, running[0].NodeID)
	if err != nil {
		return nil, nil, err
	}
	outputs, err := renderOutputs(dp.pkg, pctx)
	if err != nil {
		return nil, nil, err
	}
	return outputs, nil, nil
}

// resolveNeeds resolves the runtime's needs list (same-node scope:node
// components) into needs. Each need must match a running scope:node
// deployment on this node whose package name equals the need; a missing need
// is rejected.
func (s *Service) resolveNeeds(ctx context.Context, dep store.DeploymentRecord, pkg *pkgformat.Package, nodeID string, needs map[string]any) error {
	list, err := runtimeNeeds(pkg, dep.Runtime)
	if err != nil {
		return fmt.Errorf("deployment %s: %w", dep.Name, err)
	}
	for _, need := range list {
		outputs, err := s.resolveNeed(ctx, need, nodeID)
		if err != nil {
			return fmt.Errorf("deployment %s: need %q: %w", dep.Name, need, err)
		}
		needs[need] = outputs
	}
	return nil
}

// resolveNeed finds the running scope:node deployment providing need on
// nodeID and renders its outputs against that node's context.
func (s *Service) resolveNeed(ctx context.Context, need, nodeID string) (map[string]any, error) {
	deployments, err := s.store.ListDeployments(ctx)
	if err != nil {
		return nil, err
	}
	for _, provider := range deployments {
		running, err := s.runningNodes(ctx, provider.ID)
		if err != nil {
			return nil, err
		}
		onNode := false
		for _, n := range running {
			if n.NodeID == nodeID {
				onNode = true
				break
			}
		}
		if !onNode {
			continue
		}
		dp, err := s.loadPackage(ctx, provider.PackageID, provider.Runtime)
		if err != nil {
			return nil, err
		}
		if dp.pkg.Scope != "node" || dp.pkg.Metadata.Name != need {
			continue
		}
		pctx, err := s.providerContext(ctx, provider, dp, nodeID)
		if err != nil {
			return nil, err
		}
		return renderOutputs(dp.pkg, pctx)
	}
	return nil, fmt.Errorf("no running scope:node deployment %q on node %s", need, nodeID)
}

// providerContext builds the rendering context of a dependency provider:
// its package defaults overlaid with its deployment values plus its node
// facts. Provider secrets are not resolved here — outputs templates address
// the provider through .Node/.Params (spec 03 section 17.2).
func (s *Service) providerContext(ctx context.Context, provider store.DeploymentRecord, dp *deployPackage, nodeID string) (render.ValidateContext, error) {
	info, platform := s.resolveNodeInfo(ctx, nodeID, nodeID)
	arch := platformArch(platform)
	pctx := render.NewValidateContext(dp.pkg, arch)
	pctx.Node = info
	pctx.Arch = arch
	values, err := parseValues(provider.Values)
	if err != nil {
		return render.ValidateContext{}, err
	}
	for k, v := range values {
		pctx.Params[k] = v
	}
	members, err := s.loadClusterMembers(ctx, provider.ID)
	if err != nil {
		return render.ValidateContext{}, err
	}
	pctx.Members = members
	return pctx, nil
}

// loadClusterMembers groups every member of depID's cluster by role.
// A deployment that is not a cluster member yields an empty map.
func (s *Service) loadClusterMembers(ctx context.Context, depID string) (map[string][]render.ClusterMember, error) {
	var product, component string
	err := s.store.DB().QueryRowContext(ctx,
		`SELECT product_name, component FROM cluster_members WHERE deployment_id = ?`, depID).Scan(&product, &component)
	if errors.Is(err, sql.ErrNoRows) {
		return map[string][]render.ClusterMember{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("deployment: cluster membership of %s: %w", depID, err)
	}
	rows, err := s.store.DB().QueryContext(ctx,
		`SELECT role, node_id, member_index FROM cluster_members WHERE product_name = ? AND component = ?`,
		product, component)
	if err != nil {
		return nil, fmt.Errorf("deployment: list cluster members %s/%s: %w", product, component, err)
	}
	type memberRow struct {
		role   string
		nodeID string
		index  int
	}
	var listed []memberRow
	for rows.Next() {
		var row memberRow
		if err := rows.Scan(&row.role, &row.nodeID, &row.index); err != nil {
			rows.Close()
			return nil, err
		}
		listed = append(listed, row)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	grouped := map[string][]render.ClusterMember{}
	for _, row := range listed {
		info, _ := s.resolveNodeInfo(ctx, row.nodeID, row.nodeID)
		grouped[row.role] = append(grouped[row.role], render.ClusterMember{
			Node:  map[string]string{"ip": info.IP, "hostname": info.Hostname},
			Role:  row.role,
			Index: row.index,
		})
	}
	return grouped, nil
}

// clusterMasterDeployment resolves a component name to the master deployment
// of the same product as dependentID. The caller may be the primary recorded
// on product_components or a replica or sentinel recorded only in
// cluster_members. A component name shared by another product is not a match.
func (s *Service) clusterMasterDeployment(ctx context.Context, dependentID, component string) (store.DeploymentRecord, error) {
	var product string
	err := s.store.DB().QueryRowContext(ctx,
		`SELECT product_name FROM product_components WHERE deployment_id = ?`, dependentID).Scan(&product)
	if errors.Is(err, sql.ErrNoRows) {
		err = s.store.DB().QueryRowContext(ctx,
			`SELECT product_name FROM cluster_members WHERE deployment_id = ?`, dependentID).Scan(&product)
	}
	if err != nil {
		return store.DeploymentRecord{}, err
	}
	var id string
	err = s.store.DB().QueryRowContext(ctx,
		`SELECT deployment_id FROM cluster_members WHERE product_name = ? AND component = ? AND role = 'master'`,
		product, component).Scan(&id)
	if err != nil {
		return store.DeploymentRecord{}, err
	}
	return s.store.GetDeployment(ctx, id)
}

// RebuildDependentFiles re-renders one deployment's file.write steps from
// the current context, including cluster members on the provider, and
// refreshes expected_files to those bytes. The unit name is the package's
// systemd unit without the .service suffix.
func (s *Service) RebuildDependentFiles(ctx context.Context, depID string) ([]*agentv1.Step, string, string, error) {
	rec, err := s.store.GetDeployment(ctx, depID)
	if err != nil {
		return nil, "", "", err
	}
	dp, err := s.loadPackage(ctx, rec.PackageID, rec.Runtime)
	if err != nil {
		return nil, "", "", err
	}
	group, nodeIDs, err := parseTargets(rec.Targets)
	if err != nil {
		return nil, "", "", err
	}
	targets, err := s.expandTargets(ctx, group, nodeIDs)
	if err != nil {
		return nil, "", "", err
	}
	if len(targets) == 0 {
		return nil, "", "", fmt.Errorf("deployment %s: no targets", rec.Name)
	}
	nodeID := targets[0]
	node, err := s.store.GetNode(ctx, nodeID)
	if err != nil {
		return nil, "", "", err
	}
	rctx, _, err := s.resolveContext(ctx, rec, node, dp.pkg)
	if err != nil {
		return nil, "", "", err
	}
	opts := deploy.BuildOptions{Arch: rctx.Arch, Instance: rec.Name, Context: &rctx}
	built, _, err := deploy.BuildSystemdSteps(dp.pkg, dp.lock, dp.templates, opts)
	if err != nil {
		return nil, "", "", err
	}
	writes := make([]*agentv1.Step, 0)
	for _, step := range built {
		if step.GetModule() == "file.write" {
			writes = append(writes, step)
		}
	}
	if err := recordExpectedFiles(ctx, s.store, rec.ID, nodeID, writes, deploy.NewLayout(dp.pkg, rec.Name)); err != nil {
		return nil, "", "", err
	}
	return writes, systemdUnitName(dp.pkg), nodeID, nil
}

func systemdUnitName(pkg *pkgformat.Package) string {
	name := "opsx-" + pkg.Metadata.Name
	node, ok := pkg.Runtimes["systemd"]
	if !ok {
		return name
	}
	var rt struct {
		Unit struct {
			Name string `yaml:"name"`
		} `yaml:"unit"`
	}
	if err := node.Decode(&rt); err != nil || rt.Unit.Name == "" {
		return name
	}
	return rt.Unit.Name
}

// renderOutputs renders every package output template against pctx, returning
// the output name → rendered string map exposed to dependents.
func renderOutputs(pkg *pkgformat.Package, pctx render.ValidateContext) (map[string]any, error) {
	out := make(map[string]any, len(pkg.Outputs))
	for _, name := range sortedMapKeys(pkg.Outputs) {
		rendered, err := render.Render(pkg.Outputs[name], pctx)
		if err != nil {
			return nil, fmt.Errorf("output %q: %w", name, err)
		}
		out[name] = rendered
	}
	return out, nil
}

// resolveNodeInfo decodes the node's latest facts into a render.NodeInfo and
// its os/arch platform. Missing or undecodable facts fall back to linux/amd64
// (matching nodePlatform); the IP falls back to 127.0.0.1 and the hostname to
// fallbackHostname when facts do not report them.
func (s *Service) resolveNodeInfo(ctx context.Context, nodeID, fallbackHostname string) (render.NodeInfo, string) {
	info := render.NodeInfo{IP: "127.0.0.1", Hostname: fallbackHostname, Arch: "amd64", OS: "linux"}
	blob, err := s.store.GetFacts(ctx, nodeID)
	if err != nil {
		return info, defaultPlatform
	}
	var f agentv1.Facts
	if err := proto.Unmarshal(blob, &f); err != nil {
		s.log.Warn("deployment: decode node facts for resolve", "node_id", nodeID, "err", err)
		return info, defaultPlatform
	}
	if arch := f.GetArch(); arch != "" {
		info.Arch = arch
	}
	if osName := f.GetOs(); osName != "" {
		info.OS = osName
	}
	if hostname := f.GetHostname(); hostname != "" {
		info.Hostname = hostname
	}
	info.IP = pickNodeIP(&f)
	return info, info.OS + "/" + info.Arch
}

// pickNodeIP selects the node's primary address from its NICs: the first
// non-loopback, non-link-local IPv4 address, falling back to a global IPv6
// address and finally 127.0.0.1. CIDR prefixes and IPv6 zones are stripped.
func pickNodeIP(f *agentv1.Facts) string {
	var ipv6 string
	for _, nic := range f.GetNics() {
		for _, addr := range nic.GetAddrs() {
			host := addr
			if i := strings.Index(host, "/"); i >= 0 {
				host = host[:i]
			}
			if i := strings.Index(host, "%"); i >= 0 {
				host = host[:i]
			}
			ip := net.ParseIP(host)
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				continue
			}
			if ip.To4() != nil {
				return ip.String()
			}
			if ipv6 == "" {
				ipv6 = ip.String()
			}
		}
	}
	if ipv6 != "" {
		return ipv6
	}
	return "127.0.0.1"
}

// siteInfo reads the site name and domain from settings, defaulting to
// opsx / opsx.local when unset.
func (s *Service) siteInfo(ctx context.Context) render.SiteInfo {
	info := render.SiteInfo{Name: "opsx", Domain: "opsx.local"}
	if v, err := s.store.GetSetting(ctx, "site_name"); err == nil && v != "" {
		info.Name = v
	}
	if v, err := s.store.GetSetting(ctx, "site_domain"); err == nil && v != "" {
		info.Domain = v
	}
	return info
}

// deploymentByName finds a deployment by its name, or reports that the
// binding target does not exist.
func (s *Service) deploymentByName(ctx context.Context, name string) (store.DeploymentRecord, error) {
	deployments, err := s.store.ListDeployments(ctx)
	if err != nil {
		return store.DeploymentRecord{}, err
	}
	for _, d := range deployments {
		if d.Name == name {
			return d, nil
		}
	}
	return store.DeploymentRecord{}, fmt.Errorf("binding target %q does not exist", name)
}

// runningNodes returns the deployment's nodes currently in the running state.
func (s *Service) runningNodes(ctx context.Context, depID string) ([]store.DeploymentNode, error) {
	nodes, err := s.store.ListDeploymentNodes(ctx, depID)
	if err != nil {
		return nil, err
	}
	running := make([]store.DeploymentNode, 0, len(nodes))
	for _, n := range nodes {
		if n.Status == store.DeploymentNodeStatusRunning {
			running = append(running, n)
		}
	}
	return running, nil
}

// runtimeNeeds decodes the needs list of the deployment's runtime declaration.
// A runtime without needs (or an absent runtime) yields an empty list.
func runtimeNeeds(pkg *pkgformat.Package, runtime string) ([]string, error) {
	node, ok := pkg.Runtimes[runtime]
	if !ok || node.Kind == 0 {
		return nil, nil
	}
	var rt struct {
		Needs []string `yaml:"needs"`
	}
	if err := node.Decode(&rt); err != nil {
		return nil, fmt.Errorf("decode %s runtime needs: %w", runtime, err)
	}
	return rt.Needs, nil
}

// parseBind decodes the bind JSON (map[dependency name]target name); an empty
// string yields an empty map.
func parseBind(raw string) (map[string]string, error) {
	bind := make(map[string]string)
	if strings.TrimSpace(raw) == "" {
		return bind, nil
	}
	if err := json.Unmarshal([]byte(raw), &bind); err != nil {
		return nil, fmt.Errorf("parse bind: %w", err)
	}
	return bind, nil
}

// providesMatches reports whether a provider's provides list satisfies want.
// An empty list defaults to the package name (spec 03 section 4).
func providesMatches(provides []string, pkgName, want string) bool {
	if len(provides) == 0 {
		return pkgName == want
	}
	return slices.Contains(provides, want)
}

// collectSecretStrings appends every non-empty string leaf of v (recursing
// into maps and slices) to out. It captures map-valued secrets such as
// tls-cert/pkcs12 and both keys of a rotate:dual secret.
func collectSecretStrings(v any, out *[]string) {
	switch t := v.(type) {
	case string:
		if t != "" {
			*out = append(*out, t)
		}
	case map[string]any:
		for _, val := range t {
			collectSecretStrings(val, out)
		}
	case []any:
		for _, val := range t {
			collectSecretStrings(val, out)
		}
	}
}

// externalSecretStrings collects the plaintexts of an external service's
// secretRef outputs: rawOutputs is the stored JSON (keeping secretRef
// references) and resolved is the decrypted output map from ext.Outputs.
func externalSecretStrings(rawOutputs string, resolved map[string]any) []string {
	var raw map[string]any
	if err := json.Unmarshal([]byte(rawOutputs), &raw); err != nil {
		return nil
	}
	var out []string
	for key, value := range raw {
		m, ok := value.(map[string]any)
		if !ok {
			continue
		}
		if ref, ok := m["secretRef"].(string); ok && ref != "" {
			collectSecretStrings(resolved[key], &out)
		}
	}
	return out
}

// sortedMapKeys returns the keys of m in sorted order for deterministic
// resolution and error reporting.
func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// dedupStrings returns the unique non-empty strings of in, preserving order.
func dedupStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
