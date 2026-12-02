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

// Package deploy turns package runtime declarations into agent task step
// sequences. It covers the systemd and compose runtimes of
// docs/specs/03-package-format.md sections 7.1-7.3 and 17.4: artifact
// fetch/extract (docker load for compose images), rendered configuration
// files, unit generation, install/start (compose up) and readiness
// probing, laid out under the instance directory convention of
// docs/specs/01-architecture.md section 4. Services reference the current
// symlink (Instance.Current); release.switch points it at the release
// directory before install/start — first install included — so upgrades
// and rollbacks only switch the symlink and restart.
package deploy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"go.yaml.in/yaml/v3"
)

// AppsRoot is the parent directory of every instance directory on a
// managed node (spec 01 section 4).
const AppsRoot = "/opt/opsx/apps"

// unitPrefix is the mandatory prefix of platform-generated unit names
// (spec 03 section 7.1); the agent's local policy only allows opsx- units.
const unitPrefix = "opsx-"

// Layout describes the on-node directories of one package instance.
type Layout struct {
	Instance string // scope:node → package name; scope:instance → caller-chosen
	Base     string // AppsRoot/<instance>
	Release  string // Base/releases/<version>-<revision>
	Shared   string // Base/shared
	Current  string // Base/current — symlink switched atomically by release.switch
}

// NewLayout computes the instance layout for pkg. scope:node packages
// ignore the instance argument and always use the package name; an empty
// instance also falls back to the package name.
func NewLayout(pkg *pkgformat.Package, instance string) Layout {
	if pkg.Scope == "node" || instance == "" {
		instance = pkg.Metadata.Name
	}
	base := path.Join(AppsRoot, instance)
	return Layout{
		Instance: instance,
		Base:     base,
		Release:  path.Join(base, "releases", fmt.Sprintf("%s-%d", pkg.Metadata.Version, pkg.Metadata.Revision)),
		Shared:   path.Join(base, "shared"),
		Current:  path.Join(base, "current"),
	}
}

// RegistryCredential holds decrypted pull credentials for an external OCI
// container registry (e.g. Huawei Cloud SWR or Harbor).
type RegistryCredential struct {
	Server   string
	Prefix   string
	Username string
	Password string
}

// BuildOptions carries the per-node inputs of a build.
type BuildOptions struct {
	Arch     string         // target architecture, e.g. amd64 (from linux/amd64)
	Instance string         // instance name override; scope:node packages ignore it
	Params   map[string]any // params merged over the package defaults

	// Context, when non-nil, is used verbatim as the template rendering
	// context, overriding Arch/Params (the caller has already resolved the
	// full context — secret params, config groups, dependency outputs and
	// needs). Instance still drives the on-node layout. A nil Context keeps
	// the legacy behavior of building a context from Arch/Params/Instance.
	Context *render.ValidateContext

	// AllowOnlinePull permits online image pulls (docker.pull) when a compose
	// image artifact is absent from the offline lock, and permits online
	// docker.install for the built-in docker-engine package when no offline
	// static tarball is locked.
	AllowOnlinePull bool

	// Registries provides external OCI registry credentials matched by longest
	// image reference prefix during online docker.pull.
	Registries []RegistryCredential
}

// buildContext resolves the template rendering context of a build: the
// caller-supplied Context when present, otherwise a fresh validation
// context overlaid with opts.Params and the instance layout.
func buildContext(pkg *pkgformat.Package, layout Layout, opts BuildOptions) render.ValidateContext {
	if opts.Context != nil {
		return *opts.Context
	}
	ctx := render.NewValidateContext(pkg, opts.Arch)
	for k, v := range opts.Params {
		ctx.Params[k] = v
	}
	ctx.Instance = render.InstanceInfo{Name: layout.Instance, Release: layout.Release, Shared: layout.Shared, Current: layout.Current}
	return ctx
}

// RenderedFile is one rendered file of a build, for deployment preview.
type RenderedFile struct {
	Path    string
	Content string
	Mode    string // octal string, e.g. "0644"
}

// systemdRuntime is the decoded runtimes.systemd declaration.
type systemdRuntime struct {
	Artifacts []artifactSpec `yaml:"artifacts"`
	Files     []fileSpec     `yaml:"files"`
	Unit      unitSpec       `yaml:"unit"`
}

type artifactSpec struct {
	Src     string `yaml:"src"`
	Dest    string `yaml:"dest"`
	Extract bool   `yaml:"extract"`
}

type fileSpec struct {
	Template string `yaml:"template"`
	Dest     string `yaml:"dest"`
}

type unitSpec struct {
	Name    string   `yaml:"name"`
	Exec    string   `yaml:"exec"`
	User    string   `yaml:"user"`
	EnvFile string   `yaml:"env_file"`
	Restart string   `yaml:"restart"`
	After   []string `yaml:"after"`
}

// resourcesSpec is the decoded top-level resources declaration (spec 7.3).
type resourcesSpec struct {
	Memory struct {
		Limit string `yaml:"limit"`
	} `yaml:"memory"`
	CPU struct {
		Limit string `yaml:"limit"`
	} `yaml:"cpu"`
}

// readinessSpec is the decoded health.readiness declaration (spec 11).
type readinessSpec struct {
	Exec *struct {
		Command []string `yaml:"command"`
	} `yaml:"exec"`
	HTTP *struct {
		URL string `yaml:"url"`
	} `yaml:"http"`
	TCP *struct {
		Addr string `yaml:"addr"`
	} `yaml:"tcp"`
	Period   string `yaml:"period"`
	Timeout  string `yaml:"timeout"`
	Failures int    `yaml:"failures"`
}

// BuildSystemdSteps builds the task step sequence installing pkg's
// systemd runtime on a node of opts.Arch:
//
//  1. artifact.fetch per artifact (lock matched by rendered src, falling
//     back to the raw template key), plus file.extract when extract:true
//  2. file.write per rendered file (shared/ prefix → Shared dir; the
//     unit's env_file is written 0600)
//  3. file.write of the generated main unit (opsx- prefix enforced)
//  4. release.switch — current → Release; units reference Current, so
//     the symlink is switched before install, first install included
//  5. systemd.install — extra units (files dest units/*.service, sorted
//     by name) before the main unit
//  6. systemd.start — same order
//  7. health.wait from pkg.Health["readiness"], skipped when absent
//
// templates holds the package's template contents keyed by package-relative
// path (e.g. "templates/daemon.json.tmpl"); the caller supplies them from
// the package archive or builtin embed. Every template is rendered exactly
// once and its output is used verbatim, so parameter values containing
// template syntax are never re-executed. The returned RenderedFile slice
// mirrors the file.write steps (files first, then the main unit) for preview.
func BuildSystemdSteps(pkg *pkgformat.Package, lock *pkgformat.Lock, templates map[string]string, opts BuildOptions) ([]*agentv1.Step, []RenderedFile, error) {
	if pkg == nil {
		return nil, nil, fmt.Errorf("deploy: nil package")
	}
	node, ok := pkg.Runtimes["systemd"]
	if !ok {
		return nil, nil, fmt.Errorf("deploy: package %s has no systemd runtime", pkg.ID())
	}
	var rt systemdRuntime
	if err := node.Decode(&rt); err != nil {
		return nil, nil, fmt.Errorf("deploy: parse runtimes.systemd: %w", err)
	}
	var res resourcesSpec
	if pkg.Resources.Kind != 0 {
		if err := pkg.Resources.Decode(&res); err != nil {
			return nil, nil, fmt.Errorf("deploy: parse resources: %w", err)
		}
	}

	layout := NewLayout(pkg, opts.Instance)
	ctx := buildContext(pkg, layout, opts)

	// Built-in docker-engine supports online mirror installation when no
	// offline static tarball is present in lock (and install_mode != "offline").
	if pkg.Metadata.Name == "docker-engine" && opts.AllowOnlinePull {
		installMode, _ := ctx.Params["install_mode"].(string)
		hasOfflineLock := lock != nil && len(lock.Artifacts) > 0
		if strings.ToLower(strings.TrimSpace(installMode)) != "offline" && !hasOfflineLock {
			sb := &stepSet{}
			installArgs := map[string]any{
				"mirror":           ctx.Params["mirror"],
				"data_root":        ctx.Params["data_root"],
				"registry_mirrors": ctx.Params["registry_mirrors"],
				"log_max_size":     ctx.Params["log_max_size"],
				"log_max_file":     ctx.Params["log_max_file"],
			}
			if err := sb.add("docker.install", "docker.install", installArgs); err != nil {
				return nil, nil, err
			}
			return sb.steps, nil, nil
		}
	}

	rendered, err := renderTemplates(templates, ctx)
	if err != nil {
		return nil, nil, err
	}
	sb := &stepSet{}

	// 1. Artifacts: fetch (and extract). An extracted archive is fetched
	// to Release/<rendered src> and unpacked into Release/<dest>; a plain
	// artifact is fetched straight to Release/<dest>.
	var entries map[string]pkgformat.LockEntry
	if lock != nil {
		entries = lock.Artifacts
	}
	for i, a := range rt.Artifacts {
		src, err := render.Render(a.Src, ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("deploy: artifacts[%d].src: %w", i, err)
		}
		entry, ok := entries[src]
		if !ok {
			entry, ok = entries[a.Src] // lock may key the raw template string
		}
		if !ok {
			return nil, nil, fmt.Errorf("deploy: artifact %q not found in lock", src)
		}
		fetchDest := path.Join(layout.Release, a.Dest)
		if a.Extract {
			fetchDest = path.Join(layout.Release, src)
		}
		if err := sb.add("artifact.fetch:"+src, "artifact.fetch", map[string]any{
			"sha256": entry.SHA256, "size": entry.Size, "dest": fetchDest,
		}); err != nil {
			return nil, nil, err
		}
		if a.Extract {
			if err := sb.add("file.extract:"+src, "file.extract", map[string]any{
				"src": fetchDest, "dest": path.Join(layout.Release, a.Dest),
			}); err != nil {
				return nil, nil, err
			}
		}
	}

	// 2. Rendered files. Files destined for units/*.service are extra
	// units installed and started before the main unit.
	type extraUnit struct{ name, src string }
	var extras []extraUnit
	for i, f := range rt.Files {
		content, ok := rendered[f.Template]
		if !ok {
			return nil, nil, fmt.Errorf("deploy: files[%d]: template %q not provided", i, f.Template)
		}
		dest := resolveDest(layout, f.Dest)
		mode := "0644"
		if rt.Unit.EnvFile != "" && f.Dest == rt.Unit.EnvFile {
			mode = "0600" // env files may hold secrets (spec 7.1)
		}
		if err := sb.writeFile("file.write:"+f.Dest, dest, content, mode); err != nil {
			return nil, nil, err
		}
		if strings.HasPrefix(f.Dest, "units/") && strings.HasSuffix(f.Dest, ".service") {
			name := path.Base(f.Dest)
			if err := checkUnitName(name); err != nil {
				return nil, nil, err
			}
			extras = append(extras, extraUnit{name: name, src: dest})
		}
	}
	sort.Slice(extras, func(i, j int) bool { return extras[i].name < extras[j].name })

	// 3. Main unit file.
	unitName := rt.Unit.Name
	if unitName == "" {
		unitName = unitPrefix + pkg.Metadata.Name
	}
	if err := checkUnitName(unitName); err != nil {
		return nil, nil, err
	}
	if rt.Unit.Exec == "" {
		return nil, nil, fmt.Errorf("deploy: unit.exec is required")
	}
	execStart, err := render.Render(rt.Unit.Exec, ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("deploy: unit.exec: %w", err)
	}
	unitContent := buildUnitContent(pkg, rt.Unit, execStart, layout, res)
	unitPath := path.Join(layout.Release, "units", unitName+".service")
	if err := sb.writeFile("file.write:units/"+unitName+".service", unitPath, unitContent, "0644"); err != nil {
		return nil, nil, err
	}

	// 4. Point current at this release before installing: the units
	// reference Current, so the symlink must exist on first install too.
	if err := sb.add("release.switch", "release.switch", map[string]any{
		"release": layout.Release, "current": layout.Current,
	}); err != nil {
		return nil, nil, err
	}

	// 5+6. Install then start; extra units (sorted) precede the main unit.
	order := append(extras, extraUnit{name: unitName + ".service", src: unitPath})
	for _, u := range order {
		if err := sb.add("systemd.install:"+u.name, "systemd.install", map[string]any{
			"src": u.src, "name": u.name,
		}); err != nil {
			return nil, nil, err
		}
	}
	for _, u := range order {
		if err := sb.add("systemd.start:"+u.name, "systemd.start", map[string]any{
			"unit": u.name,
		}); err != nil {
			return nil, nil, err
		}
	}

	// 7. Readiness probe, when declared.
	if rn, ok := pkg.Health["readiness"]; ok {
		args, err := readinessArgs(&rn, ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := sb.add("health.wait", "health.wait", args); err != nil {
			return nil, nil, err
		}
	}
	return sb.steps, sb.files, nil
}

// stepSet accumulates the steps and preview files of one build.
type stepSet struct {
	steps []*agentv1.Step
	files []RenderedFile
}

// add appends a step carrying the canonical idempotency key of its
// module and JSON-marshaled args.
func (s *stepSet) add(id, module string, args any) error {
	blob, err := json.Marshal(args)
	if err != nil {
		return fmt.Errorf("deploy: marshal %s args: %w", module, err)
	}
	s.steps = append(s.steps, &agentv1.Step{
		Id:             id,
		IdempotencyKey: idempotencyKey(module, blob),
		Module:         module,
		Args:           blob,
	})
	return nil
}

// writeFile appends a file.write step and mirrors it into the preview
// file list.
func (s *stepSet) writeFile(id, dest, content, mode string) error {
	if err := s.add(id, "file.write", map[string]any{
		"path": dest, "content": content, "mode": mode,
	}); err != nil {
		return err
	}
	s.files = append(s.files, RenderedFile{Path: dest, Content: content, Mode: mode})
	return nil
}

// renderTemplates renders every template exactly once, in sorted name
// order, so parameter values containing template syntax are never
// re-executed.
func renderTemplates(templates map[string]string, ctx render.ValidateContext) (map[string]string, error) {
	rendered := make(map[string]string, len(templates))
	names := make([]string, 0, len(templates))
	for name := range templates {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		out, err := render.Render(templates[name], ctx)
		if err != nil {
			return nil, fmt.Errorf("deploy: template %q: %w", name, err)
		}
		rendered[name] = out
	}
	return rendered, nil
}

// resolveDest maps a package-relative file dest to its on-node path:
// shared/ prefix → the instance Shared dir, everything else → Release.
func resolveDest(layout Layout, dest string) string {
	if rest, ok := strings.CutPrefix(dest, "shared/"); ok {
		return path.Join(layout.Shared, rest)
	}
	return path.Join(layout.Release, dest)
}

// checkUnitName enforces the opsx- prefix and a plain file name (no path
// separators), mirroring the agent-side systemd.install policy.
func checkUnitName(name string) error {
	if !strings.HasPrefix(name, unitPrefix) {
		return fmt.Errorf("deploy: unit name %q must have prefix %q", name, unitPrefix)
	}
	if name == unitPrefix || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("deploy: invalid unit name %q", name)
	}
	return nil
}

// buildUnitContent generates the systemd unit text (spec 7.1/7.3):
// After=network-online.target plus unit.after, resources.memory.limit →
// MemoryMax, resources.cpu.limit → CPUQuota.
func buildUnitContent(pkg *pkgformat.Package, u unitSpec, execStart string, layout Layout, res resourcesSpec) string {
	var b strings.Builder
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=opsx %s\n", pkg.Metadata.Name)
	after := append([]string{"network-online.target"}, u.After...)
	fmt.Fprintf(&b, "After=%s\n", strings.Join(after, " "))
	b.WriteString("\n[Service]\n")
	fmt.Fprintf(&b, "ExecStart=%s\n", execStart)
	if u.User != "" {
		fmt.Fprintf(&b, "User=%s\n", u.User)
	}
	if u.EnvFile != "" {
		fmt.Fprintf(&b, "EnvironmentFile=%s\n", resolveDest(layout, u.EnvFile))
	}
	restart := u.Restart
	if restart == "" {
		restart = "on-failure"
	}
	fmt.Fprintf(&b, "Restart=%s\n", restart)
	if res.Memory.Limit != "" {
		fmt.Fprintf(&b, "MemoryMax=%s\n", res.Memory.Limit)
	}
	if res.CPU.Limit != "" {
		fmt.Fprintf(&b, "CPUQuota=%s\n", cpuQuota(res.CPU.Limit))
	}
	b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	return b.String()
}

// cpuQuota converts a cpu.limit expressed in CPU units ("1", "0.25") to a
// systemd CPUQuota percentage ("100%", "25%"); values already suffixed
// with % pass through unchanged.
func cpuQuota(limit string) string {
	if strings.HasSuffix(limit, "%") {
		return limit
	}
	if n, err := strconv.ParseFloat(limit, 64); err == nil {
		return strconv.FormatFloat(n*100, 'f', -1, 64) + "%"
	}
	return limit
}

// readinessArgs converts health.readiness into health.wait module args,
// rendering template strings in the probe target.
func readinessArgs(n *yaml.Node, ctx render.ValidateContext) (map[string]any, error) {
	var r readinessSpec
	if err := n.Decode(&r); err != nil {
		return nil, fmt.Errorf("deploy: parse health.readiness: %w", err)
	}
	args := map[string]any{}
	switch {
	case r.Exec != nil:
		if len(r.Exec.Command) == 0 {
			return nil, fmt.Errorf("deploy: health.readiness.exec.command is empty")
		}
		cmd := make([]string, 0, len(r.Exec.Command))
		for _, part := range r.Exec.Command {
			out, err := render.Render(part, ctx)
			if err != nil {
				return nil, fmt.Errorf("deploy: health.readiness.exec.command: %w", err)
			}
			cmd = append(cmd, out)
		}
		args["type"] = "exec"
		args["command"] = cmd
	case r.HTTP != nil:
		url, err := render.Render(r.HTTP.URL, ctx)
		if err != nil {
			return nil, fmt.Errorf("deploy: health.readiness.http.url: %w", err)
		}
		args["type"] = "http"
		args["url"] = url
	case r.TCP != nil:
		addr, err := render.Render(r.TCP.Addr, ctx)
		if err != nil {
			return nil, fmt.Errorf("deploy: health.readiness.tcp.addr: %w", err)
		}
		args["type"] = "tcp"
		args["addr"] = addr
	default:
		return nil, fmt.Errorf("deploy: health.readiness must declare exec, http or tcp")
	}
	if r.Period != "" {
		args["period"] = r.Period
	}
	if r.Timeout != "" {
		args["timeout"] = r.Timeout
	}
	if r.Failures > 0 {
		args["failures"] = r.Failures
	}
	return args, nil
}

// idempotencyKey derives a step's idempotency key from its module and
// canonical JSON args: hex(sha256(module + "\x00" + args))[:16].
// json.Marshal sorts map keys, so identical inputs yield identical keys
// (same formula as the baseline builder in internal/api).
func idempotencyKey(module string, args []byte) string {
	h := sha256.New()
	h.Write([]byte(module))
	h.Write([]byte{0})
	h.Write(args)
	return hex.EncodeToString(h.Sum(nil))[:16]
}
