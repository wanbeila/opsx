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
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/api"
	"github.com/suaniao-tech/opsx/internal/apparchive"
	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
	"github.com/suaniao-tech/opsx/internal/store"
)

var (
	appProject   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	appHost      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	errAppSource = errors.New("Nginx 备份来源无效或已变更，请核对部署和配置")
)

func (s *Server) appBackupSource(ctx context.Context, id string) (instancebackup.Source, error) {
	src, _, err := s.appLedger(ctx, id)
	return src, err
}

// Reconstruct the trusted manifest and file digest from the ledger. This
// path never contacts the node, including when listing backup candidates.
func (s *Server) appLedger(ctx context.Context, id string) (instancebackup.Source, sshdeploy.AppSource, error) {
	var zero instancebackup.Source
	var app sshdeploy.AppSource
	dep, err := s.store.GetDeployment(ctx, id)
	if err != nil || dep.PackageID != builtin.NginxPackageID || !appProject.MatchString(dep.Name) {
		return zero, app, errAppSource
	}
	dn, err := s.singleBackupNode(ctx, dep)
	if err != nil {
		return zero, app, err
	}
	rec, err := s.store.GetPackage(ctx, dep.PackageID)
	if err != nil || !builtin.IsNginxPackage(rec) || dn.CurrentVersion != rec.Version {
		return zero, app, errAppSource
	}
	pkg, err := pkgformat.ParsePackage(rec.Manifest)
	if err != nil {
		return zero, app, errAppSource
	}
	engine, err := backupEngineFor(dep.PackageID)
	if err != nil {
		return zero, app, errAppSource
	}
	dump, e1 := pkgformat.HookBuiltin(pkg.Hooks, "backup")
	restore, e2 := pkgformat.HookBuiltin(pkg.Hooks, "restore")
	roots, e3 := pkgformat.AppFileRoots(pkg.Hooks)
	if e1 != nil || e2 != nil || e3 != nil || dump != engine.hookPrefix+".dump" || restore != engine.hookPrefix+".restore" || len(roots) != 2 {
		return zero, app, errAppSource
	}
	node, err := s.store.GetNode(ctx, dn.NodeID)
	if err != nil {
		return zero, app, errAppSource
	}
	conn, err := api.StoredSSHConnParams(node, s.masterKey)
	if err != nil {
		return zero, app, errAppSource
	}
	root := strings.TrimSpace(node.SSH.DeployRoot)
	if root == "" {
		root = "/opt/apps"
	}
	if !appDirectory(root) || dn.ReleaseDir != path.Join(root, dep.Name) || overlapsAppDir(dn.ReleaseDir, "/var/lib/opsx-app-restores") {
		return zero, app, errAppSource
	}

	var values map[string]any
	if json.Unmarshal([]byte(dep.Values), &values) != nil {
		return zero, app, errAppSource
	}
	image, _ := values["image"].(string)
	data, _ := values["data_dir"].(string)
	serverName, _ := values["server_name"].(string)
	if !appDirectory(data) || !s.appImageAllowed(ctx, image) || len(serverName) > 253 || serverName != "_" && !appHost.MatchString(serverName) {
		return zero, app, errAppSource
	}
	mode, present := values["html_storage"]
	scope := apparchive.ScopeBind
	switch {
	case !present || mode == "bind":
		if (data != "/data/opsx-nginx" && data != "/data/opsx-sites/"+dep.Name) || overlapsAppDir(root, data) || !s.appDirectoryExclusive(ctx, dep.ID, node.ID, data+"/html") {
			return zero, app, errAppSource
		}
	case mode == "volume":
		scope = apparchive.ScopeVolume
	default:
		return zero, app, errAppSource
	}
	template := builtin.TemplatesFor(rec.ID)["templates/nginx.conf.tmpl"]
	body, err := render.Render(template, render.ValidateContext{Params: map[string]any{"server_name": serverName}})
	if err != nil || body == "" {
		return zero, app, errAppSource
	}
	app = sshdeploy.AppSource{DeploymentID: id, Dir: dn.ReleaseDir, DataDir: data, Scope: scope, Image: image, ConfigSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(body)))}
	return instancebackup.Source{DeploymentID: id, Environment: dep.Environment, NodeID: node.ID, PackageID: dep.PackageID, Database: scope,
		ReleaseDir: dn.ReleaseDir, DataDir: data, Identity: backupSourceIdentity(dn.ReleaseDir, data, conn.HostKeyFP)}, app, nil
}

func appDirectory(dir string) bool {
	return path.IsAbs(dir) && path.Clean(dir) == dir && dir != "/" && !strings.Contains(dir, "..") && !strings.ContainsAny(dir, ":\n\r\x00")
}

func overlapsAppDir(a, b string) bool {
	return a == "/" || b == "/" || a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func (s *Server) appDirectoryExclusive(ctx context.Context, id, node, html string) bool {
	deps, err := s.store.ListDeployments(ctx)
	if err != nil {
		return false
	}
	for _, dep := range deps {
		if dep.ID == id {
			continue
		}
		dn, err := s.store.GetDeploymentNode(ctx, dep.ID, node)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil || dn.ReleaseDir != "" && overlapsAppDir(path.Clean(dn.ReleaseDir), html) {
			return false
		}
		var params struct {
			Data    string `json:"data_dir"`
			Storage string `json:"html_storage"`
		}
		if dep.Values == "" {
			continue
		}
		if json.Unmarshal([]byte(dep.Values), &params) != nil {
			return false
		}
		if dep.PackageID == builtin.NginxPackageID && params.Storage == "volume" {
			continue
		}
		if params.Data != "" && overlapsAppDir(path.Clean(params.Data), html) {
			return false
		}
	}
	return true
}

func (s *Server) appImageAllowed(ctx context.Context, image string) bool {
	const tag = "nginx:1.27-alpine"
	if image == tag {
		return true
	}
	prefix, base := splitRedisImage(image)
	if base != tag || !redisRegistryPrefix.MatchString(prefix) {
		return false
	}
	registries, err := s.store.ListContainerRegistries(ctx)
	if err != nil {
		return false
	}
	for _, reg := range registries {
		p := strings.TrimSpace(reg.Prefix)
		if p == "" {
			p = strings.TrimSpace(reg.Server)
		}
		p = strings.TrimRight(strings.TrimPrefix(strings.TrimPrefix(p, "https://"), "http://"), "/")
		if p != "" && (prefix == p+"/" || prefix == p+"/library/") {
			return true
		}
	}
	return false
}

func pinAppSource(src instancebackup.Source, fingerprint string) instancebackup.Source {
	src.AppFingerprint = fingerprint
	src.Identity = backupDigest(src.Identity, src.Database, fingerprint)
	return src
}

// Compare the complete pinned identity first. Only the freshly loaded
// ledger digest is passed to dialBackup's independent host-key recheck.
func (s *Server) dialApp(ctx context.Context, src instancebackup.Source) (*sshdeploy.Client, sshdeploy.AppSource, error) {
	live, app, err := s.appLedger(ctx, src.DeploymentID)
	if err != nil {
		return nil, sshdeploy.AppSource{}, err
	}
	expected := live
	if src.AppFingerprint != "" {
		expected = pinAppSource(live, src.AppFingerprint)
	}
	if expected != src {
		return nil, sshdeploy.AppSource{}, errAppSource
	}
	app.Fingerprint = src.AppFingerprint
	client, err := s.dialBackup(ctx, live, "Nginx")
	return client, app, err
}

func (s *Server) inspectAppSource(ctx context.Context, src instancebackup.Source) (instancebackup.Source, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client, app, err := s.dialApp(ctx, src)
	if err != nil {
		return instancebackup.Source{}, err
	}
	defer client.Close()
	fp, err := client.InspectApp(ctx, app)
	if err != nil {
		return instancebackup.Source{}, err
	}
	if src.AppFingerprint != "" {
		return src, nil
	}
	return pinAppSource(src, fp), nil
}

func (s *Server) dumpApp(ctx context.Context, src instancebackup.Source, out io.Writer) error {
	if src.AppFingerprint == "" {
		return errAppSource
	}
	client, app, err := s.dialApp(ctx, src)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.DumpApp(ctx, app, out)
}

func (s *Server) restoreApp(ctx context.Context, src instancebackup.Source, b instancebackup.Backup, target string, in io.Reader) error {
	if src.AppFingerprint == "" || b.Kind != instancebackup.KindAppTar || b.PackageID != builtin.NginxPackageID ||
		b.Database != src.Database || b.DeploymentID != src.DeploymentID || b.NodeID != src.NodeID || b.SourceIdentity != src.Identity {
		return errAppSource
	}
	client, app, err := s.dialApp(ctx, src)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.RestoreApp(ctx, app, sshdeploy.AppRestore{BackupID: b.ID, Target: target, SHA256: b.SHA256, SizeBytes: b.SizeBytes}, in)
}
