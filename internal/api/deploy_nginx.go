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
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
)

var (
	nginxProject     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	nginxContainerID = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errNginxIdentity = errors.New("无法确认 Nginx 部署身份或存储模式")
	errNginxVolume   = errors.New("无法确认 Nginx 站点卷归属或挂载")
)

func nginxStorage(params map[string]any) (string, error) {
	// Deployments predating the storage option always used a bind mount.
	v, present := params["html_storage"]
	if !present {
		return "bind", nil
	}
	mode, _ := v.(string)
	if mode != "bind" && mode != "volume" {
		return "", errors.New("html_storage 必须为 bind 或 volume")
	}
	return mode, nil
}

func validateNginxSSHParams(rec store.PackageRecord, params map[string]any) error {
	mode, err := nginxStorage(params)
	if err != nil {
		return err
	}
	if mode == "volume" && !builtin.IsNginxPackage(rec) {
		return errNginxIdentity
	}
	if raw, ok := params["bind"]; ok && raw != "" {
		ip, ok := raw.(string)
		if addr, err := netip.ParseAddr(ip); !ok || err != nil || addr.Zone() != "" {
			return errors.New("Nginx bind 必须为空或有效的 IP 地址")
		}
	}
	return nil
}

// Keep the original installation decision across the initial "deploying"
// ledger write. A failed first attempt never grants permission to reuse a volume.
type nginxDeployment struct {
	project, nodeID, dir, mode         string
	deploymentID                       string
	reuse                              bool
	containerID, createdAt, mountpoint string
}

func planNginxDeployment(ctx context.Context, st *store.Store, node store.Node, instance string, params map[string]any) (*nginxDeployment, error) {
	mode, err := nginxStorage(params)
	if err != nil {
		return nil, err
	}
	if !nginxProject.MatchString(instance) {
		return nil, errors.New("Nginx 实例名必须为有效的 Compose 项目名")
	}
	n := &nginxDeployment{project: instance, nodeID: node.ID, dir: path.Join(sshNodeDeployRoot(node), instance), mode: mode}
	dep, err := st.GetDeploymentByName(ctx, instance)
	if errors.Is(err, store.ErrNotFound) {
		return n, nil
	}
	if err != nil || !n.matches(dep) {
		return nil, errNginxIdentity
	}
	n.deploymentID = dep.ID
	dn, err := st.GetDeploymentNode(ctx, dep.ID, node.ID)
	if errors.Is(err, store.ErrNotFound) {
		return n, nil
	}
	if err != nil {
		return nil, errNginxIdentity
	}
	reuse := false
	switch dn.Status {
	case store.DeploymentNodeStatusRunning, store.DeploymentNodeStatusStopped, store.DeploymentNodeStatusRolledBack, store.DeploymentNodeStatusPushed:
		reuse = true
	case store.DeploymentNodeStatusFailed, store.DeploymentNodeStatusUnknown:
		reuse = nodeHasPriorConfirmedVersion(ctx, st, instance, dn)
	}
	if reuse {
		if dn.ReleaseDir != n.dir {
			return nil, errNginxIdentity
		}
		n.reuse = true
	}
	return n, nil
}

func (n *nginxDeployment) matches(dep store.DeploymentRecord) bool {
	var params map[string]any
	if dep.PackageID != builtin.NginxPackageID || dep.Runtime != "compose" || json.Unmarshal([]byte(dep.Values), &params) != nil || params == nil {
		return false
	}
	mode, err := nginxStorage(params)
	return err == nil && mode == n.mode
}

// Check under the task lock before writing files and again immediately
// before compose up. Never include Docker output or stderr in task events.
func (n *nginxDeployment) check(ctx context.Context, st *store.Store, client sshDeployClient) error {
	dep, err := st.GetDeploymentByName(ctx, n.project)
	if err != nil || !n.matches(dep) || (n.deploymentID != "" && dep.ID != n.deploymentID) {
		return errNginxIdentity
	}
	n.deploymentID = dep.ID
	dn, err := st.GetDeploymentNode(ctx, dep.ID, n.nodeID)
	if err != nil || dn.ReleaseDir != n.dir {
		return errNginxIdentity
	}
	rec, err := st.GetPackage(ctx, dep.PackageID)
	if err != nil || !builtin.IsNginxPackage(rec) {
		return errNginxIdentity
	}
	// Both project and derived name are constrained by nginxProject.
	name := n.project + "_site_html"
	if n.mode == "volume" && !n.reuse {
		out, err := client.RunPriv(ctx, "docker volume ls -q --filter 'name="+name+"'")
		if err != nil {
			return nginxRemoteProbeError(err, errNginxVolume)
		}
		if slices.Contains(strings.Fields(out), name) {
			return errors.New("Nginx 站点同名卷已存在，拒绝首次部署")
		}
	}
	out, err := client.RunPriv(ctx, "docker ps -aq --no-trunc --filter 'label=com.docker.compose.project="+n.project+"'")
	id := strings.TrimSpace(out)
	if err != nil {
		return nginxRemoteProbeError(err, errNginxVolume)
	}
	if id == "" && !n.reuse {
		return nil
	}
	if !n.reuse || !nginxContainerID.MatchString(id) || n.containerID != "" && n.containerID != id {
		return errNginxIdentity
	}
	n.containerID = id
	if n.mode == "volume" {
		if err := n.checkVolume(ctx, client, name, id); err != nil {
			return err
		}
	}
	return n.checkMounts(ctx, client, name, id)
}

func nginxRemoteProbeError(err, fallback error) error {
	if sshTransportUnverified(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return fallback
}

func (n *nginxDeployment) checkVolume(ctx context.Context, client sshDeployClient, name, id string) error {
	users, err := client.RunPriv(ctx, "docker ps -aq --no-trunc --filter 'volume="+name+"'")
	if err != nil {
		return nginxRemoteProbeError(err, errNginxVolume)
	}
	if strings.TrimSpace(users) != id {
		return errNginxVolume
	}
	var v struct {
		Name, Driver, Scope, Mountpoint, CreatedAt string
		Labels, Options                            map[string]string
	}
	raw, err := client.RunPriv(ctx, "docker volume inspect --format '{{json .}}' "+name)
	if err != nil {
		return nginxRemoteProbeError(err, errNginxVolume)
	}
	if json.Unmarshal([]byte(raw), &v) != nil ||
		v.Name != name || v.Driver != "local" || v.Scope != "local" || len(v.Options) != 0 ||
		v.Labels["com.docker.compose.project"] != n.project || v.Labels["com.docker.compose.volume"] != "site_html" ||
		!path.IsAbs(v.Mountpoint) || path.Clean(v.Mountpoint) != v.Mountpoint || v.Mountpoint == "/" || v.CreatedAt == "" {
		return errNginxVolume
	}
	if n.createdAt != "" && (n.createdAt != v.CreatedAt || n.mountpoint != v.Mountpoint) {
		return errNginxVolume
	}
	n.createdAt, n.mountpoint = v.CreatedAt, v.Mountpoint
	return nil
}

func (n *nginxDeployment) checkMounts(ctx context.Context, client sshDeployClient, name, id string) error {
	// Only request the labels and mount information, never container secrets.
	const inspect = `docker inspect --type container --format '{"Project":{{json (index .Config.Labels "com.docker.compose.project")}},"Service":{{json (index .Config.Labels "com.docker.compose.service")}},"Mounts":{{json .Mounts}}}' `
	var c struct {
		Project, Service string
		Mounts           []struct {
			Type, Name, Source, Destination string
			RW                              bool
		}
	}
	raw, err := client.RunPriv(ctx, inspect+id)
	if err != nil {
		return nginxRemoteProbeError(err, errNginxVolume)
	}
	if json.Unmarshal([]byte(raw), &c) != nil || c.Project != n.project || c.Service != "nginx" || len(c.Mounts) != 2 {
		return errNginxVolume
	}
	var config, html bool
	for _, m := range c.Mounts {
		switch m.Destination {
		case "/etc/nginx/conf.d/default.conf":
			config = m.Type == "bind" && m.Source == path.Join(n.dir, "shared/default.conf") && !m.RW
		case "/usr/share/nginx/html":
			html = m.Type == n.mode && m.RW
			if n.mode == "volume" {
				html = html && m.Name == name && m.Source == n.mountpoint
			}
		}
	}
	if !config || !html {
		return errNginxVolume
	}
	return nil
}
