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

//go:build linux

package probe

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func init() {
	statfsFn = linuxStatfs
	unameFn = linuxUname
	cgroupExistsFn = linuxCgroupExists
	packageInstalledFn = linuxPackageInstalled
	dockerReadyFn = linuxDockerReady
}

// packageCheckTimeout bounds each rpm/dpkg invocation.
const packageCheckTimeout = 5 * time.Second

// linuxStatfs reports the bytes available to unprivileged users
// (Bavail, not Bfree) on the filesystem containing path. When path does
// not exist yet (e.g. /data/docker before initial installation), it walks
// up to the nearest existing ancestor directory so preflight checks the
// actual target mount point instead of failing with ENOENT.
func linuxStatfs(path string) (uint64, error) {
	cur := filepath.Clean(path)
	var st unix.Statfs_t
	for {
		err := unix.Statfs(cur, &st)
		if err == nil {
			return st.Bavail * uint64(st.Bsize), nil
		}
		if !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR) {
			return 0, fmt.Errorf("statfs %s: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return 0, fmt.Errorf("statfs %s: %w", path, err)
		}
		cur = parent
	}
}

// linuxUname returns the kernel release string.
func linuxUname() (string, error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "", fmt.Errorf("uname: %w", err)
	}
	return unix.ByteSliceToString(u.Release[:]), nil
}

// linuxCgroupExists reports whether a cgroup marker path exists.
func linuxCgroupExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, fmt.Errorf("stat %s: %w", path, err)
}

// linuxPackageInstalled checks rpm first, then dpkg. rpm -q exits 0
// only for installed packages; dpkg -s must additionally report
// "install ok installed" (a removed package may keep config files).
func linuxPackageInstalled(name string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), packageCheckTimeout)
	defer cancel()
	if _, err := exec.LookPath("rpm"); err == nil {
		return exec.CommandContext(ctx, "rpm", "-q", name).Run() == nil, nil
	}
	if _, err := exec.LookPath("dpkg"); err == nil {
		out, err := exec.CommandContext(ctx, "dpkg", "-s", name).Output()
		if err != nil {
			return false, nil
		}
		return strings.Contains(string(out), "install ok installed"), nil
	}
	return false, fmt.Errorf("neither rpm nor dpkg found")
}

// linuxDockerReady verifies that `docker info` succeeds and checks whether
// the `docker compose` v2 plugin is installed.
func linuxDockerReady(ctx context.Context) (string, string, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return "", "", fmt.Errorf("未找到 docker 命令")
	}
	dctx, cancel := context.WithTimeout(ctx, packageCheckTimeout)
	defer cancel()
	out, err := exec.CommandContext(dctx, "docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return "", "", fmt.Errorf("docker 服务不可用: %s", msg)
		}
		return "", "", fmt.Errorf("docker 服务不可用: %w", err)
	}
	dockerVer := strings.TrimSpace(string(out))
	cctx, ccancel := context.WithTimeout(ctx, packageCheckTimeout)
	defer ccancel()
	cout, cerr := exec.CommandContext(cctx, "docker", "compose", "version", "--short").Output()
	composeVer := ""
	if cerr == nil {
		composeVer = strings.TrimSpace(string(cout))
	}
	return dockerVer, composeVer, nil
}
