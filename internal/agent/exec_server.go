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

package agent

import (
	"context"
	"net"
	"os"
	"path/filepath"

	"github.com/suaniao-tech/opsx/internal/agent/artifact"
	"github.com/suaniao-tech/opsx/internal/agent/execd"
	"github.com/suaniao-tech/opsx/internal/agent/task"
)

// buildTaskRegistry registers every built-in module under the local
// policy. The returned modules execute in-process. The network process
// wraps execution with a step runner and must not call them.
func buildTaskRegistry(o Options) (*task.Registry, *Fetcher, *artifact.Cache, error) {
	p := o.Policy
	reg := task.NewRegistry(p.Mode, p.Modules.Allow, p.Paths.Writable, p.Systemd.UnitPrefix)
	reg.Register(task.NewFileWrite())
	reg.Register(task.NewFileDistribute(p.Paths.Writable))
	reg.Register(task.NewBackupRun())
	reg.Register(task.NewFileExtract())
	reg.Register(task.NewExecCommand())
	reg.Register(task.NewCommandExec(p.AdhocCommand.Enabled, p.AdhocCommand.ReadonlyAllowlist))
	reg.Register(task.NewSystemd("start"))
	reg.Register(task.NewSystemd("stop"))
	reg.Register(task.NewSystemd("restart"))
	reg.Register(task.NewSystemdInstall())
	reg.Register(task.NewHealthWait())
	cache := artifact.NewCache(o.ArtifactCacheDir, o.ArtifactCacheMaxBytes)
	fetcher := NewFetcher(o.Config.Servers, o.Config.PKIDir, cache)
	if len(o.Config.Relays) > 0 {
		if err := fetcher.UseRelay(o.Config.Relays[0]); err != nil {
			return nil, nil, nil, err
		}
	}
	reg.Register(task.NewArtifactFetch(fetcher))
	// Baseline modules (M2-P3): the node-level system baseline steps
	// used by the built-in server-baseline package. Like the other
	// modules they are gated by mode=manage and Modules.Allow.
	reg.Register(task.NewHostnameSet())
	reg.Register(task.NewUserCreate())
	reg.Register(task.NewSysctlSet())
	reg.Register(task.NewUlimitSet())
	reg.Register(task.NewTimeSync())
	reg.Register(task.NewSwapOff())
	reg.Register(task.NewFirewallOpen())
	reg.Register(task.NewSelinuxCheck())
	reg.Register(task.NewDiskIdentify())
	// Deployment modules: image import/pull, online Docker install, atomic
	// current symlink switch and compose lifecycle for the deployment runtimes.
	reg.Register(task.NewDockerLoad())
	reg.Register(task.NewDockerPull())
	reg.Register(task.NewDockerInstall())
	reg.Register(task.NewReleaseSwitch())
	reg.Register(task.NewComposeUp())
	reg.Register(task.NewComposeDown())
	// Drift detection (M3-P4): read-only expected-hash comparison of
	// managed config files. Like the write modules it is gated by
	// mode=manage, Modules.Allow and the writable path prefixes.
	reg.Register(task.NewDriftCheck())
	// Self-removal & self-upgrade (multi-mode delivery): detached agent
	// uninstall and upgrade gated by mode=manage and Modules.Allow.
	reg.Register(task.NewAgentUninstallModule(nil))
	reg.Register(task.NewAgentUpgradeModule(nil))
	return reg, fetcher, cache, nil
}

// ServeExec listens on socket (default /run/opsx/exec.sock) with mode
// 0600 and executes tasks for the network process. The socket inode is
// created 0600; chmod repeats that mode before Serve rechecks it.
func ServeExec(ctx context.Context, o Options, socket, policyPath string) error {
	o = o.withDefaults()
	if socket == "" {
		socket = execd.DefaultSocket
	}
	reg, _, _, err := buildTaskRegistry(o)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(socket), 0o755); err != nil {
		return err
	}
	_ = os.Remove(socket)
	ln, err := listenExecSocket(socket)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err := os.Chmod(socket, 0o600); err != nil {
		return err
	}
	return execd.Serve(ctx, ln, reg, policyPath)
}

// ServeExecListener runs the execution process on a caller-supplied
// listener. Tests use a net.Pipe listener instead of a Unix socket.
func ServeExecListener(ctx context.Context, o Options, ln net.Listener, policyPath string) error {
	o = o.withDefaults()
	reg, _, _, err := buildTaskRegistry(o)
	if err != nil {
		return err
	}
	return execd.Serve(ctx, ln, reg, policyPath)
}
