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

package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/suaniao-tech/opsx/internal/agent"
	"github.com/suaniao-tech/opsx/internal/agent/execd"
	"github.com/suaniao-tech/opsx/internal/identity"
	"github.com/suaniao-tech/opsx/internal/install"
	"github.com/suaniao-tech/opsx/internal/version"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// Default agent paths.
const (
	defaultAgentConfig = "/etc/opsx/agent.yaml"
	defaultAgentPKIDir = "/etc/opsx/pki"
)

// NewAgentCommand builds the opsx-agent root command with the join, run
// and version subcommands.
func NewAgentCommand() *cobra.Command {
	root := &cobra.Command{
		Use:          "opsx-agent",
		Short:        "opsx agent",
		SilenceUsage: true,
	}
	root.AddCommand(
		newAgentInstallCommand(),
		newAgentUninstallCommand(),
		newAgentJoinCommand(),
		newAgentExecCommand(),
		newAgentRunCommand(),
		newVersionCommand("opsx-agent"),
	)
	return root
}

// newAgentInstallCommand builds "opsx-agent install": it copies the
// running binary into place, renders the systemd unit and enables the
// service. Installation only supports Linux (systemd).
func newAgentInstallCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "install",
		Short: "安装 agent（复制二进制、生成 systemd 单元并启用服务）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireLinux(); err != nil {
				return err
			}
			if err := install.InstallAgent(install.AgentInstallOptions{}); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "agent 已安装，请先运行 opsx-agent join 加入控制面，再运行 systemctl start opsx-agent 启动服务")
			return nil
		},
	}
	return cmd
}

// newAgentUninstallCommand builds "opsx-agent uninstall": it prints what
// will be removed, stops and disables the service and deletes the
// platform files. --purge-data additionally removes the agent state and
// config directories and requires confirmation unless --yes is given.
func newAgentUninstallCommand() *cobra.Command {
	var (
		purgeData bool
		yes       bool
	)
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "卸载 agent（停止并禁用服务、删除二进制与 systemd 单元）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireLinux(); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintln(out, "将执行以下卸载操作:")
			fmt.Fprintln(out, "  - systemctl stop opsx-agent 并 systemctl disable opsx-agent")
			fmt.Fprintf(out, "  - 删除 %s\n", filepath.Join(install.DefaultUnitDir, "opsx-agent.service"))
			fmt.Fprintf(out, "  - 删除 %s\n", filepath.Join(install.DefaultBinDir, "opsx-agent"))
			if purgeData {
				fmt.Fprintf(out, "  - 删除数据目录 %s\n", install.DefaultAgentDataDir)
				fmt.Fprintf(out, "  - 删除配置目录 %s\n", install.DefaultConfigDir)
			} else {
				fmt.Fprintf(out, "保留数据目录 %s 与配置目录 %s（--purge-data 可一并删除）\n",
					install.DefaultAgentDataDir, install.DefaultConfigDir)
			}
			if purgeData && !yes {
				ok, err := confirmPrompt(cmd, "确认删除数据与配置目录？此操作不可恢复 [y/N]: ")
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("已取消卸载：未确认 --purge-data")
				}
			}
			if err := install.UninstallAgent(install.UninstallOptions{PurgeData: purgeData}); err != nil {
				return err
			}
			fmt.Fprintln(out, "agent 已卸载")
			return nil
		},
	}
	cmd.Flags().BoolVar(&purgeData, "purge-data", false, "同时删除数据目录与配置目录")
	cmd.Flags().BoolVar(&yes, "yes", false, "跳过 --purge-data 的交互确认（供脚本使用）")
	return cmd
}

// newAgentJoinCommand builds "opsx-agent join": it enrolls this machine
// with the control plane and prints the assigned node ID plus every
// warning returned by the server.
func newAgentJoinCommand() *cobra.Command {
	var (
		serverURL      string
		via            string
		token          string
		caPin          string
		configPath     string
		pkiDir         string
		policyPath        string
		enableTerminal    bool
		enablePortForward bool
		enableManage      bool
	)
	cmd := &cobra.Command{
		Use:   "join",
		Short: "加入控制面",
		RunE: func(cmd *cobra.Command, _ []string) error {
			features, err := identity.Collect()
			if err != nil {
				return fmt.Errorf("采集本机身份: %w", err)
			}
			res, err := agent.Join(cmd.Context(), agent.JoinOptions{
				Server:       serverURL,
				Token:        token,
				CAPin:        caPin,
				ConfigPath:   configPath,
				PKIDir:       pkiDir,
				Identity:     features,
				AgentVersion: version.Version,
				Via:          via,
			})
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "节点 ID: %s\n", res.NodeID)
			for _, w := range res.Warnings {
				fmt.Fprintf(out, "警告: %s\n", w)
			}
			if enableTerminal {
				if err := agent.EnableTerminalPolicy(policyPath); err != nil {
					return err
				}
				fmt.Fprintf(out, "已在 %s 打开 Web 终端（terminal: true）。请重启 opsx-agent 后生效。\n", policyPath)
			} else {
				fmt.Fprintf(out, "如需在平台里打开 Web 终端，请在本机 %s 设置 terminal: true 后重启 opsx-agent，或重新执行 join --enable-terminal。\n", policyPath)
			}
			if enablePortForward {
				if err := agent.EnablePortForwardPolicy(policyPath); err != nil {
					return err
				}
				fmt.Fprintf(out, "已在 %s 打开端口转发（port_forward: true，默认仅限本机回环地址）。请重启 opsx-agent 后生效。\n", policyPath)
			}
			if enableManage {
				if err := agent.EnableManagePolicy(policyPath); err != nil {
					return err
				}
				fmt.Fprintf(out, "已在 %s 启用部署管理模式（mode: manage）。请重启 opsx-agent 后生效。\n", policyPath)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&serverURL, "server", "", "控制面地址，如 https://opsx.example.com:443")
	cmd.Flags().StringVar(&via, "via", "", "中继的控制端口 host:port；证书校验仍用 --server")
	cmd.Flags().StringVar(&token, "token", "", "一次性加入令牌")
	cmd.Flags().StringVar(&caPin, "ca-pin", "", "CA 证书指纹（sha256:...）")
	cmd.Flags().StringVar(&configPath, "config", defaultAgentConfig, "配置文件写入路径")
	cmd.Flags().StringVar(&pkiDir, "pki-dir", defaultAgentPKIDir, "PKI 材料目录")
	cmd.Flags().StringVar(&policyPath, "policy", agent.DefaultPolicyFile, "本机策略文件路径")
	cmd.Flags().BoolVar(&enableTerminal, "enable-terminal", false, "在本机策略中打开 Web 终端（terminal: true）")
	cmd.Flags().BoolVar(&enablePortForward, "enable-port-forward", false, "在本机策略中打开端口转发（port_forward: true）")
	cmd.Flags().BoolVar(&enableManage, "enable-manage", false, "在本机策略中启用部署管理模式（mode: manage，允许平台下发安装与运维任务）")
	_ = cmd.MarkFlagRequired("server")
	_ = cmd.MarkFlagRequired("token")
	_ = cmd.MarkFlagRequired("ca-pin")
	return cmd
}

// newAgentExecCommand builds the "opsx-agent exec" process. The run
// command starts it (or operators can invoke it directly). It listens
// on the local execution socket and is the only process that runs task
// modules.
func newAgentExecCommand() *cobra.Command {
	var (
		configPath string
		socketPath string
	)
	cmd := &cobra.Command{
		Use:    "exec",
		Short:  "执行任务（root，监听本机套接字并再查本地策略）",
		Hidden: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := agent.LoadConfig(configPath)
			if err != nil {
				return err
			}
			policy, err := agent.LoadPolicy(cfg.PolicyFile)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return agent.ServeExec(ctx, agent.Options{
				Config: cfg,
				Policy: policy,
				Logger: slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil)),
			}, socketPath, execd.LoadedPolicyPath(cfg.PolicyFile))
		},
	}
	cmd.Flags().StringVar(&configPath, "config", defaultAgentConfig, "配置文件路径")
	cmd.Flags().StringVar(&socketPath, "socket", execd.DefaultSocket, "执行套接字路径")
	return cmd
}

// waitForExecSocket waits until the execution socket accepts a connection.
func waitForExecSocket(ctx context.Context, socket string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last error
	for {
		dialer := net.Dialer{Timeout: 200 * time.Millisecond}
		conn, err := dialer.DialContext(ctx, "unix", socket)
		if err == nil {
			conn.Close()
			return nil
		}
		last = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("执行进程没有在 %s 就绪: %w", timeout, last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// newAgentRunCommand builds "opsx-agent run". SIGINT/SIGTERM (or
// cancellation of the command context) cancels the run context and waits
// for agent.Run to return. ErrIdentityChanged exits with code 2.
func newAgentRunCommand() *cobra.Command {
	var (
		configPath      string
		heartbeat       time.Duration
		metricsInterval time.Duration
		walDir          string
	)
	cmd := &cobra.Command{
		Use:   "run",
		Short: "运行 agent 主循环",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := agent.LoadConfig(configPath)
			if err != nil {
				return err
			}
			policy, err := agent.LoadPolicy(cfg.PolicyFile)
			if err != nil {
				return err
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			// The network process only forwards steps. Start the local
			// execution process before dialing, and stop it when run returns.
			child := exec.Command(os.Args[0], "exec", "--config", configPath)
			child.Stdout = cmd.OutOrStdout()
			child.Stderr = cmd.ErrOrStderr()
			if err := child.Start(); err != nil {
				return fmt.Errorf("启动执行进程: %w", err)
			}
			defer func() {
				if child.Process != nil {
					_ = child.Process.Signal(syscall.SIGTERM)
					_, _ = child.Process.Wait()
				}
			}()
			if err := waitForExecSocket(ctx, execd.DefaultSocket, 5*time.Second); err != nil {
				return err
			}

			logger := slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil))
			err = agent.Run(ctx, agent.Options{
				Config:          cfg,
				ConfigPath:      configPath,
				Policy:          policy,
				Timing:          wire.Timing{Interval: heartbeat},
				Logger:          logger,
				MetricsInterval: metricsInterval,
				WALDir:          walDir,
			})
			if errors.Is(err, agent.ErrIdentityChanged) {
				// A changed machine identity must be distinguishable by
				// supervisors (e.g. systemd) from ordinary failures.
				fmt.Fprintln(cmd.ErrOrStderr(), err)
				os.Exit(2)
			}
			return err
		},
	}
	cmd.Flags().StringVar(&configPath, "config", defaultAgentConfig, "配置文件路径")
	cmd.Flags().DurationVar(&heartbeat, "heartbeat-interval", 0, "心跳间隔（测试用，须与控制面一致）")
	cmd.Flags().DurationVar(&metricsInterval, "metrics-interval", 15*time.Second, "主机指标采集间隔")
	cmd.Flags().StringVar(&walDir, "wal-dir", "", "断线指标缓存 WAL 目录（默认 <state_dir>/wal，即 /var/lib/opsx/wal）")
	_ = cmd.Flags().MarkHidden("heartbeat-interval")
	return cmd
}
