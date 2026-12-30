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

// Package cli implements the opsx control-plane and agent command lines.
// The control-plane commands read and write the data directory directly,
// so tokens can be created and nodes inspected and revoked before the
// admin UI exists.
package cli

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/suaniao-tech/opsx/internal/agent"
	"github.com/suaniao-tech/opsx/internal/approval"
	"github.com/suaniao-tech/opsx/internal/backup"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/fsutil"
	"github.com/suaniao-tech/opsx/internal/ha"
	"github.com/suaniao-tech/opsx/internal/install"
	"github.com/suaniao-tech/opsx/internal/keyfile"
	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/tsdb"
	"github.com/suaniao-tech/opsx/internal/version"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// Default control-plane paths and listen address.
const (
	defaultServerDataDir = "/var/lib/opsx/server"
	defaultListen        = ":443"
	defaultMasterKeyFile = "/etc/opsx/master.key"
)

// Setting names persisted by the control plane. They must stay in sync
// with internal/server (bootstrap.go).
const (
	settingAdvertise = "advertise"
	settingCACertPEM = "ca_cert_pem"
)

// NewServerCommand builds the opsx root command with the server,
// install/uninstall, backup/restore, key custody, token, node, task,
// baseline, pkg/artifact and version subcommands.
func NewServerCommand() *cobra.Command {
	root := &cobra.Command{
		Use:          "opsx",
		Short:        "opsx 控制面",
		SilenceUsage: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Name() == "maintenance" || cmd.Name() == "version" {
				return nil
			}
			if _, err := os.Lstat("/etc/opsx/maintenance.block"); err == nil || (os.Geteuid() == 0 && !errors.Is(err, os.ErrNotExist)) {
				return errors.New("控制面维护保护中，请先通过 scripts/deploy.sh HOST --status 核对任务")
			}
			return nil
		},
	}
	root.AddCommand(
		newServerRunCommand(),
		newMaintenanceCommand(),
		newServerInstallCommand(),
		newServerUninstallCommand(),
		newBackupCommand(),
		newRestoreCommand(),
		newKeyExportCommand(),
		newKeyImportCommand(),
		newKeyCommand(),
		newTokenCommand(),
		newInitTokenCommand(),
		newNodeCommand(),
		newTaskCommand(),
		newBaselineCommand(),
		newPkgCommand(),
		newArtifactCommand(),
		newQueryCommand(),
		newPortForwardCommand(),
		newStoreCommand(),
		newLoginCommand(),
		newSeparationCommand(),
		newVersionCommand("opsx"),
	)
	return root
}

// newServerInstallCommand builds "opsx install": it copies the running
// binary into place, renders the systemd unit and enables the service.
// Installation only supports Linux (systemd).
func newServerInstallCommand() *cobra.Command {
	var (
		coLocated      bool
		forceUnsafe    bool
		advertise      []string
		listen         string
		agentListen    string
		dataDir        string
		masterKeyFile  string
		tlsCert        string
		tlsKey         string
		trustedProxies []string
	)
	cmd := &cobra.Command{
		Use:   "install",
		Short: "安装控制面（复制二进制、生成 systemd 单元并启用服务）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireLinux(); err != nil {
				return err
			}
			if coLocated && forceUnsafe {
				fmt.Fprintln(cmd.ErrOrStderr(), "警告: 已跳过同机模式资源检查（--i-know-what-i-am-doing）")
			}
			err := install.InstallServer(install.ServerInstallOptions{
				CoLocated:      coLocated,
				ForceUnsafe:    forceUnsafe,
				Advertise:      advertise,
				Listen:         listen,
				AgentListen:    agentListen,
				DataDir:        dataDir,
				MasterKeyFile:  masterKeyFile,
				TLSCert:        tlsCert,
				TLSKey:         tlsKey,
				TrustedProxies: trustedProxies,
			})
			if errors.Is(err, install.ErrInsufficientResources) {
				return fmt.Errorf("%w；如确认风险，可使用 --i-know-what-i-am-doing 跳过资源检查", err)
			}
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "控制面已安装，运行 systemctl start opsx 启动服务")
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&advertise, "advertise", nil, "对外广播的控制面地址（host:port 或域名，可逗号分隔多个，必填）")
	cmd.Flags().StringVar(&listen, "listen", ":443", "Web 与 API 监听地址")
	cmd.Flags().StringVar(&agentListen, "agent-listen", "", "Agent mTLS 监听地址（留空使用 server 默认值）")
	cmd.Flags().StringVar(&dataDir, "data-dir", install.DefaultServerDataDir, "控制面数据目录")
	cmd.Flags().StringVar(&masterKeyFile, "master-key-file", install.DefaultServerMasterKeyFile, "主密钥文件路径")
	cmd.Flags().StringVar(&tlsCert, "tls-cert", "", "Web HTTPS 证书文件路径（可选）")
	cmd.Flags().StringVar(&tlsKey, "tls-key", "", "Web HTTPS 私钥文件路径（可选）")
	cmd.Flags().StringSliceVar(&trustedProxies, "trusted-proxies", nil, "受信任反向代理 CIDR 列表（可选）")
	cmd.Flags().BoolVar(&coLocated, "co-located", false, "同机模式：本机同时运行 agent，服务单元将限制 CPU 与内存")
	cmd.Flags().BoolVar(&forceUnsafe, "i-know-what-i-am-doing", false, "跳过同机模式资源检查（仅限明确知晓风险时使用）")
	_ = cmd.MarkFlagRequired("advertise")
	return cmd
}

// newServerUninstallCommand builds "opsx uninstall": it prints what
// will be removed, stops and disables the service and deletes the
// platform files. --purge-data additionally removes the data and config
// directories and requires confirmation unless --yes is given.
func newServerUninstallCommand() *cobra.Command {
	var (
		purgeData bool
		yes       bool
	)
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "卸载控制面（停止并禁用服务、删除二进制与 systemd 单元）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireLinux(); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintln(out, "将执行以下卸载操作:")
			fmt.Fprintln(out, "  - systemctl stop opsx 并 systemctl disable opsx")
			fmt.Fprintf(out, "  - 删除 %s\n", filepath.Join(install.DefaultUnitDir, "opsx.service"))
			fmt.Fprintf(out, "  - 删除 %s\n", filepath.Join(install.DefaultBinDir, "opsx"))
			if purgeData {
				fmt.Fprintf(out, "  - 删除数据目录 %s\n", install.DefaultServerDataDir)
				fmt.Fprintf(out, "  - 删除配置目录 %s\n", install.DefaultServerConfigDir)
			} else {
				fmt.Fprintf(out, "保留数据目录 %s 与配置目录 %s（--purge-data 可一并删除）\n",
					install.DefaultServerDataDir, install.DefaultServerConfigDir)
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
			if err := install.UninstallServer(install.UninstallOptions{PurgeData: purgeData}); err != nil {
				return err
			}
			fmt.Fprintln(out, "控制面已卸载")
			return nil
		},
	}
	cmd.Flags().BoolVar(&purgeData, "purge-data", false, "同时删除数据目录与配置目录")
	cmd.Flags().BoolVar(&yes, "yes", false, "跳过 --purge-data 的交互确认（供脚本使用）")
	return cmd
}

// confirmPrompt asks a yes/no question on the command's input and
// returns true only for an explicit "y"/"yes" answer; anything else
// (including EOF) declines.
func confirmPrompt(cmd *cobra.Command, prompt string) (bool, error) {
	fmt.Fprint(cmd.OutOrStdout(), prompt)
	line, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}

// requireLinux rejects install commands on non-Linux platforms:
// installation targets systemd, which only exists on Linux.
func requireLinux() error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("install 仅支持 Linux（systemd），当前平台 %s 不支持", runtime.GOOS)
	}
	return nil
}

// newBackupCommand builds "opsx backup": it snapshots the control-plane
// data directory into a tar.gz archive and prints the archive path.
func newBackupCommand() *cobra.Command {
	var (
		dataDir   string
		outputDir string
	)
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "备份控制面数据（SQLite 快照与 TSDB，不含主密钥）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, err := backup.Create(backup.BackupOptions{
				DataDir:   dataDir,
				OutputDir: outputDir,
			})
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), path)
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().StringVar(&outputDir, "output-dir", "", "备份输出目录")
	_ = cmd.MarkFlagRequired("output-dir")
	return cmd
}

// newRestoreCommand builds "opsx restore": it replaces the control-plane
// data with a verified backup archive. The running service must be
// stopped first; the CLI only warns and never touches systemd itself.
func newRestoreCommand() *cobra.Command {
	var (
		backupFile  string
		dataDir     string
		approvalID  string
		drill       bool
		liveDataDir string
	)
	cmd := &cobra.Command{
		Use:   "restore",
		Short: "从备份恢复控制面数据（需先停止运行中的服务）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if drill {
				if err := backup.Drill(cmd.Context(), backup.DrillOptions{
					BackupFile:  backupFile,
					DataDir:     dataDir,
					LiveDataDir: liveDataDir,
				}); err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "已在隔离目录 %s 演练 %s\n", dataDir, backupFile)
				return nil
			}
			fmt.Fprintln(cmd.ErrOrStderr(),
				"警告: 恢复将覆盖现有数据，请先停止运行中的 opsx 服务（systemctl stop opsx），恢复完成后再启动")
			if err := consumeRestoreApproval(dataDir, approvalID, backupFile); err != nil {
				return err
			}
			if err := backup.Restore(backup.RestoreOptions{
				BackupFile: backupFile,
				DataDir:    dataDir,
			}); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "已从 %s 恢复到 %s\n", backupFile, dataDir)
			return nil
		},
	}
	cmd.Flags().StringVar(&backupFile, "backup-file", "", "备份文件路径（opsx-backup-*.tar.gz）")
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录；演练时是隔离目录")
	cmd.Flags().StringVar(&approvalID, "approval", "", "已批准的 backup.restore 申请")
	cmd.Flags().BoolVar(&drill, "drill", false, "在隔离目录演练恢复，不覆盖正在使用的数据。建议每季度至少演练一次")
	cmd.Flags().StringVar(&liveDataDir, "live-data-dir", defaultServerDataDir, "演练时写入审计的正在使用的数据目录")
	_ = cmd.MarkFlagRequired("backup-file")
	return cmd
}

// consumeRestoreApproval spends a backup.restore approval when the data
// directory's policy requires one. The store is closed before return so
// backup.Restore can replace opsx.db. An empty policy skips the check.
func consumeRestoreApproval(dataDir, approvalID, backupFile string) error {
	dsn := os.Getenv("OPSX_META_DSN")
	dbPath := filepath.Join(dataDir, "opsx.db")
	if dsn == "" {
		if _, err := os.Stat(dbPath); err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("无法读取现有数据库，恢复已停止: %w", err)
		}
	}
	st, err := store.Open(context.Background(), dbPath, dsn)
	if err != nil {
		return fmt.Errorf("无法读取现有数据库，恢复已停止: %w", err)
	}
	defer st.Close()
	ctx := context.Background()
	required, err := restoreNeedsApproval(ctx, st)
	if err != nil {
		return err
	}
	if !required {
		return nil
	}
	if strings.TrimSpace(approvalID) == "" {
		return errors.New("恢复需要批准，请传入 --approval")
	}
	rec, err := st.GetApproval(ctx, approvalID)
	if err != nil {
		return errors.New("批准不可用")
	}
	base := filepath.Base(backupFile)
	if rec.Operation != "backup.restore" || rec.Payload != base || !rec.ExpiresAt.After(time.Now()) {
		return errors.New("批准不可用")
	}
	if err := st.ConsumeApproval(ctx, approvalID, rec.Requester, "backup.restore", base, time.Now()); err != nil {
		return errors.New("批准不可用")
	}
	return nil
}

func restoreNeedsApproval(ctx context.Context, st *store.Store) (bool, error) {
	val, err := st.GetSetting(ctx, store.ApprovalOperationsSetting)
	if errors.Is(err, store.ErrNotFound) {
		for _, name := range approval.DefaultOperations() {
			if name == "backup.restore" {
				return true, nil
			}
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	ops, err := approval.ParseOperations(val)
	if err != nil {
		return false, err
	}
	for _, name := range ops {
		if name == "backup.restore" {
			return true, nil
		}
	}
	return false, nil
}

// newKeyExportCommand builds "opsx key-export": it encrypts the master
// key under a custody passphrase and writes the backup file.
func newKeyExportCommand() *cobra.Command {
	var (
		masterKeyFile string
		output        string
	)
	cmd := &cobra.Command{
		Use:   "key-export",
		Short: "导出主密钥为口令加密的托管备份文件",
		RunE: func(cmd *cobra.Command, _ []string) error {
			key, err := seal.LoadOrCreateKey(masterKeyFile, false)
			if err != nil {
				if errors.Is(err, seal.ErrNoMasterKey) {
					return fmt.Errorf("主密钥文件 %s 不存在，无法导出", masterKeyFile)
				}
				return err
			}
			passphrase, err := readKeyPassphrase(cmd)
			if err != nil {
				return err
			}
			data, err := keyfile.Export(key, passphrase)
			if err != nil {
				return err
			}
			if err := fsutil.WriteFileAtomic(output, data, 0600); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "主密钥已导出到 %s（请妥善保管托管口令，丢失将无法恢复）\n", output)
			return nil
		},
	}
	cmd.Flags().StringVar(&masterKeyFile, "master-key-file", defaultMasterKeyFile, "主密钥文件路径")
	cmd.Flags().StringVar(&output, "output", "", "托管备份输出路径")
	_ = cmd.MarkFlagRequired("output")
	return cmd
}

// newKeyImportCommand builds "opsx key-import": it decrypts a custody
// backup and atomically writes the master key file with 0600 permissions.
// An existing target is only overwritten with --force.
func newKeyImportCommand() *cobra.Command {
	var (
		input         string
		masterKeyFile string
		force         bool
	)
	cmd := &cobra.Command{
		Use:   "key-import",
		Short: "从托管备份文件恢复主密钥",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := os.Stat(masterKeyFile); err == nil {
				if !force {
					return fmt.Errorf("主密钥文件 %s 已存在，如确认覆盖请使用 --force", masterKeyFile)
				}
			} else if !os.IsNotExist(err) {
				return err
			}
			data, err := os.ReadFile(input)
			if err != nil {
				return err
			}
			passphrase, err := readKeyPassphrase(cmd)
			if err != nil {
				return err
			}
			key, err := keyfile.Import(data, passphrase)
			if err != nil {
				if errors.Is(err, keyfile.ErrWrongPassphrase) {
					return errors.New("托管口令错误或备份文件已损坏，主密钥未写入")
				}
				return err
			}
			encoded := base64.StdEncoding.EncodeToString(key[:])
			if err := fsutil.WriteFileAtomic(masterKeyFile, []byte(encoded), 0600); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "主密钥已导入 %s\n", masterKeyFile)
			return nil
		},
	}
	cmd.Flags().StringVar(&input, "input", "", "托管备份文件路径")
	cmd.Flags().StringVar(&masterKeyFile, "master-key-file", defaultMasterKeyFile, "主密钥文件路径")
	cmd.Flags().BoolVar(&force, "force", false, "覆盖已存在的主密钥文件")
	_ = cmd.MarkFlagRequired("input")
	return cmd
}

// keyPassphraseEnv lets scripts and tests supply the custody passphrase
// when no interactive terminal is available.
const keyPassphraseEnv = "OPSX_KEY_PASSPHRASE"

// readKeyPassphrase reads the custody passphrase without echo from the
// terminal when stdin is a TTY; otherwise it falls back to the
// OPSX_KEY_PASSPHRASE environment variable. An empty passphrase is
// rejected in both modes.
func readKeyPassphrase(cmd *cobra.Command) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(cmd.OutOrStdout(), "请输入托管口令: ")
		pw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(cmd.OutOrStdout())
		if err != nil {
			return "", fmt.Errorf("读取托管口令: %w", err)
		}
		if len(pw) == 0 {
			return "", errors.New("托管口令不能为空")
		}
		return string(pw), nil
	}
	pw := os.Getenv(keyPassphraseEnv)
	if pw == "" {
		return "", fmt.Errorf("非交互终端请通过环境变量 %s 提供托管口令", keyPassphraseEnv)
	}
	return pw, nil
}

// newServerRunCommand builds the "opsx server" subcommand. SIGINT/SIGTERM
// (or cancellation of the command context) closes the server before exit.
func newServerRunCommand() *cobra.Command {
	var (
		dataDir               string
		listen                string
		agentListen           string
		advertise             []string
		masterKeyFile         string
		denySweep             time.Duration
		heartbeat             time.Duration
		tsdbRetention         string
		seriesLimitTarget     int
		seriesLimitPerNode    int
		allowUnsignedPackages bool
		standby               bool
		pauseInstanceBackups  bool
		tlsCertFile           string
		tlsKeyFile            string
		trustedProxies        []string
		binDir                string
	)
	cmd := &cobra.Command{
		Use:   "server",
		Short: "启动控制面服务",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := refuseDrillDataDir(dataDir); err != nil {
				return err
			}
			retention, err := parseRetention(tsdbRetention)
			if err != nil {
				return fmt.Errorf("--tsdb-retention: %w", err)
			}
			metaDSN := os.Getenv("OPSX_META_DSN")
			if err := ha.RequireExternal(metaDSN, standby); err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			logger := slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil))
			cleanedAdv := make([]string, 0, len(advertise))
			for _, a := range advertise {
				if s := strings.TrimSpace(a); s != "" {
					cleanedAdv = append(cleanedAdv, s)
				}
			}
			if len(cleanedAdv) == 0 {
				return errors.New("--advertise 不能为空")
			}
			advertise = cleanedAdv

			srv, err := server.New(ctx, server.Options{
				DataDir:               dataDir,
				Listen:                listen,
				AgentListen:           agentListen,
				Advertise:             advertise,
				MasterKeyFile:         masterKeyFile,
				Timing:                wire.Timing{Interval: heartbeat},
				DenySweep:             denySweep,
				Logger:                logger,
				TSDBRetention:         retention,
				SeriesLimitPerTarget:  seriesLimitTarget,
				SeriesLimitPerNode:    seriesLimitPerNode,
				AllowUnsignedPackages: allowUnsignedPackages,
				PauseInstanceBackups:  pauseInstanceBackups,
				AgentStage: func(ctx context.Context, currentPath, nextPath string, sigOK bool, now time.Time) error {
					_, err := agent.Stage(ctx, currentPath, nextPath, sigOK, now)
					return err
				},
				Standby:        standby,
				MetaDSN:        metaDSN,
				TLSCertFile:    tlsCertFile,
				TLSKeyFile:     tlsKeyFile,
				TrustedProxies: trustedProxies,
				BinDir:         binDir,
			})
			if err != nil {
				return err
			}
			if err := srv.Start(); err != nil {
				srv.Close()
				return err
			}
			logger.Info("opsx: control plane listening", "addr", srv.Addr(), "agent_addr", srv.AgentAddr(), "data_dir", dataDir)
			fmt.Fprintf(cmd.OutOrStdout(), "控制面已启动，监听 %s\n", srv.Addr())
			if aa := srv.AgentAddr(); aa != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "Agent 专用接入端口已启动，监听 %s（仅开放 Agent 协议与制品下载，不暴露管理台）\n", aa)
			}

			// Keep the interactive demo flow, but never put a token in journald.
			if token := srv.InitToken(); token != "" && len(advertise) > 0 {
				if os.Getenv("INVOCATION_ID") != "" || os.Getenv("JOURNAL_STREAM") != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "请在可信终端生成初始化令牌：opsx init-token --data-dir %q\n", dataDir)
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "Initialization token: %s\n", token)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "请访问 https://%s/init 完成初始化（设置管理员密码）\n", advertise[0])
			}

			<-ctx.Done()
			logger.Info("opsx: shutting down")
			return srv.Close()
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "数据目录")
	cmd.Flags().StringVar(&listen, "listen", defaultListen, "监听地址")
	cmd.Flags().StringVar(&agentListen, "agent-listen", "", "可选：单独监听 Agent 接入端口（如 :9443），仅开放 /api/v1/agent/* 与制品下载，与管理控制台隔离")
	cmd.Flags().StringSliceVar(&advertise, "advertise", nil, "对外通告地址（逗号分隔，可重复）")
	cmd.Flags().StringVar(&masterKeyFile, "master-key-file", defaultMasterKeyFile, "主密钥文件路径")
	cmd.Flags().DurationVar(&denySweep, "deny-sweep-interval", 0, "吊销清扫间隔（测试用）")
	cmd.Flags().DurationVar(&heartbeat, "heartbeat-interval", 0, "心跳间隔（测试用）")
	cmd.Flags().StringVar(&tsdbRetention, "tsdb-retention", "15d", "指标保留时长（如 15d 或 360h）")
	cmd.Flags().IntVar(&seriesLimitTarget, "series-limit-per-target", tsdb.DefaultSeriesLimitPerTarget, "单采集目标活跃序列数上限")
	cmd.Flags().IntVar(&seriesLimitPerNode, "series-limit-per-node", tsdb.DefaultSeriesLimitPerNode, "单节点活跃序列数上限")
	cmd.Flags().BoolVar(&allowUnsignedPackages, "allow-unsigned-packages", false, "允许导入未签名安装包（含 scripts/ 的未签名包仍会被拒绝）")
	cmd.Flags().BoolVar(&pauseInstanceBackups, "pause-instance-backups", false, "暂停实例备份调度和旧副本裁剪，仍可手动备份、校验和审批恢复")
	cmd.Flags().BoolVar(&standby, "standby", false, "以主备模式启动；元数据必须是外部 PostgreSQL")
	cmd.Flags().StringVar(&tlsCertFile, "tls-cert", "", "可选：Web 控制台外部 HTTPS 证书 PEM 文件路径（支持热重载；配 --agent-listen 时 Agent 端口仍使用内部 CA 证书）")
	cmd.Flags().StringVar(&tlsKeyFile, "tls-key", "", "可选：Web 控制台外部 HTTPS 私钥 PEM 文件路径（需与 --tls-cert 同时指定）")
	cmd.Flags().StringSliceVar(&trustedProxies, "trusted-proxies", nil, "可选：受信任反向代理 IP 或 CIDR 列表（仅信任来自这些代理的 X-Forwarded-For / X-Real-IP）")
	cmd.Flags().StringVar(&binDir, "bin-dir", os.Getenv("OPSX_BIN_DIR"), "可选：多架构 opsx / opsx-agent 二进制目录（用于离线导出与 SSH 安装 Agent，默认读取 OPSX_BIN_DIR）")
	_ = cmd.Flags().MarkHidden("deny-sweep-interval")
	_ = cmd.Flags().MarkHidden("heartbeat-interval")
	_ = cmd.MarkFlagRequired("advertise")
	return cmd
}

// refuseDrillDataDir stops a drill copy from listening or accepting agents.
func refuseDrillDataDir(dataDir string) error {
	_, err := os.Stat(filepath.Join(dataDir, backup.DrillMarker))
	if err == nil {
		return errors.New("这是恢复演练目录，不会监听，也不会连接 agent")
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// parseRetention parses a TSDB retention duration. In addition to Go
// durations (e.g. "360h") it accepts whole days with a "d" suffix
// (e.g. "15d"), which time.ParseDuration does not support.
func parseRetention(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseFloat(days, 64)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("无效的天数 %q", days)
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, errors.New("保留时长必须为正")
	}
	return d, nil
}

// newTokenCommand builds the "opsx token" subcommand group.
func newTokenCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "token",
		Short: "管理加入令牌",
	}
	cmd.AddCommand(newTokenCreateCommand())
	return cmd
}

// newTokenCreateCommand builds "opsx token create". It only needs the
// data directory: the advertise address and CA certificate are read from
// settings, so no master key is required. It prints exactly three lines:
// the token, the CA fingerprint and the ready-to-run join command.
func newTokenCreateCommand() *cobra.Command {
	var (
		dataDir string
		group   string
		ttl     time.Duration
	)
	cmd := &cobra.Command{
		Use:   "create",
		Short: "创建一次性加入令牌",
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()

			advertise, err := st.GetSetting(ctx, settingAdvertise)
			if err != nil {
				return settingError(err, "advertise")
			}
			first := strings.TrimSpace(strings.Split(advertise, ",")[0])
			if first == "" {
				return errors.New("控制面未配置通告地址（advertise），无法生成加入命令")
			}
			caPEM, err := st.GetSetting(ctx, settingCACertPEM)
			if err != nil {
				return settingError(err, "ca_cert_pem")
			}
			cert, err := pki.ParseCertPEM([]byte(caPEM))
			if err != nil {
				return fmt.Errorf("解析 CA 证书: %w", err)
			}
			pin := pki.Fingerprint(cert)

			svc := &enroll.Service{Store: st}
			token, err := svc.CreateToken(ctx, group, ttl)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			fmt.Fprintln(out, token)
			fmt.Fprintln(out, pin)
			fmt.Fprintf(out, "opsx-agent join --server https://%s --token %s --ca-pin %s\n", first, token, pin)
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().StringVar(&group, "group", "default", "节点分组")
	cmd.Flags().DurationVar(&ttl, "ttl", enroll.DefaultTokenTTL, "令牌有效期")
	return cmd
}

// newInitTokenCommand builds "opsx init-token". It generates a fresh
// one-time initialization token for scripted deployments and prints
// exactly the token (one line). Only the token hash is persisted, and
// any previously pending token is invalidated. It refuses once the
// control plane has been initialized.
func newInitTokenCommand() *cobra.Command {
	var dataDir string
	cmd := &cobra.Command{
		Use:   "init-token",
		Short: "生成一次性初始化令牌",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := verifyManagedInit(cmd.Context(), dataDir); err != nil {
				return err
			}
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()
			token, err := server.CreateInitToken(cmd.Context(), st)
			if errors.Is(err, server.ErrAlreadyInitialized) {
				return errors.New("控制面已完成初始化，无需初始化令牌")
			}
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), token)
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	return cmd
}

// newNodeCommand builds the "opsx node" subcommand group.
func newNodeCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "node",
		Short: "管理节点",
	}
	cmd.AddCommand(newNodeListCommand(), newNodeDeleteCommand())
	return cmd
}

// nodeView is the JSON representation of a node used by "node list --json".
type nodeView struct {
	ID            string     `json:"id"`
	Hostname      string     `json:"hostname"`
	Group         string     `json:"group"`
	Status        string     `json:"status"`
	LastSeen      *time.Time `json:"last_seen"`
	AgentVersion  string     `json:"agent_version"`
	SuspectedCopy bool       `json:"suspected_copy"`
	Outdated      bool       `json:"outdated"`
}

// newNodeListCommand builds "opsx node list", printing a table or, with
// --json, a JSON array of nodes.
func newNodeListCommand() *cobra.Command {
	var (
		dataDir string
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "列出节点",
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()
			nodes, err := st.ListNodes(cmd.Context())
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if asJSON {
				views := make([]nodeView, 0, len(nodes))
				for _, n := range nodes {
					views = append(views, nodeView{
						ID:            n.ID,
						Hostname:      n.Hostname,
						Group:         n.Group,
						Status:        n.Status,
						LastSeen:      n.LastSeen,
						AgentVersion:  n.AgentVersion,
						SuspectedCopy: n.SuspectedCopy,
						Outdated:      n.Outdated,
					})
				}
				blob, err := json.MarshalIndent(views, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(out, string(blob))
				return nil
			}

			tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tHOSTNAME\tGROUP\tSTATUS\tLAST SEEN\tAGENT VERSION\tFLAGS")
			for _, n := range nodes {
				seen := "-"
				if n.LastSeen != nil {
					seen = n.LastSeen.Format("2006-01-02 15:04:05")
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					n.ID, n.Hostname, n.Group, n.Status, seen, n.AgentVersion, nodeFlags(n))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().BoolVar(&asJSON, "json", false, "以 JSON 输出")
	return cmd
}

// nodeFlags renders the suspected-copy and outdated markers.
func nodeFlags(n store.Node) string {
	var flags []string
	if n.SuspectedCopy {
		flags = append(flags, "suspected-copy")
	}
	if n.Outdated {
		flags = append(flags, "outdated")
	}
	if len(flags) == 0 {
		return "-"
	}
	return strings.Join(flags, ",")
}

// newNodeDeleteCommand builds "opsx node delete <id>", removing the node
// and denylisting it so live sessions are closed and reconnects refused.
func newNodeDeleteCommand() *cobra.Command {
	var (
		dataDir string
		reason  string
	)
	cmd := &cobra.Command{
		Use:   "delete <id>",
		Short: "删除节点并吊销其证书",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()
			id := args[0]
			if err := st.DeleteNode(cmd.Context(), id, reason); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return fmt.Errorf("节点 %s 不存在", id)
				}
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "已删除节点 %s 并加入吊销列表\n", id)
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().StringVar(&reason, "reason", "", "吊销原因")
	return cmd
}

// newVersionCommand builds the version subcommand shared by both binaries.
func newVersionCommand(name string) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "显示版本",
		RunE: func(cmd *cobra.Command, _ []string) error {
			fmt.Fprintf(cmd.OutOrStdout(), "%s %s\n", name, version.Full())
			return nil
		},
	}
}

// openStore opens the control-plane database inside dataDir. It refuses
// to create a fresh database: the directory must have been initialized by
// a previous "opsx server" run.
func openStore(dataDir string) (*store.Store, error) {
	dsn := os.Getenv("OPSX_META_DSN")
	dbPath := filepath.Join(dataDir, "opsx.db")
	if dsn == "" {
		if _, err := os.Stat(dbPath); err != nil {
			if os.IsNotExist(err) {
				return nil, errors.New("数据目录尚未初始化，请先运行 opsx server")
			}
			return nil, err
		}
	}
	return store.Open(context.Background(), dbPath, dsn)
}

// settingError translates a missing setting into an actionable message.
func settingError(err error, name string) error {
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("数据目录缺少 %s 设置，请先运行 opsx server 完成初始化", name)
	}
	return err
}
