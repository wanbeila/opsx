package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/suaniao-tech/opsx/internal/backup"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/version"
	"github.com/suaniao-tech/opsx/internal/wire"
)

type agentCheck struct {
	ID, Version, LastSeen string
	Compatibility         wire.Compatibility
}

type inspection struct {
	Version, Commit, CA, Backup string
	Schema, TargetSchema        int
	Agents                      []agentCheck
}

// The SSH entry point checks channel, hardware, site and binary digest before
// executing this private protocol. Never open a live DB with store.Open here.
func newMaintenanceCommand() *cobra.Command {
	var dir, key, output string
	cmd := &cobra.Command{
		Use: "maintenance", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if os.Getenv("OPSX_MASTER_KEY") != "" || os.Getenv("OPSX_META_DSN") != "" {
				return errors.New("维护仅支持本地 SQLite 和文件主密钥")
			}
			v, err := version.Normalize(version.Version)
			if err != nil {
				return err
			}
			latest, err := store.LatestSchemaVersion()
			if err != nil {
				return err
			}
			report := inspection{Version: v, Commit: version.Commit, TargetSchema: latest}
			if dir != "" {
				if err := refuseDrillDataDir(dir); err != nil {
					return err
				}
				if err := report.inspect(cmd.Context(), dir, key); err != nil {
					return err
				}
				if output != "" {
					// Rehearse migrations on a separate copy, never on the
					// live database or the rollback archive.
					if err := report.rehearse(cmd.Context(), dir, key, output); err != nil {
						return fmt.Errorf("隔离迁移校验失败: %w", err)
					}
					report.Backup, err = backup.Create(backup.BackupOptions{DataDir: dir, OutputDir: output, Strict: true})
					if err != nil {
						return err
					}
				}
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
		},
	}
	cmd.Flags().StringVar(&dir, "data-dir", "", "已安装站点")
	cmd.Flags().StringVar(&key, "master-key-file", "", "文件主密钥")
	cmd.Flags().StringVar(&output, "backup-dir", "", "创建并核验升级备份")
	return cmd
}

func (r *inspection) inspect(ctx context.Context, dir, keyPath string) error {
	st, err := store.OpenReadOnly(filepath.Join(dir, "opsx.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.DB().QueryRowContext(ctx, "SELECT MAX(version) FROM schema_version").Scan(&r.Schema); err != nil {
		return err
	}
	if r.Schema > r.TargetSchema {
		return fmt.Errorf("拒绝数据库降级 %d -> %d", r.Schema, r.TargetSchema)
	}

	key, err := seal.LoadOrCreateKey(keyPath, false)
	if err != nil {
		return err
	}
	blob, err := st.GetSecret(ctx, "ca.key")
	if err != nil {
		return err
	}
	private, err := seal.Open(key, blob, []byte("ca.key"))
	if err != nil {
		return errors.New("主密钥无法解开本站 CA")
	}
	cert, err := st.GetSetting(ctx, "ca_cert_pem")
	if err != nil {
		return err
	}
	ca, err := pki.ParseCA([]byte(cert), private)
	if err != nil || !ca.Cert.IsCA || !ca.Key.PublicKey.Equal(ca.Cert.PublicKey) {
		return errors.New("CA 证书与私钥不匹配")
	}
	r.CA = pki.Fingerprint(ca.Cert)

	var busy bool
	if err := st.DB().QueryRowContext(ctx, `SELECT
        EXISTS(SELECT 1 FROM tasks WHERE status IN ('pending','running')) OR
        EXISTS(SELECT 1 FROM deployment_nodes WHERE status='deploying') OR
        EXISTS(SELECT 1 FROM installed_products WHERE status IN ('installing','upgrading','awaiting_backup'))`).Scan(&busy); err != nil {
		return err
	}
	if busy {
		return errors.New("仍有任务、部署或产品变更未完成")
	}
	rows, err := st.DB().QueryContext(ctx, `SELECT id, COALESCE(agent_version,''), COALESCE(last_seen,0)
        FROM nodes WHERE access_mode != 'ssh' AND cert_serial != '' ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var a agentCheck
		var ms int64
		if err := rows.Scan(&a.ID, &a.Version, &ms); err != nil {
			return err
		}
		if ms > 0 {
			a.LastSeen = time.UnixMilli(ms).UTC().Format(time.RFC3339)
		}
		a.Compatibility = wire.AgentCompatibility(r.Version, a.Version)
		r.Agents = append(r.Agents, a)
	}
	return rows.Err()
}

// rehearse uses an empty, private directory even when the operator supplied
// a custom data path. Only the temporary snapshot is opened for migration.
func (r inspection) rehearse(ctx context.Context, dir, keyPath, output string) error {
	tmp, err := os.MkdirTemp(output, ".rehearsal-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	dst := filepath.Join(tmp, "opsx.db")
	src, err := store.OpenReadOnly(filepath.Join(dir, "opsx.db"))
	if err != nil {
		return err
	}
	defer src.Close()
	if _, err := src.DB().ExecContext(ctx, "VACUUM INTO ?", dst); err != nil {
		return err
	}
	copyStore, err := store.Open(ctx, dst, "")
	if err != nil {
		return err
	}
	if err := copyStore.Close(); err != nil {
		return err
	}
	original := r.CA
	r.Agents = nil
	if err := r.inspect(ctx, tmp, keyPath); err != nil {
		return err
	}
	if r.Schema != r.TargetSchema || r.CA != original {
		return errors.New("迁移后站点或数据库版本不符")
	}
	return nil
}
