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
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/store"
)

func newSeparationCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "separation",
		Short: "三权分立",
	}
	cmd.AddCommand(newSeparationDisableCommand())
	return cmd
}

// newSeparationDisableCommand builds "opsx separation disable". It opens
// the local data directory and does not call the management API.
func newSeparationDisableCommand() *cobra.Command {
	var dataDir string
	cmd := &cobra.Command{
		Use:   "disable",
		Short: "在控制面本机关闭三权分立",
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()
			tx, err := st.DB().BeginTx(cmd.Context(), nil)
			if err != nil {
				return err
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(cmd.Context(),
				`INSERT INTO settings (name, value) VALUES (?, ?)
				 ON CONFLICT(name) DO UPDATE SET value = excluded.value`,
				store.SeparationSetting, ""); err != nil {
				return err
			}
			if err := audit.AppendTx(cmd.Context(), tx, audit.Entry{
				Timestamp:  time.Now(),
				Actor:      "cli",
				Action:     "separation.disable",
				TargetType: "system",
				Result:     "success",
			}); err != nil {
				return fmt.Errorf("写入审计: %w", err)
			}
			if err := tx.Commit(); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "三权分立已关闭")
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	return cmd
}
