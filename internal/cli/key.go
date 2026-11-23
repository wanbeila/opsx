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
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/fsutil"
)

// newKeyCommand builds "opsx key", the threshold-share commands.
// Custody export and import stay on key-export and key-import.
func newKeyCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "key",
		Short: "主密钥门限分片",
	}
	cmd.AddCommand(newKeySplitCommand(), newKeyCombineCommand())
	return cmd
}

// newKeySplitCommand writes each share to a caller-specified path with
// mode 0600. Standard output does not include the share count or the
// share bytes.
func newKeySplitCommand() *cobra.Command {
	var (
		masterKeyFile string
		threshold     int
	)
	cmd := &cobra.Command{
		Use:   "split <path>...",
		Short: "把主密钥拆成门限分片",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			key, err := seal.LoadOrCreateKey(masterKeyFile, false)
			if err != nil {
				if errors.Is(err, seal.ErrNoMasterKey) {
					return fmt.Errorf("主密钥文件 %s 不存在，无法分片", masterKeyFile)
				}
				return err
			}
			parts, err := seal.Split(key[:], threshold, len(args))
			if err != nil {
				return err
			}
			for i, path := range args {
				if err := fsutil.WriteFileAtomic(path, parts[i], 0o600); err != nil {
					return err
				}
			}
			fmt.Fprintln(cmd.OutOrStdout(), "主密钥分片已写入指定路径")
			return nil
		},
	}
	cmd.Flags().StringVar(&masterKeyFile, "master-key-file", defaultMasterKeyFile, "主密钥文件路径")
	cmd.Flags().IntVar(&threshold, "threshold", 0, "还原所需的最少份数")
	_ = cmd.MarkFlagRequired("threshold")
	return cmd
}

// newKeyCombineCommand reads the named shares and writes the recovered
// master key in the same base64 file format as key-import. The key is
// not printed.
func newKeyCombineCommand() *cobra.Command {
	var output string
	cmd := &cobra.Command{
		Use:   "combine <share>...",
		Short: "用门限分片还原主密钥",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			parts := make([][]byte, 0, len(args))
			for _, path := range args {
				body, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				parts = append(parts, body)
			}
			key, err := seal.Combine(parts)
			if err != nil {
				return err
			}
			if len(key) != len(seal.Key{}) {
				return errors.New("还原的主密钥长度无效")
			}
			encoded := base64.StdEncoding.EncodeToString(key)
			if err := fsutil.WriteFileAtomic(output, []byte(encoded), 0o600); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "主密钥已写入 %s\n", output)
			return nil
		},
	}
	cmd.Flags().StringVar(&output, "output", "", "主密钥输出路径")
	_ = cmd.MarkFlagRequired("output")
	return cmd
}
