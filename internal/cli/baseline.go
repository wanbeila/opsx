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
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
)

// newBaselineCommand builds the "opsx baseline" subcommand group.
// Applying the baseline goes through the management API (POST
// /api/v1/baseline/apply); the CLI only inspects the built-in package.
func newBaselineCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "baseline",
		Short: "管理服务器基线（内置基线包查询）",
	}
	cmd.AddCommand(newBaselineShowCommand())
	return cmd
}

// newBaselineShowCommand builds "opsx baseline show": it reads the
// built-in baseline package straight from the store and prints its
// metadata plus a parameter defaults table (or, with --json, a
// {"package":...,"defaults":...} object).
func newBaselineShowCommand() *cobra.Command {
	var (
		dataDir string
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "show",
		Short: "查看内置基线包元数据与参数默认值",
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()

			rec, err := st.GetPackage(ctx, builtin.BaselinePackageID)
			if errors.Is(err, store.ErrNotFound) {
				return errors.New("内置基线包未注册，请先运行 opsx server 完成初始化")
			}
			if err != nil {
				return err
			}
			p, err := pkgformat.ParsePackage(rec.Manifest)
			if err != nil {
				return fmt.Errorf("解析内置基线包清单: %w", err)
			}
			// Schema defaults (properties.*.default); NewValidateContext
			// extracts exactly those, only its Params map is used here.
			defaults := render.NewValidateContext(p, "amd64").Params
			types := baselineParamTypes(p)

			out := cmd.OutOrStdout()
			if asJSON {
				blob, err := json.MarshalIndent(map[string]any{
					"package": map[string]any{
						"id":       rec.ID,
						"name":     rec.Name,
						"version":  rec.Version,
						"revision": rec.Revision,
						"trust":    rec.Trust,
						"scope":    p.Scope,
						"provides": p.Provides,
					},
					"defaults": defaults,
				}, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(out, string(blob))
				return nil
			}

			fmt.Fprintf(out, "ID:       %s\n", rec.ID)
			fmt.Fprintf(out, "Name:     %s\n", rec.Name)
			fmt.Fprintf(out, "Version:  %s\n", rec.Version)
			fmt.Fprintf(out, "Revision: %d\n", rec.Revision)
			fmt.Fprintf(out, "Trust:    %s\n", rec.Trust)
			fmt.Fprintf(out, "Scope:    %s\n", p.Scope)
			fmt.Fprintf(out, "Provides: %s\n", strings.Join([]string(p.Provides), ", "))
			fmt.Fprintln(out, "\n参数默认值:")
			tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "PARAM\tTYPE\tDEFAULT")
			keys := make([]string, 0, len(defaults))
			for k := range defaults {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				blob, err := json.Marshal(defaults[k])
				if err != nil {
					return err
				}
				typ := types[k]
				if typ == "" {
					typ = "-"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\n", k, typ, string(blob))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().BoolVar(&asJSON, "json", false, "以 JSON 输出")
	return cmd
}

// baselineParamTypes extracts properties.*.type from the package params
// schema for the defaults table's TYPE column.
func baselineParamTypes(p *pkgformat.Package) map[string]string {
	var schema map[string]any
	if err := p.Params.Decode(&schema); err != nil {
		return map[string]string{}
	}
	props, _ := schema["properties"].(map[string]any)
	types := make(map[string]string, len(props))
	for k, v := range props {
		if m, ok := v.(map[string]any); ok {
			if typ, ok := m["type"].(string); ok {
				types[k] = typ
			}
		}
	}
	return types
}
