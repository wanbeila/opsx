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
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/pkgbuild"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgimport"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/store"
)

// newPkgCommand builds the "opsx pkg" subcommand group: offline package
// building and signing, package import and inspection, plus trusted
// publisher key management. Import commands read and write the data
// directory directly, so packages can be imported before (or without) a
// running control plane. keygen, sign, and build do not open the store.
func newPkgCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pkg",
		Short: "管理安装包（构建、签名、导入、查询、部署、受信公钥）",
	}
	cmd.AddCommand(
		newPkgImportCommand(),
		newPkgImportBundleCommand(),
		newPkgListCommand(),
		newPkgGetCommand(),
		newPkgDeployCommand(),
		newPkgTrustCommand(),
		newPkgKeygenCommand(),
		newPkgSignCommand(),
		newPkgBuildCommand(),
	)
	return cmd
}

// newArtifactCommand builds the "opsx artifact" subcommand group:
// artifact metadata listing and direct upload (development/emergency
// use; normal artifact ingestion happens through signed bundle import).
func newArtifactCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "artifact",
		Short: "管理制品（元数据查询、直接上传）",
	}
	cmd.AddCommand(newArtifactListCommand(), newArtifactPutCommand())
	return cmd
}

// cliPackageView is the JSON representation of a package used by
// "pkg list --json" and "pkg get --json".
type cliPackageView struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Revision    int       `json:"revision"`
	Trust       string    `json:"trust"`
	SignerKeyID string    `json:"signer_key_id"`
	CreatedAt   time.Time `json:"created_at"`
}

// newCLIPackageView converts a stored package record to its CLI
// representation.
func newCLIPackageView(p store.PackageRecord) cliPackageView {
	return cliPackageView{
		ID:          p.ID,
		Name:        p.Name,
		Version:     p.Version,
		Revision:    p.Revision,
		Trust:       p.Trust,
		SignerKeyID: p.SignerKeyID,
		CreatedAt:   p.CreatedAt,
	}
}

// cliArtifactView is the JSON representation of artifact metadata used
// by "artifact list --json".
type cliArtifactView struct {
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

// cliTrustedKeyView is the JSON representation of a trusted key used by
// "pkg trust list --json".
type cliTrustedKeyView struct {
	KeyID     string    `json:"key_id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

// newPkgImporter opens the store and builds the artifact service and
// importer rooted in dataDir, mirroring the control plane's wiring
// (<DataDir>/artifacts). The caller owns closing the returned store.
func newPkgImporter(dataDir string, allowUnsigned bool) (*store.Store, *pkgimport.Importer, error) {
	st, err := openStore(dataDir)
	if err != nil {
		return nil, nil, err
	}
	arts := artifact.NewService(filepath.Join(dataDir, "artifacts"), st)
	return st, pkgimport.NewImporter(st, arts, allowUnsigned), nil
}

// newPkgImportCommand builds "opsx pkg import <file.opsx>": it imports
// a single package archive with an optional detached signature file.
// Unsigned packages are rejected unless --allow-unsigned is given.
func newPkgImportCommand() *cobra.Command {
	var (
		dataDir       string
		sigFile       string
		allowUnsigned bool
	)
	cmd := &cobra.Command{
		Use:   "import <file.opsx>",
		Short: "导入单个安装包（可选分离签名）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, im, err := newPkgImporter(dataDir, allowUnsigned)
			if err != nil {
				return err
			}
			defer st.Close()

			archive, err := os.ReadFile(args[0])
			if err != nil {
				return fmt.Errorf("读取安装包: %w", err)
			}
			var sig []byte
			if sigFile != "" {
				sig, err = os.ReadFile(sigFile)
				if err != nil {
					return fmt.Errorf("读取签名文件: %w", err)
				}
			}
			p, err := im.ImportPackage(cmd.Context(), archive, sig)
			if err != nil {
				return err
			}
			rec, err := st.GetPackage(cmd.Context(), p.ID())
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "已导入包 %s（trust: %s）\n", rec.ID, rec.Trust)
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().StringVar(&sigFile, "sig", "", "分离签名文件路径（.sig）")
	cmd.Flags().BoolVar(&allowUnsigned, "allow-unsigned", false, "允许导入未签名包（含 scripts/ 的未签名包仍会被拒绝）")
	return cmd
}

// newPkgImportBundleCommand builds "opsx pkg import-bundle <file.tar>":
// it imports an offline bundle (signed SHA256SUMS, artifacts and signed
// packages). Every package in a bundle must be signed. A kind: Bundle
// manifest additionally registers the product version.
func newPkgImportBundleCommand() *cobra.Command {
	var dataDir string
	cmd := &cobra.Command{
		Use:   "import-bundle <file.tar>",
		Short: "导入离线 bundle（SHA256SUMS 验签 + 逐包验签）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, im, err := newPkgImporter(dataDir, false)
			if err != nil {
				return err
			}
			defer st.Close()

			bundle, pkgs, err := im.ImportBundleProduct(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if bundle != nil {
				fmt.Fprintf(out, "已登记产品版本 %s %s\n", bundle.Metadata.Name, bundle.Metadata.Version)
			}
			fmt.Fprintf(out, "已导入 bundle，共 %d 个包:\n", len(pkgs))
			for _, p := range pkgs {
				fmt.Fprintf(out, "  %s\n", p.ID())
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	return cmd
}

// newPkgListCommand builds "opsx pkg list", printing a table or, with
// --json, a JSON array of packages.
func newPkgListCommand() *cobra.Command {
	var (
		dataDir string
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "列出已导入的安装包",
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()
			pkgs, err := st.ListPackages(cmd.Context())
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if asJSON {
				views := make([]cliPackageView, 0, len(pkgs))
				for _, p := range pkgs {
					views = append(views, newCLIPackageView(p))
				}
				blob, err := json.MarshalIndent(views, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(out, string(blob))
				return nil
			}

			tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tNAME\tVERSION\tREVISION\tTRUST\tCREATED")
			for _, p := range pkgs {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n",
					p.ID, p.Name, p.Version, p.Revision, p.Trust, p.CreatedAt.Format("2006-01-02 15:04:05"))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().BoolVar(&asJSON, "json", false, "以 JSON 输出")
	return cmd
}

// newPkgGetCommand builds "opsx pkg get <id>", printing the package
// metadata plus the original package.yaml and artifacts.lock text, or
// with --json a {"package":...,"manifest":...,"lock":...} object.
func newPkgGetCommand() *cobra.Command {
	var (
		dataDir string
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "查看包详情与清单原文",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()
			id := args[0]
			p, err := st.GetPackage(cmd.Context(), id)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return fmt.Errorf("包 %s 不存在", id)
				}
				return err
			}

			out := cmd.OutOrStdout()
			if asJSON {
				blob, err := json.MarshalIndent(map[string]any{
					"package":  newCLIPackageView(p),
					"manifest": string(p.Manifest),
					"lock":     string(p.Lock),
				}, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(out, string(blob))
				return nil
			}

			fmt.Fprintf(out, "ID:       %s\n", p.ID)
			fmt.Fprintf(out, "Name:     %s\n", p.Name)
			fmt.Fprintf(out, "Version:  %s\n", p.Version)
			fmt.Fprintf(out, "Revision: %d\n", p.Revision)
			fmt.Fprintf(out, "Trust:    %s\n", p.Trust)
			signer := p.SignerKeyID
			if signer == "" {
				signer = "-"
			}
			fmt.Fprintf(out, "Signer:   %s\n", signer)
			fmt.Fprintf(out, "Created:  %s\n", p.CreatedAt.Format("2006-01-02 15:04:05"))
			fmt.Fprintln(out, "\n--- package.yaml ---")
			fmt.Fprintln(out, string(p.Manifest))
			fmt.Fprintln(out, "--- artifacts.lock ---")
			fmt.Fprintln(out, string(p.Lock))
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().BoolVar(&asJSON, "json", false, "以 JSON 输出")
	return cmd
}

// newPkgTrustCommand builds the "opsx pkg trust" subcommand group.
func newPkgTrustCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "trust",
		Short: "管理包签名受信公钥",
	}
	cmd.AddCommand(newPkgTrustAddCommand(), newPkgTrustListCommand(), newPkgTrustRemoveCommand())
	return cmd
}

// newPkgTrustAddCommand builds "opsx pkg trust add --name N --key <pem
// 文件>": it registers an ed25519 publisher public key and prints the
// derived key id.
func newPkgTrustAddCommand() *cobra.Command {
	var (
		dataDir string
		name    string
		keyFile string
	)
	cmd := &cobra.Command{
		Use:   "add",
		Short: "添加受信公钥（PEM 编码的 ed25519 公钥）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()

			b, err := os.ReadFile(keyFile)
			if err != nil {
				return fmt.Errorf("读取公钥文件: %w", err)
			}
			pub, err := parseEd25519PubPEM(b)
			if err != nil {
				return err
			}
			if err := st.AddTrustedKey(cmd.Context(), name, pub); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "已添加受信公钥 %s（key_id: %s）\n", name, pkgsign.KeyID(pub))
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().StringVar(&name, "name", "", "发布方名称")
	cmd.Flags().StringVar(&keyFile, "key", "", "PEM（PKIX）编码的 ed25519 公钥文件")
	_ = cmd.MarkFlagRequired("name")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}

// newPkgTrustListCommand builds "opsx pkg trust list", printing a table
// or, with --json, a JSON array of trusted keys.
func newPkgTrustListCommand() *cobra.Command {
	var (
		dataDir string
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "列出受信公钥",
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()
			keys, err := st.ListTrustedKeys(cmd.Context())
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if asJSON {
				views := make([]cliTrustedKeyView, 0, len(keys))
				for _, k := range keys {
					views = append(views, cliTrustedKeyView{KeyID: k.KeyID, Name: k.Name, CreatedAt: k.CreatedAt})
				}
				blob, err := json.MarshalIndent(views, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(out, string(blob))
				return nil
			}

			tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "KEY ID\tNAME\tCREATED")
			for _, k := range keys {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", k.KeyID, k.Name, k.CreatedAt.Format("2006-01-02 15:04:05"))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().BoolVar(&asJSON, "json", false, "以 JSON 输出")
	return cmd
}

// newPkgTrustRemoveCommand builds "opsx pkg trust remove <key-id>".
func newPkgTrustRemoveCommand() *cobra.Command {
	var dataDir string
	cmd := &cobra.Command{
		Use:   "remove <key-id>",
		Short: "移除受信公钥",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()
			keyID := args[0]
			if err := st.RemoveTrustedKey(cmd.Context(), keyID); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return fmt.Errorf("受信公钥 %s 不存在", keyID)
				}
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "已移除受信公钥 %s\n", keyID)
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	return cmd
}

// newArtifactListCommand builds "opsx artifact list", printing a table
// or, with --json, a JSON array of artifact metadata.
func newArtifactListCommand() *cobra.Command {
	var (
		dataDir string
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "列出制品元数据",
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()
			arts := artifact.NewService(filepath.Join(dataDir, "artifacts"), st)
			metas, err := arts.List(cmd.Context())
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if asJSON {
				views := make([]cliArtifactView, 0, len(metas))
				for _, m := range metas {
					views = append(views, cliArtifactView{SHA256: m.SHA256, Size: m.Size, Name: m.Name, CreatedAt: m.CreatedAt})
				}
				blob, err := json.MarshalIndent(views, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(out, string(blob))
				return nil
			}

			tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "SHA256\tSIZE\tNAME\tCREATED")
			for _, m := range metas {
				fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", m.SHA256, m.Size, m.Name, m.CreatedAt.Format("2006-01-02 15:04:05"))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().BoolVar(&asJSON, "json", false, "以 JSON 输出")
	return cmd
}

// newArtifactPutCommand builds "opsx artifact put <file>": it stores
// the file's bytes content-addressed and prints the sha256 and size.
// Intended for development and emergency use; production artifacts
// arrive through signed bundle import.
func newArtifactPutCommand() *cobra.Command {
	var (
		dataDir string
		name    string
	)
	cmd := &cobra.Command{
		Use:   "put <file>",
		Short: "直接上传制品（开发/应急用）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()
			arts := artifact.NewService(filepath.Join(dataDir, "artifacts"), st)

			f, err := os.Open(args[0])
			if err != nil {
				return fmt.Errorf("打开制品文件: %w", err)
			}
			defer f.Close()
			if name == "" {
				name = filepath.Base(args[0])
			}
			meta, err := arts.Put(cmd.Context(), name, f)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "已存储制品 %s（sha256: %s, size: %d）\n", meta.Name, meta.SHA256, meta.Size)
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().StringVar(&name, "name", "", "制品名称（默认取文件名）")
	return cmd
}

// parseEd25519PubPEM decodes a PEM-encoded PKIX public key and requires
// it to be ed25519, the only package signature algorithm in M2.
func parseEd25519PubPEM(b []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("公钥文件不是有效的 PEM 数据")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("公钥文件不是有效的 PKIX 公钥: %w", err)
	}
	edPub, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("仅支持 ed25519 公钥")
	}
	return edPub, nil
}

// newPkgDeployCommand builds "opsx pkg deploy", submitting a batch
// deployment to the management API with the saved login session.
// Targets are either explicit node IDs (--nodes) or a group (--group).
func newPkgDeployCommand() *cobra.Command {
	var (
		packageID  string
		nodes      string
		group      string
		paramsFile string
		instance   string
		caFile     string
	)
	cmd := &cobra.Command{
		Use:   "deploy",
		Short: "批量部署安装包（经管理 API，需先 opsx login）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if packageID == "" {
				return fmt.Errorf("--package 必填")
			}
			if (nodes == "") == (group == "") {
				return fmt.Errorf("--nodes 和 --group 必须二选一")
			}
			body := map[string]any{"package_id": packageID}
			if nodes != "" {
				ids := strings.Split(nodes, ",")
				for i := range ids {
					ids[i] = strings.TrimSpace(ids[i])
				}
				body["node_ids"] = ids
			} else {
				body["group"] = group
			}
			if instance != "" {
				body["instance"] = instance
			}
			if paramsFile != "" {
				blob, err := os.ReadFile(paramsFile)
				if err != nil {
					return fmt.Errorf("读取参数文件: %w", err)
				}
				var params map[string]any
				if err := json.Unmarshal(blob, &params); err != nil {
					return fmt.Errorf("参数文件必须是 JSON 对象: %w", err)
				}
				body["params"] = params
			}
			sess, err := loadCLISession()
			if err != nil {
				return err
			}
			client, err := newAPIClient(caFile)
			if err != nil {
				return err
			}
			resp, err := callAPI(client, sess, http.MethodPost, "/api/v1/packages/deploy", body)
			if err != nil {
				return err
			}
			if resp.Status != http.StatusOK {
				return fmt.Errorf("部署失败: %s", apiError(resp))
			}
			var out struct {
				Tasks []struct {
					NodeID string `json:"node_id"`
					TaskID string `json:"task_id"`
					Status string `json:"status"`
					Error  string `json:"error"`
					Note   string `json:"note"`
				} `json:"tasks"`
			}
			if err := json.Unmarshal(resp.Body, &out); err != nil {
				return fmt.Errorf("解析响应: %w", err)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 2, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "NODE\tTASK\tSTATUS\tERROR")
			for _, t := range out.Tasks {
				taskID := t.TaskID
				if taskID == "" {
					taskID = "-"
				}
				errMsg := t.Error
				if errMsg == "" {
					errMsg = "-"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", t.NodeID, taskID, t.Status, errMsg)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&packageID, "package", "", "安装包 ID（如 docker-engine-29.9.3-1）")
	cmd.Flags().StringVar(&nodes, "nodes", "", "目标节点 ID 列表（逗号分隔）")
	cmd.Flags().StringVar(&group, "group", "", "目标分组")
	cmd.Flags().StringVar(&paramsFile, "params", "", "部署参数 JSON 文件")
	cmd.Flags().StringVar(&instance, "instance", "", "实例名（scope:instance 包必填）")
	cmd.Flags().StringVar(&caFile, "ca-file", "", "站点 CA PEM 文件")
	return cmd
}

// newPkgKeygenCommand builds "opsx pkg keygen": it writes a new ed25519
// key pair as PKCS#8 and PKIX PEM files and prints the key id. --data-dir
// is accepted so callers that pass it still parse; the command does not
// open the store. --force is the only switch that overwrites an existing
// key file, and it applies only to --out-priv and --out-pub.
func newPkgKeygenCommand() *cobra.Command {
	var (
		outPriv string
		outPub  string
		force   bool
	)
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "生成包签名密钥对（ed25519）",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !force {
				if err := refuseExistingKeyFiles(outPriv, outPub); err != nil {
					return err
				}
			}
			pub, priv, err := pkgsign.GenerateKeyPair()
			if err != nil {
				return fmt.Errorf("生成密钥: %w", err)
			}
			privPEM, err := pkgsign.EncodePrivatePEM(priv)
			if err != nil {
				return err
			}
			pubPEM, err := pkgsign.EncodePublicPEM(pub)
			if err != nil {
				return err
			}
			if err := writeKeyFile(outPriv, privPEM, 0o600); err != nil {
				return fmt.Errorf("写入私钥: %w", err)
			}
			if err := writeKeyFile(outPub, pubPEM, 0o644); err != nil {
				return fmt.Errorf("写入公钥: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s\n", pkgsign.KeyID(pub))
			return nil
		},
	}
	cmd.Flags().String("data-dir", defaultServerDataDir, "控制面数据目录（本命令不使用）")
	cmd.Flags().StringVar(&outPriv, "out-priv", "", "私钥 PEM 输出路径")
	cmd.Flags().StringVar(&outPub, "out-pub", "", "公钥 PEM 输出路径")
	cmd.Flags().BoolVar(&force, "force", false, "覆盖已存在的 --out-priv 与 --out-pub")
	_ = cmd.MarkFlagRequired("out-priv")
	_ = cmd.MarkFlagRequired("out-pub")
	return cmd
}

// newPkgSignCommand builds "opsx pkg sign <file.opsx>": it signs the
// archive with a PKCS#8 private key. The default output path is the
// archive path with ".sig" appended.
func newPkgSignCommand() *cobra.Command {
	var (
		keyFile string
		outPath string
	)
	cmd := &cobra.Command{
		Use:   "sign <file.opsx>",
		Short: "为安装包生成分离签名",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			archive, err := os.ReadFile(args[0])
			if err != nil {
				return fmt.Errorf("读取安装包: %w", err)
			}
			sig, err := signArchive(keyFile, archive)
			if err != nil {
				return err
			}
			if outPath == "" {
				outPath = args[0] + ".sig"
			}
			if err := os.WriteFile(outPath, sig, 0o644); err != nil {
				return fmt.Errorf("写入签名: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "已签名 %s\n", outPath)
			return nil
		},
	}
	cmd.Flags().String("data-dir", defaultServerDataDir, "控制面数据目录（本命令不使用）")
	cmd.Flags().StringVar(&keyFile, "key", "", "PKCS#8 PEM 编码的 ed25519 私钥")
	cmd.Flags().StringVar(&outPath, "out", "", "签名输出路径（默认为安装包路径加 .sig）")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}

// newPkgBuildCommand builds "opsx pkg build <dir>": it packs package.yaml,
// templates/, scripts/, and an artifacts.lock into a .opsx archive. An
// existing artifacts.lock is copied verbatim. Otherwise --artifacts-dir is
// required and hashed into a new lock. A nil store is passed to
// validation, so build neither imports the package nor opens the store.
// When --key is set, the signature is written to the archive path plus
// ".sig".
func newPkgBuildCommand() *cobra.Command {
	var (
		artifactsDir string
		arch         string
		outPath      string
		keyFile      string
	)
	cmd := &cobra.Command{
		Use:   "build <dir>",
		Short: "从包源目录构建 .opsx 安装包",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := args[0]
			manifest, err := os.ReadFile(filepath.Join(dir, "package.yaml"))
			if err != nil {
				return fmt.Errorf("读取 package.yaml: %w", err)
			}
			templates, err := collectPkgFiles(dir, "templates")
			if err != nil {
				return err
			}
			scripts, err := collectPkgFiles(dir, "scripts")
			if err != nil {
				return err
			}
			lockBytes, err := packageLockBytes(dir, artifactsDir, arch)
			if err != nil {
				return err
			}
			in := pkgbuild.Input{
				Manifest:  string(manifest),
				Lock:      string(lockBytes),
				Templates: templates,
				Scripts:   scripts,
			}
			res, err := pkgbuild.ValidateAndPreview(cmd.Context(), nil, in)
			if err != nil {
				return err
			}
			if !res.Valid {
				detail := strings.Join(res.Errors, "; ")
				if detail == "" {
					return errors.New("包校验失败")
				}
				return fmt.Errorf("包校验失败: %s", detail)
			}
			archive, err := pkgbuild.BuildArchive(in)
			if err != nil {
				return err
			}
			dest := outPath
			if dest == "" {
				if res.TargetID == "" {
					return errors.New("包校验未得到包 ID")
				}
				if err := pkgbuild.RejectUnsafeFileID(res.TargetID); err != nil {
					return fmt.Errorf("包 ID 不能作为输出文件名: %w", err)
				}
				dest = res.TargetID + ".opsx"
			}
			var sig []byte
			if keyFile != "" {
				sig, err = signArchive(keyFile, archive)
				if err != nil {
					return err
				}
			}
			if err := os.WriteFile(dest, archive, 0o644); err != nil {
				return fmt.Errorf("写入安装包: %w", err)
			}
			if sig != nil {
				if err := os.WriteFile(dest+".sig", sig, 0o644); err != nil {
					return fmt.Errorf("写入签名: %w", err)
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "已构建 %s\n", dest)
			return nil
		},
	}
	cmd.Flags().String("data-dir", defaultServerDataDir, "控制面数据目录（本命令不使用）")
	cmd.Flags().StringVar(&artifactsDir, "artifacts-dir", "", "制品目录；源目录没有 artifacts.lock 时必填")
	cmd.Flags().StringVar(&arch, "arch", "amd64", "生成 artifacts.lock 时写入的架构")
	cmd.Flags().StringVar(&outPath, "out", "", "输出路径（默认为当前目录下的 <id>.opsx）")
	cmd.Flags().StringVar(&keyFile, "key", "", "PKCS#8 PEM 私钥；设置后同时写出 .sig")
	return cmd
}

// refuseExistingKeyFiles reports an error when either key path already
// exists. It does not create or truncate either file.
func refuseExistingKeyFiles(paths ...string) error {
	var existing []string
	for _, p := range paths {
		_, err := os.Lstat(p)
		if err == nil {
			existing = append(existing, p)
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("检查密钥文件 %s: %w", p, err)
		}
	}
	if len(existing) == 0 {
		return nil
	}
	return fmt.Errorf("密钥文件已存在: %s（使用 --force 覆盖）", strings.Join(existing, ", "))
}

// writeKeyFile writes data and then sets mode, so --force replaces the
// bytes and the requested permission bits. WriteFile alone leaves the
// mode of an existing file unchanged.
func writeKeyFile(path string, data []byte, mode os.FileMode) error {
	if err := os.WriteFile(path, data, mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// signArchive reads a PKCS#8 private key and returns the detached
// signature bytes for archive.
func signArchive(keyFile string, archive []byte) ([]byte, error) {
	pemBytes, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("读取私钥: %w", err)
	}
	priv, err := pkgsign.ParsePrivatePEM(pemBytes)
	if err != nil {
		return nil, err
	}
	sig, err := pkgsign.Sign(archive, priv)
	if err != nil {
		return nil, err
	}
	return sig, nil
}

// packageLockBytes returns <dir>/artifacts.lock verbatim when that file
// exists. Otherwise it hashes --artifacts-dir. A missing lock without
// --artifacts-dir is an error.
func packageLockBytes(pkgDir, artifactsDir, arch string) ([]byte, error) {
	lockPath := filepath.Join(pkgDir, "artifacts.lock")
	b, err := os.ReadFile(lockPath)
	if err == nil {
		return b, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("读取 artifacts.lock: %w", err)
	}
	if artifactsDir == "" {
		return nil, errors.New("缺少 artifacts.lock，必须指定 --artifacts-dir")
	}
	return lockFromArtifactsDir(artifactsDir, arch)
}

// collectPkgFiles reads regular files under pkgDir/sub. Keys are
// forward-slash paths relative to pkgDir, such as templates/app.env.tmpl.
// A missing directory is an empty map.
func collectPkgFiles(pkgDir, sub string) (map[string]string, error) {
	base := filepath.Join(pkgDir, sub)
	info, err := os.Stat(base)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("读取 %s: %w", sub, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s 不是目录", sub)
	}
	files := map[string]string{}
	err = filepath.WalkDir(base, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(pkgDir, p)
		if err != nil {
			return err
		}
		body, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = string(body)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("遍历 %s: %w", sub, err)
	}
	return files, nil
}

// lockFromArtifactsDir hashes every regular file under dir. Directories
// and symlinks are skipped. Each key is the forward-slash path relative
// to dir, and arch is stored on every generated entry.
func lockFromArtifactsDir(dir, arch string) ([]byte, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("读取制品目录: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("--artifacts-dir 必须是目录")
	}
	entries := map[string]pkgformat.LockEntry{}
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		sum := sha256.New()
		n, err := io.Copy(sum, f)
		if err != nil {
			return err
		}
		entries[filepath.ToSlash(rel)] = pkgformat.LockEntry{
			SHA256: hex.EncodeToString(sum.Sum(nil)),
			Size:   n,
			Arch:   arch,
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("遍历制品目录: %w", err)
	}
	out, err := yaml.Marshal(pkgformat.Lock{Artifacts: entries})
	if err != nil {
		return nil, fmt.Errorf("编码 artifacts.lock: %w", err)
	}
	return out, nil
}
