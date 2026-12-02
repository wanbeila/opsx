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
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/storebundle"
	"github.com/suaniao-tech/opsx/internal/version"
)

type exportOfflineStoreRequest struct {
	PackageIDs          []string `json:"package_ids"`
	Arch                string   `json:"arch"`
	IncludeImages       bool     `json:"include_images"`
	IncludeOpsxBinaries bool     `json:"include_opsx_binaries"`
}

func exportOfflineStoreHandler(
	st *store.Store,
	artifacts *artifact.Service,
	key seal.Key,
	puller *storebundle.OCIPuller,
	binDir string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req exportOfflineStoreRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "无效的 JSON 请求体")
			return
		}
		if len(req.PackageIDs) == 0 {
			writeError(w, http.StatusBadRequest, "请至少选择一个应用包")
			return
		}
		actor := "unknown"
		if sess := SessionFromContext(r.Context()); sess != nil {
			actor = sess.Username
		}

		regs, _ := loadDeployRegistries(r.Context(), st, key, false)

		// Stage into a temp file first so image-pull or packaging failures
		// return a clean JSON error instead of a truncated download stream.
		tmp, err := os.CreateTemp("", "opsx-offline-export-*")
		if err != nil {
			slog.Error("api: create offline export temp file", "error", err)
			writeError(w, http.StatusInternalServerError, "创建导出临时文件失败")
			return
		}
		tmpName := tmp.Name()
		defer os.Remove(tmpName)

		meta, err := storebundle.ExportToWriter(r.Context(), storebundle.ExportOptions{
			Store:               st,
			Artifacts:           artifacts,
			Puller:              puller,
			PackageIDs:          req.PackageIDs,
			Arch:                req.Arch,
			IncludeImages:       req.IncludeImages,
			IncludeOpsxBinaries: req.IncludeOpsxBinaries,
			BinDir:              binDir,
			Registries:          regs,
			ExportedBy:          actor,
			OpsxVersion:         version.Version,
		}, tmp)
		if err != nil {
			tmp.Close()
			writeOfflineStoreAudit(r, st, "store.offline_export", req.Arch, map[string]any{
				"package_ids":           req.PackageIDs,
				"arch":                  req.Arch,
				"include_images":        req.IncludeImages,
				"include_opsx_binaries": req.IncludeOpsxBinaries,
				"error":                 err.Error(),
			}, "failure")
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		fi, err := tmp.Stat()
		if err != nil {
			tmp.Close()
			writeError(w, http.StatusInternalServerError, "读取导出文件大小失败")
			return
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			tmp.Close()
			writeError(w, http.StatusInternalServerError, "读取导出文件失败")
			return
		}
		defer tmp.Close()

		ts := time.Now().UTC().Format("20060102-150405")
		filename := fmt.Sprintf("opsx-store-%s-%s%s", meta.Arch, ts, storebundle.OfflineBundleExt)
		if req.IncludeOpsxBinaries {
			filename = fmt.Sprintf("opsx-offline-%s-%s.tar.gz", meta.Arch, ts)
		}

		writeOfflineStoreAudit(r, st, "store.offline_export", meta.Arch, map[string]any{
			"package_ids":           req.PackageIDs,
			"arch":                  meta.Arch,
			"include_images":        req.IncludeImages,
			"include_opsx_binaries": req.IncludeOpsxBinaries,
			"packages_count":        len(meta.Packages),
			"artifacts_count":       len(meta.Artifacts),
			"size_bytes":            fi.Size(),
		}, "success")

		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
		w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
		w.Header().Set("X-Opsx-Bundle-Packages", strconv.Itoa(len(meta.Packages)))
		w.Header().Set("X-Opsx-Bundle-Artifacts", strconv.Itoa(len(meta.Artifacts)))
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, tmp)
	}
}

func importOfflineStoreHandler(st *store.Store, artifacts *artifact.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if artifacts == nil {
			writeError(w, http.StatusNotImplemented, "artifact service not configured")
			return
		}
		actor := "unknown"
		if sess := SessionFromContext(r.Context()); sess != nil {
			actor = sess.Username
		}

		var reader io.Reader
		var closer io.Closer
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		if strings.HasPrefix(ct, "multipart/form-data") {
			mr, err := r.MultipartReader()
			if err != nil {
				writeError(w, http.StatusBadRequest, "解析 multipart 上传表单失败: "+err.Error())
				return
			}
			for {
				part, perr := mr.NextPart()
				if perr == io.EOF {
					break
				}
				if perr != nil {
					writeError(w, http.StatusBadRequest, "读取上传文件分片失败: "+perr.Error())
					return
				}
				if part.FormName() == "file" || part.FileName() != "" {
					reader = part
					closer = part
					break
				}
				_ = part.Close()
			}
			if reader == nil {
				writeError(w, http.StatusBadRequest, "缺少上传文件字段 file")
				return
			}
		} else {
			reader = r.Body
		}
		if closer != nil {
			defer closer.Close()
		}

		res, err := storebundle.ImportFromReader(r.Context(), st, artifacts, reader, actor)
		if err != nil {
			writeOfflineStoreAudit(r, st, "store.offline_import", "", map[string]any{
				"error": err.Error(),
			}, "failure")
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		writeOfflineStoreAudit(r, st, "store.offline_import", res.BundleMeta.Arch, map[string]any{
			"arch":               res.BundleMeta.Arch,
			"imported_packages":  res.ImportedPackages,
			"imported_artifacts": res.ImportedArtifacts,
			"skipped_artifacts":  res.SkippedArtifacts,
		}, "success")

		writeJSON(w, http.StatusOK, res)
	}
}

func writeOfflineStoreAudit(r *http.Request, st *store.Store, action, targetID string, params map[string]any, result string) {
	actor := "unknown"
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
	}
	raw, _ := json.Marshal(params)
	_ = audit.Log(r.Context(), st, audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     action,
		TargetType: "store",
		TargetID:   targetID,
		Params:     string(raw),
		Result:     result,
	})
}
