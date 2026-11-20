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
	"log/slog"
	"net/http"
	"sort"

	"github.com/suaniao-tech/opsx/internal/catalog"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

type catalogItem struct {
	PackageID   string   `json:"package_id"`
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Runtimes    []string `json:"runtimes"`
	Recommended string   `json:"recommended"`
}

// catalogHandler serves GET /api/v1/catalog. arch selects the recommended
// runtime. Packages whose manifest has no runtime are skipped. The catalog
// array is empty, never null.
func catalogHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pkgs, err := st.ListPackages(r.Context())
		if err != nil {
			slog.Error("api: list catalog", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		arch := r.URL.Query().Get("arch")
		items := make([]catalogItem, 0)
		for _, rec := range pkgs {
			pkg, err := pkgformat.ParsePackage(rec.Manifest)
			if err != nil || len(pkg.Runtimes) == 0 {
				continue
			}
			runtimes := make([]string, 0, len(pkg.Runtimes))
			for name := range pkg.Runtimes {
				runtimes = append(runtimes, name)
			}
			sort.Strings(runtimes)
			recommended, ok := catalog.Recommend(pkg.Metadata.Name, arch, runtimes)
			if !ok {
				continue
			}
			items = append(items, catalogItem{
				PackageID: rec.ID, Name: rec.Name, Version: rec.Version,
				Runtimes: runtimes, Recommended: recommended,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"catalog": items})
	}
}
