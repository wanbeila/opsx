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

package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/store"
)

// DrillMarker is the file that marks a restored directory as a drill.
// The control plane refuses to listen when this file is present.
const DrillMarker = "drill-mode"

// DrillOptions selects the backup, the empty isolated directory, and the
// live data directory that receives the audit record.
type DrillOptions struct {
	BackupFile  string
	DataDir     string
	LiveDataDir string
}

// Drill restores a backup into an empty directory, checks the audit chain,
// and records the result in the live database. It does not listen or
// contact agents.
func Drill(ctx context.Context, opts DrillOptions) error {
	if err := validateDrill(opts); err != nil {
		return err
	}
	if err := Restore(RestoreOptions{BackupFile: opts.BackupFile, DataDir: opts.DataDir}); err != nil {
		if aErr := writeDrillAudit(ctx, opts, "failure"); aErr != nil {
			return aErr
		}
		return err
	}
	marker := filepath.Join(opts.DataDir, DrillMarker)
	if err := os.WriteFile(marker, []byte("isolated\n"), 0o644); err != nil {
		return err
	}
	st, err := store.Open(ctx, filepath.Join(opts.DataDir, "opsx.db"), "")
	if err != nil {
		if aErr := writeDrillAudit(ctx, opts, "failure"); aErr != nil {
			return aErr
		}
		return err
	}
	vErr := audit.VerifyChain(ctx, st)
	st.Close()
	if vErr != nil {
		if aErr := writeDrillAudit(ctx, opts, "failure"); aErr != nil {
			return aErr
		}
		return vErr
	}
	return writeDrillAudit(ctx, opts, "success")
}

func validateDrill(opts DrillOptions) error {
	if opts.BackupFile == "" || opts.DataDir == "" || opts.LiveDataDir == "" {
		return errors.New("drill: backup file and both data dirs are required")
	}
	if filepath.Clean(opts.DataDir) == filepath.Clean(opts.LiveDataDir) {
		return errors.New("drill data dir is the live data dir")
	}
	if os.Getenv("OPSX_META_DSN") == "" {
		if _, err := os.Stat(filepath.Join(opts.LiveDataDir, "opsx.db")); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return errors.New("drill audit database is missing")
			}
			return err
		}
	}
	entries, err := os.ReadDir(opts.DataDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(entries) > 0 {
		return errors.New("drill data dir is not empty")
	}
	return nil
}

func writeDrillAudit(ctx context.Context, opts DrillOptions, result string) error {
	st, err := store.Open(ctx, filepath.Join(opts.LiveDataDir, "opsx.db"), os.Getenv("OPSX_META_DSN"))
	if err != nil {
		return err
	}
	defer st.Close()
	return audit.Log(ctx, st, audit.Entry{
		Timestamp:  time.Now().UTC(),
		Actor:      "cli",
		Action:     "backup.drill",
		TargetType: "backup",
		TargetID:   filepath.Base(opts.BackupFile),
		Params:     filepath.Base(opts.BackupFile) + " " + opts.DataDir,
		Result:     result,
	})
}
