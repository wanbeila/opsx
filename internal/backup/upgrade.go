package backup

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/suaniao-tech/opsx/internal/store"
)

// verifyUpgradeArchive checks the actual compressed output in isolation.
func verifyUpgradeArchive(archive string) error {
	dir, err := os.MkdirTemp(filepath.Dir(archive), ".verify-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := unpackArchive(archive, dir); err != nil {
		return err
	}
	m, err := loadManifest(dir)
	if err != nil {
		return err
	}
	return verifyStagedFiles(dir, m)
}

// A consistent manifest alone cannot detect a blob removed between VACUUM
// INTO and walking artifacts/. Always use the staged DB, never the live one.
func verifySnapshotArtifacts(dir string, verified map[string]FileEntry) error {
	st, err := store.OpenReadOnly(filepath.Join(dir, "opsx.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	rows, err := st.DB().Query("SELECT sha256, size FROM artifacts")
	if err != nil {
		// Backups predate migration 0008, which created the artifacts table.
		var version int
		if st.DB().QueryRow("SELECT MAX(version) FROM schema_version").Scan(&version) == nil && version > 0 && version < 8 {
			return nil
		}
		return fmt.Errorf("backup: snapshot artifacts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var sha string
		var size int64
		if err := rows.Scan(&sha, &size); err != nil {
			return err
		}
		f, ok := verified["artifacts/"+sha]
		if !ok || f.Size != size || f.SHA256 != sha {
			return fmt.Errorf("backup: snapshot artifact %q missing or corrupt: %w", sha, ErrBackupTampered)
		}
	}
	return rows.Err()
}
