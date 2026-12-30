package backup

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/suaniao-tech/opsx/internal/store"
)

// verifyUpgradeArchive checks the actual compressed output in isolation.
// A self-consistent manifest alone cannot detect a blob removed between
// VACUUM INTO and walking artifacts/. The snapshot defines what must exist.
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
	if err := verifyStagedFiles(dir, m); err != nil {
		return err
	}
	verified := make(map[string]FileEntry, len(m.Files))
	for _, f := range m.Files {
		verified[f.Path] = f
	}

	st, err := store.OpenReadOnly(filepath.Join(dir, "opsx.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	rows, err := st.DB().Query("SELECT sha256, size FROM artifacts")
	if err != nil {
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
