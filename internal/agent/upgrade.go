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

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// errBadUpgradeSignature is returned when the new agent binary fails
// verification. The current binary is left untouched.
var errBadUpgradeSignature = errors.New("agent 升级包签名无效")

const rollbackReason = "新版本在 5 分钟内没有连上控制面"

// rollbackAfter is how long a staged binary may run without reaching the
// control plane before the previous binary is restored. Callers pass now;
// nothing here sleeps.
const rollbackAfter = 5 * time.Minute

// Staged records a binary replacement: OldPath keeps the previous bytes,
// NewPath is the path now holding the new bytes, and At is the replacement
// time supplied by the caller.
type Staged struct {
	OldPath string
	NewPath string
	At      time.Time
}

// Stage replaces the binary at currentPath with the bytes from nextPath
// when sigOK is true. The previous bytes are kept beside it as a .prev
// file, via a temporary file in the same directory and a rename. A failed
// signature returns errBadUpgradeSignature and does not create that file
// or change the current bytes. now is stored as the replacement time.
func Stage(ctx context.Context, currentPath, nextPath string, sigOK bool, now time.Time) (Staged, error) {
	if err := ctx.Err(); err != nil {
		return Staged{}, err
	}
	if !sigOK {
		return Staged{}, errBadUpgradeSignature
	}

	nextBytes, err := os.ReadFile(nextPath)
	if err != nil {
		return Staged{}, err
	}
	perm := os.FileMode(0o755)
	if info, statErr := os.Stat(currentPath); statErr == nil {
		perm = info.Mode().Perm()
	}

	dir := filepath.Dir(currentPath)
	tmp, err := os.CreateTemp(dir, ".upgrade-*")
	if err != nil {
		return Staged{}, err
	}
	tmpName := tmp.Name()
	success := false
	defer func() {
		if !success {
			os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(nextBytes); err != nil {
		tmp.Close()
		return Staged{}, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return Staged{}, err
	}
	if err := tmp.Close(); err != nil {
		return Staged{}, err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return Staged{}, err
	}

	prev := currentPath + ".prev"
	if err := os.Rename(currentPath, prev); err != nil {
		return Staged{}, err
	}
	if err := os.Rename(tmpName, currentPath); err != nil {
		if restoreErr := os.Rename(prev, currentPath); restoreErr != nil {
			return Staged{}, errors.Join(err, restoreErr)
		}
		return Staged{}, err
	}
	success = true
	return Staged{OldPath: prev, NewPath: currentPath, At: now}, nil
}

// RollbackIfUnconnected restores the previous binary when the new one has
// not connected and now is more than five minutes after the replacement.
// One millisecond earlier leaves the new binary in place and returns an
// empty reason. The restore renames within the same directory.
func RollbackIfUnconnected(staged Staged, connected bool, now time.Time) (string, error) {
	if connected || staged.At.IsZero() || !now.After(staged.At.Add(rollbackAfter)) {
		return "", nil
	}
	dir := filepath.Dir(staged.NewPath)
	tmp, err := os.CreateTemp(dir, ".rollback-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Remove(tmpName); err != nil {
		return "", err
	}
	if err := os.Rename(staged.NewPath, tmpName); err != nil {
		return "", err
	}
	if err := os.Rename(staged.OldPath, staged.NewPath); err != nil {
		if restoreErr := os.Rename(tmpName, staged.NewPath); restoreErr != nil {
			return "", errors.Join(err, restoreErr)
		}
		return "", err
	}
	if err := os.Rename(tmpName, staged.OldPath); err != nil {
		return "", err
	}
	return rollbackReason, nil
}
