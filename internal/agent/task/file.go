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

package task

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/fsutil"
)

type fileWrite struct{}

// NewFileWrite returns the file.write module. Args:
// {"path","content","mode"(octal string, default "0644")}. The file is
// written via fsutil.WriteFileAtomic. Result: {"path","sha256"}.
// Write targets are restricted by Registry.CheckPolicy.
func NewFileWrite() Module { return fileWrite{} }

func (fileWrite) Name() string { return "file.write" }

func (fileWrite) DefaultTimeout() time.Duration { return time.Minute }

func (fileWrite) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	var a struct {
		Path    string `json:"path"`
		Content string `json:"content"`
		Mode    string `json:"mode"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("file.write: parse args: %w", err)
	}
	if a.Path == "" {
		return nil, fmt.Errorf("file.write: path is required")
	}
	if a.Mode == "" {
		a.Mode = "0644"
	}
	perm, err := strconv.ParseUint(a.Mode, 8, 32)
	if err != nil {
		return nil, fmt.Errorf("file.write: invalid mode %q: %w", a.Mode, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data := []byte(a.Content)
	if err := os.MkdirAll(filepath.Dir(a.Path), 0o755); err != nil {
		return nil, fmt.Errorf("file.write: mkdir: %w", err)
	}
	if err := fsutil.WriteFileAtomic(a.Path, data, os.FileMode(perm)); err != nil {
		return nil, fmt.Errorf("file.write: %w", err)
	}
	if emit != nil {
		emit(fmt.Sprintf("wrote %s (%d bytes)", a.Path, len(data)))
	}
	sum := sha256.Sum256(data)
	return json.Marshal(struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}{Path: a.Path, SHA256: hex.EncodeToString(sum[:])})
}

type fileExtract struct{}

// NewFileExtract returns the file.extract module. Args: {"src","dest"};
// src is a tar.gz archive extracted into dest. Entries with absolute
// paths or ".." elements, and non-regular entries such as symlinks, are
// rejected. Result: {"dest","files":N} where N counts regular files.
// The destination is restricted by Registry.CheckPolicy.
func NewFileExtract() Module { return fileExtract{} }

func (fileExtract) Name() string { return "file.extract" }

func (fileExtract) DefaultTimeout() time.Duration { return 5 * time.Minute }

func (fileExtract) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	var a struct {
		Src  string `json:"src"`
		Dest string `json:"dest"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("file.extract: parse args: %w", err)
	}
	if a.Src == "" || a.Dest == "" {
		return nil, fmt.Errorf("file.extract: src and dest are required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.Open(a.Src)
	if err != nil {
		return nil, fmt.Errorf("file.extract: open src: %w", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("file.extract: gzip: %w", err)
	}
	defer gz.Close()
	if err := os.MkdirAll(a.Dest, 0o755); err != nil {
		return nil, fmt.Errorf("file.extract: mkdir dest: %w", err)
	}

	tr := tar.NewReader(gz)
	files := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("file.extract: read tar: %w", err)
		}
		target, err := extractTarget(a.Dest, hdr.Name)
		if err != nil {
			return nil, err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return nil, fmt.Errorf("file.extract: mkdir %s: %w", target, err)
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := extractFile(target, tr, hdr.FileInfo().Mode().Perm()); err != nil {
				return nil, err
			}
			files++
			if emit != nil {
				emit("extracted " + hdr.Name)
			}
		default:
			return nil, fmt.Errorf("file.extract: unsupported entry %q (type %d)", hdr.Name, hdr.Typeflag)
		}
	}
	return json.Marshal(struct {
		Dest  string `json:"dest"`
		Files int    `json:"files"`
	}{Dest: a.Dest, Files: files})
}

// extractTarget validates a tar entry name and returns its target path
// under dest. Absolute paths, ".." elements, and anything that would
// escape dest after cleaning are rejected.
func extractTarget(dest, name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("file.extract: empty entry name")
	}
	if filepath.IsAbs(name) || strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\`) {
		return "", fmt.Errorf("file.extract: absolute entry %q", name)
	}
	for _, elem := range strings.Split(name, "/") {
		if elem == ".." {
			return "", fmt.Errorf("file.extract: entry %q escapes dest", name)
		}
	}
	target := filepath.Join(dest, filepath.FromSlash(name))
	if !withinPrefix(target, filepath.Clean(dest)) {
		return "", fmt.Errorf("file.extract: entry %q escapes dest", name)
	}
	return target, nil
}

func extractFile(target string, r io.Reader, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return fmt.Errorf("file.extract: mkdir: %w", err)
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf("file.extract: create %s: %w", target, err)
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return fmt.Errorf("file.extract: write %s: %w", target, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("file.extract: close %s: %w", target, err)
	}
	return nil
}
