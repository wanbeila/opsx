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

// Package terminal stores append-only session recordings on disk.
// Keystrokes stay in the recording file; they are not written to the
// audit log.
package terminal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Recorder writes one append-only file per session under
// <dataDir>/terminal-recordings/<session_id>/recording.
type Recorder struct {
	root   string
	mu     sync.Mutex
	files  map[string]*os.File
	closed map[string]bool
}

// NewRecorder stores recordings under dataDir.
func NewRecorder(dataDir string) *Recorder {
	return &Recorder{
		root:   dataDir,
		files:  map[string]*os.File{},
		closed: map[string]bool{},
	}
}

// Open creates the session directory and the append-only recording.
// nodeID and actor are stored beside the bytes, not inside them.
func (r *Recorder) Open(sessionID, nodeID, actor string) error {
	dir, path, err := r.paths(sessionID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("terminal: mkdir recording: %w", err)
	}
	meta := fmt.Sprintf("node_id=%s\nactor=%s\n", nodeID, actor)
	if err := os.WriteFile(filepath.Join(dir, "meta"), []byte(meta), 0o600); err != nil {
		return fmt.Errorf("terminal: write recording meta: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("terminal: open recording: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.files[sessionID] = f
	r.closed[sessionID] = false
	return nil
}

// Append adds p to the session recording. It fails after Close, and
// does not change the file when it fails.
func (r *Recorder) Append(sessionID string, p []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed[sessionID] {
		return errors.New("terminal: recording closed")
	}
	f := r.files[sessionID]
	if f == nil {
		return errors.New("terminal: recording not open")
	}
	if _, err := f.Write(p); err != nil {
		return fmt.Errorf("terminal: append recording: %w", err)
	}
	return nil
}

// Close finishes the recording. Later Append calls fail.
func (r *Recorder) Close(sessionID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.files[sessionID]
	if f == nil {
		if r.closed[sessionID] {
			return errors.New("terminal: recording closed")
		}
		return errors.New("terminal: recording not open")
	}
	r.closed[sessionID] = true
	delete(r.files, sessionID)
	if err := f.Close(); err != nil {
		return fmt.Errorf("terminal: close recording: %w", err)
	}
	return nil
}

func (r *Recorder) paths(sessionID string) (dir, file string, err error) {
	if !validSessionID(sessionID) {
		return "", "", errors.New("terminal: invalid session id")
	}
	dir = filepath.Join(r.root, "terminal-recordings", sessionID)
	return dir, filepath.Join(dir, "recording"), nil
}

func validSessionID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, c := range id {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-':
		default:
			return false
		}
	}
	return !strings.Contains(id, "..")
}
