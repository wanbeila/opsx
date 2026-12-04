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

package server

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// certReloadMinInterval limits how frequently stat(2) runs on certificate files
// during TLS handshakes so high connection rates do not hammer the filesystem.
const certReloadMinInterval = 5 * time.Second

// certReloader serves an external PEM certificate/key pair and reloads it
// automatically whenever either file's modification time changes on disk.
// A failed reload keeps serving the last known-good certificate so atomic or
// multi-step ACME renewals never interrupt live traffic.
type certReloader struct {
	certFile string
	keyFile  string
	logger   *slog.Logger
	interval time.Duration

	mu          sync.RWMutex
	cert        *tls.Certificate
	certModTime time.Time
	keyModTime  time.Time
	lastCheck   time.Time
}

func newCertReloader(certFile, keyFile string, logger *slog.Logger) (*certReloader, error) {
	if logger == nil {
		logger = slog.Default()
	}
	r := &certReloader{
		certFile: certFile,
		keyFile:  keyFile,
		logger:   logger,
		interval: certReloadMinInterval,
	}
	if err := r.reloadLocked(time.Now()); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) reloadLocked(now time.Time) error {
	cInfo, err := os.Stat(r.certFile)
	if err != nil {
		return fmt.Errorf("server: stat tls cert %q: %w", r.certFile, err)
	}
	kInfo, err := os.Stat(r.keyFile)
	if err != nil {
		return fmt.Errorf("server: stat tls key %q: %w", r.keyFile, err)
	}
	if r.cert != nil && cInfo.ModTime().Equal(r.certModTime) && kInfo.ModTime().Equal(r.keyModTime) {
		r.lastCheck = now
		return nil
	}
	pair, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("server: load tls keypair (%q, %q): %w", r.certFile, r.keyFile, err)
	}
	r.cert = &pair
	r.certModTime = cInfo.ModTime()
	r.keyModTime = kInfo.ModTime()
	r.lastCheck = now
	return nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (r *certReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := time.Now()
	r.mu.RLock()
	cert := r.cert
	fresh := now.Sub(r.lastCheck) < r.interval
	r.mu.RUnlock()
	if fresh && cert != nil {
		return cert, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cert != nil && now.Sub(r.lastCheck) < r.interval {
		return r.cert, nil
	}
	if err := r.reloadLocked(now); err != nil {
		r.lastCheck = now
		r.logger.Warn("server: tls certificate hot reload failed, keeping previous certificate", "err", err)
	}
	return r.cert, nil
}
