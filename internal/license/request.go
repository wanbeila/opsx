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

package license

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/store"
)

// ExportActivation writes a site-CA-signed activation request. The body
// carries the site id, the control-plane CA fingerprint, the product
// version, the current server count, and the generation time.
func ExportActivation(ctx context.Context, st Store, productVersion string, now time.Time) ([]byte, error) {
	ca, err := st.SiteCA()
	if err != nil {
		return nil, err
	}
	db, err := backend(st)
	if err != nil {
		return nil, err
	}
	siteID, err := ensureSiteID(ctx, db)
	if err != nil {
		return nil, err
	}
	var servers int
	if err := db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM nodes`).Scan(&servers); err != nil {
		return nil, err
	}
	body, err := json.Marshal(struct {
		SiteID         string `json:"site_id"`
		CAFingerprint  string `json:"ca_fingerprint"`
		ProductVersion string `json:"product_version"`
		ServerCount    int    `json:"server_count"`
		GeneratedAt    string `json:"generated_at"`
	}{
		SiteID:         siteID,
		CAFingerprint:  pki.Fingerprint(ca.Cert),
		ProductVersion: productVersion,
		ServerCount:    servers,
		GeneratedAt:    now.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return nil, err
	}
	return seal(ca, body)
}

func ensureSiteID(ctx context.Context, db *store.Store) (string, error) {
	id, err := db.GetSetting(ctx, settingSiteID)
	if err == nil && id != "" {
		return id, nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	u, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	if err := db.PutSetting(ctx, settingSiteID, u.String()); err != nil {
		return "", err
	}
	return u.String(), nil
}

// seal signs body with the site CA. The signature is ECDSA ASN.1 over
// SHA-256(body). The returned document keeps body as the original bytes.
func seal(ca *pki.CA, body []byte) ([]byte, error) {
	sum := sha256.Sum256(body)
	sig, err := ecdsa.SignASN1(rand.Reader, ca.Key, sum[:])
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Body json.RawMessage `json:"body"`
		Sig  string          `json:"sig"`
	}{
		Body: body,
		Sig:  base64.StdEncoding.EncodeToString(sig),
	})
}
