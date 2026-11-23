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

// Package license stores vendor license files, reminds before they expire,
// and exports site-CA-signed activation requests and usage reports.
// It does not issue licenses and it does not enforce agora limits.
package license

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/store"
)

const (
	typeStandard     = "standard"
	typeDeliveryTemp = "delivery_temp"

	settingVendorPub = "license_vendor_pub"
	settingSiteID    = "site_id"

	ruleLicenseExpiry = "license_expiry"
)

// Store is the control-plane state Import and the exporters read.
// DialContext is the only network entry this package exposes. Exporters
// must not call it.
type Store interface {
	Backend() *store.Store
	SiteCA() (*pki.CA, error)
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// ControlPlane adapts the SQLite store. CA signs activation requests and
// usage reports. Dial, when set, is the injected dialer tests count;
// license exports do not call it.
type ControlPlane struct {
	Store *store.Store
	CA    *pki.CA
	Dial  func(context.Context, string, string) (net.Conn, error)
}

// Backend returns the underlying store.
func (c *ControlPlane) Backend() *store.Store {
	if c == nil {
		return nil
	}
	return c.Store
}

// SiteCA returns the site CA, or an error when it has not been loaded.
func (c *ControlPlane) SiteCA() (*pki.CA, error) {
	if c == nil || c.CA == nil || c.CA.Cert == nil || c.CA.Key == nil {
		return nil, errors.New("未配置站点 CA")
	}
	return c.CA, nil
}

// DialContext dials through the injected function when one is set.
func (c *ControlPlane) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if c != nil && c.Dial != nil {
		return c.Dial(ctx, network, address)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

// File is one stored license. Raw is the original JSON the signature covered.
type File struct {
	LicenseID string
	Type      string
	Customer  string
	NotBefore time.Time
	NotAfter  time.Time
	GraceDays int
	Raw       []byte
	Signature []byte
}

const licenseCols = `license_id, type, customer, body, signature, not_before, not_after, grace_days`

// Import verifies sig over the original licenseJSON bytes and stores the
// file. An empty public key is refused before any write. A signature that
// does not match is not stored. A second delivery_temp is refused even
// when its license_id differs. The JSON is not re-encoded before verify.
func Import(ctx context.Context, st Store, licenseJSON, sig []byte, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("未配置授权公钥")
	}
	if !ed25519.Verify(pub, licenseJSON, sig) {
		return errors.New("授权签名无效")
	}
	file, err := parseFile(licenseJSON)
	if err != nil {
		return err
	}
	file.Signature = append([]byte(nil), sig...)
	db, err := backend(st)
	if err != nil {
		return err
	}
	tx, err := db.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if file.Type == typeDeliveryTemp {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM licenses WHERE type = ?`, typeDeliveryTemp).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return errors.New("临时授权只能导入一次")
		}
		if !file.NotAfter.After(time.Now()) {
			return errors.New("临时授权已过期")
		}
	}
	now := time.Now().UnixMilli()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO licenses (license_id, type, customer, body, signature, not_before, not_after, grace_days, imported_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(license_id) DO UPDATE SET
		   type = excluded.type,
		   customer = excluded.customer,
		   body = excluded.body,
		   signature = excluded.signature,
		   not_before = excluded.not_before,
		   not_after = excluded.not_after,
		   grace_days = excluded.grace_days,
		   imported_at = excluded.imported_at`,
		file.LicenseID, file.Type, file.Customer, file.Raw, file.Signature,
		file.NotBefore.UnixMilli(), file.NotAfter.UnixMilli(), file.GraceDays, now); err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString(pub)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO settings (name, value) VALUES (?, ?)
		 ON CONFLICT(name) DO UPDATE SET value = excluded.value`,
		settingVendorPub, encoded); err != nil {
		return err
	}
	return tx.Commit()
}

// Get returns one stored license by id, including files that are not current.
func Get(ctx context.Context, st Store, licenseID string) (File, error) {
	db, err := backend(st)
	if err != nil {
		return File{}, err
	}
	row := db.DB().QueryRowContext(ctx, `SELECT `+licenseCols+` FROM licenses WHERE license_id = ?`, licenseID)
	file, err := scanFile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return File{}, store.ErrNotFound
	}
	if err != nil {
		return File{}, err
	}
	return file, nil
}

// Current returns the verified license that is in force. A standard file
// wins over a delivery_temp even when the temp file expires later. Among
// standard files, the later not_after wins. Both rows stay stored.
func Current(ctx context.Context, st Store) (File, error) {
	db, err := backend(st)
	if err != nil {
		return File{}, err
	}
	rows, err := db.DB().QueryContext(ctx, `SELECT `+licenseCols+` FROM licenses`)
	if err != nil {
		return File{}, err
	}
	defer rows.Close()
	var files []File
	for rows.Next() {
		file, err := scanFile(rows)
		if err != nil {
			return File{}, err
		}
		files = append(files, file)
	}
	if err := rows.Err(); err != nil {
		return File{}, err
	}
	pub, err := loadVendorPub(ctx, db)
	if err != nil {
		return File{}, err
	}
	var standards, temps []File
	for _, file := range files {
		if len(pub) == ed25519.PublicKeySize && !ed25519.Verify(pub, file.Raw, file.Signature) {
			continue
		}
		switch file.Type {
		case typeStandard:
			standards = append(standards, file)
		case typeDeliveryTemp:
			temps = append(temps, file)
		default:
			continue
		}
	}
	if len(standards) > 0 {
		return latestNotAfter(standards), nil
	}
	if len(temps) > 0 {
		return latestNotAfter(temps), nil
	}
	return File{}, store.ErrNotFound
}

func latestNotAfter(files []File) File {
	best := files[0]
	for _, file := range files[1:] {
		if file.NotAfter.After(best.NotAfter) {
			best = file
			continue
		}
		if file.NotAfter.Equal(best.NotAfter) && file.LicenseID > best.LicenseID {
			best = file
		}
	}
	return best
}

func parseFile(raw []byte) (File, error) {
	var doc struct {
		LicenseID string `json:"license_id"`
		Type      string `json:"type"`
		Customer  string `json:"customer"`
		NotBefore string `json:"not_before"`
		NotAfter  string `json:"not_after"`
		GraceDays int    `json:"grace_days"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return File{}, errors.New("授权文件无效")
	}
	doc.LicenseID = strings.TrimSpace(doc.LicenseID)
	if doc.LicenseID == "" {
		return File{}, errors.New("授权文件无效")
	}
	switch doc.Type {
	case typeStandard, typeDeliveryTemp:
	default:
		return File{}, errors.New("授权文件无效")
	}
	notBefore, err := time.Parse(time.RFC3339, doc.NotBefore)
	if err != nil {
		return File{}, errors.New("授权文件无效")
	}
	notAfter, err := time.Parse(time.RFC3339, doc.NotAfter)
	if err != nil {
		return File{}, errors.New("授权文件无效")
	}
	return File{
		LicenseID: doc.LicenseID,
		Type:      doc.Type,
		Customer:  doc.Customer,
		NotBefore: notBefore.UTC(),
		NotAfter:  notAfter.UTC(),
		GraceDays: doc.GraceDays,
		Raw:       append([]byte(nil), raw...),
	}, nil
}

func scanFile(row interface{ Scan(...any) error }) (File, error) {
	var file File
	var notBefore, notAfter int64
	if err := row.Scan(&file.LicenseID, &file.Type, &file.Customer, &file.Raw, &file.Signature, &notBefore, &notAfter, &file.GraceDays); err != nil {
		return File{}, err
	}
	file.NotBefore = time.UnixMilli(notBefore).UTC()
	file.NotAfter = time.UnixMilli(notAfter).UTC()
	return file, nil
}

func backend(st Store) (*store.Store, error) {
	if st == nil || st.Backend() == nil {
		return nil, errors.New("license: nil store")
	}
	return st.Backend(), nil
}

func loadVendorPub(ctx context.Context, db *store.Store) (ed25519.PublicKey, error) {
	encoded, err := db.GetSetting(ctx, settingVendorPub)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("授权公钥无效")
	}
	return ed25519.PublicKey(raw), nil
}

// Evaluate writes or resolves the license_expiry alert for the current
// license. Days are counted in 24 hour steps from now until not_after.
// A license inside 30 days, including one already past not_after, raises
// one firing alert. A license 31 or more days out resolves that alert.
// grace_days is copied from the file into the alert and is not enforced.
func Evaluate(ctx context.Context, st Store, now time.Time) error {
	db, err := backend(st)
	if err != nil {
		return err
	}
	cur, err := Current(ctx, st)
	if errors.Is(err, store.ErrNotFound) {
		return resolveLicenseAlerts(ctx, db, now)
	}
	if err != nil {
		return err
	}
	window, summary, ok := reminderWindow(int(cur.NotAfter.Sub(now) / (24 * time.Hour)))
	if !ok {
		return resolveLicenseAlerts(ctx, db, now)
	}
	labels, err := json.Marshal(map[string]string{
		"license_id": cur.LicenseID,
		"window":     window,
	})
	if err != nil {
		return err
	}
	ann, err := json.Marshal(map[string]string{
		"summary":    summary,
		"window":     window,
		"grace_days": strconv.Itoa(cur.GraceDays),
		"license_id": cur.LicenseID,
	})
	if err != nil {
		return err
	}
	fp := ruleLicenseExpiry + "|" + cur.LicenseID
	return db.PutAlert(ctx, store.Alert{
		ID:          fp,
		RuleID:      ruleLicenseExpiry,
		Fingerprint: fp,
		State:       store.AlertFiring,
		Labels:      string(labels),
		Annotations: string(ann),
		StartsAt:    now,
	})
}

// CurrentView is the license the management page shows.
type CurrentView struct {
	LicenseID string    `json:"license_id"`
	Type      string    `json:"type"`
	Customer  string    `json:"customer"`
	NotAfter  time.Time `json:"not_after"`
	GraceDays int       `json:"grace_days"`
}

// Reminder is one firing expiry reminder.
type Reminder struct {
	Summary   string `json:"summary"`
	Window    string `json:"window"`
	LicenseID string `json:"license_id"`
}

// Snapshot evaluates reminders and returns the current license plus firing
// reminders. A site with no license returns a nil current and no reminders.
func Snapshot(ctx context.Context, st Store, now time.Time) (*CurrentView, []Reminder, error) {
	if err := Evaluate(ctx, st, now); err != nil {
		return nil, nil, err
	}
	reminders, err := listReminders(ctx, st)
	if err != nil {
		return nil, nil, err
	}
	file, err := Current(ctx, st)
	if errors.Is(err, store.ErrNotFound) {
		return nil, reminders, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return &CurrentView{
		LicenseID: file.LicenseID,
		Type:      file.Type,
		Customer:  file.Customer,
		NotAfter:  file.NotAfter,
		GraceDays: file.GraceDays,
	}, reminders, nil
}

func listReminders(ctx context.Context, st Store) ([]Reminder, error) {
	db, err := backend(st)
	if err != nil {
		return nil, err
	}
	rows, err := db.ListAlertsByRule(ctx, ruleLicenseExpiry, store.AlertFiring)
	if err != nil {
		return nil, err
	}
	out := make([]Reminder, 0, len(rows))
	for _, row := range rows {
		var ann map[string]string
		if err := json.Unmarshal([]byte(row.Annotations), &ann); err != nil {
			continue
		}
		out = append(out, Reminder{
			Summary:   ann["summary"],
			Window:    ann["window"],
			LicenseID: ann["license_id"],
		})
	}
	return out, nil
}

func reminderWindow(days int) (window, summary string, ok bool) {
	if days > 30 {
		return "", "", false
	}
	summary = "产品授权即将到期"
	switch {
	case days < 0:
		return "expired", "产品授权已到期", true
	case days <= 1:
		return "1", summary, true
	case days <= 7:
		return "7", summary, true
	default:
		return "30", summary, true
	}
}

func resolveLicenseAlerts(ctx context.Context, db *store.Store, now time.Time) error {
	rows, err := db.ListAlertsByRule(ctx, ruleLicenseExpiry, store.AlertFiring)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if err := db.ResolveAlert(ctx, row.ID, now); err != nil {
			return err
		}
	}
	return nil
}
