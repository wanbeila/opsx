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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/store"
)

func openCP(t *testing.T) *ControlPlane {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "license.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return &ControlPlane{Store: db}
}

func vendorKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return pub, priv
}

func licenseDoc(id, kind string, notBefore, notAfter time.Time, grace int) []byte {
	raw, err := json.Marshal(map[string]any{
		"license_id": id,
		"type":       kind,
		"not_before": notBefore.UTC().Format(time.RFC3339),
		"not_after":  notAfter.UTC().Format(time.RFC3339),
		"grace_days": grace,
	})
	if err != nil {
		panic(err)
	}
	return raw
}

func importSigned(t *testing.T, st Store, priv ed25519.PrivateKey, pub ed25519.PublicKey, body []byte) error {
	t.Helper()
	return Import(context.Background(), st, body, ed25519.Sign(priv, body), pub)
}

func TestImportNeedsPublicKey(t *testing.T) {
	st := openCP(t)
	body := []byte(`{"license_id":"LIC-X"}`)
	err := Import(context.Background(), st, body, nil, nil)
	require.EqualError(t, err, "未配置授权公钥")
	err = Import(context.Background(), st, body, nil, ed25519.PublicKey{})
	require.EqualError(t, err, "未配置授权公钥")
	_, err = Get(context.Background(), st, "LIC-X")
	require.Error(t, err)
}

func TestImportVerifiesSignature(t *testing.T) {
	st := openCP(t)
	pub, priv := vendorKey(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	bad := licenseDoc("LIC-BAD", "standard", now.Add(-time.Hour), now.Add(48*time.Hour), 15)
	err := Import(ctx, st, bad, make([]byte, ed25519.SignatureSize), pub)
	require.Error(t, err)
	_, err = Get(ctx, st, "LIC-BAD")
	require.Error(t, err)

	// Indented bytes are what gets signed. Re-marshaling before verify would fail.
	compact := licenseDoc("LIC-OK", "standard", now.Add(-time.Hour), now.Add(48*time.Hour), 15)
	var pretty []byte
	pretty, err = json.MarshalIndent(json.RawMessage(compact), "", "  ")
	require.NoError(t, err)
	pretty = append(pretty, '\n')
	require.NoError(t, importSigned(t, st, priv, pub, pretty))

	got, err := Get(ctx, st, "LIC-OK")
	require.NoError(t, err)
	require.Equal(t, "LIC-OK", got.LicenseID)
	cur, err := Current(ctx, st)
	require.NoError(t, err)
	require.Equal(t, "LIC-OK", cur.LicenseID)
	require.Equal(t, pretty, got.Raw)
}

func TestDeliveryTempOnce(t *testing.T) {
	st := openCP(t)
	pub, priv := vendorKey(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	tempUntil := now.Add(30 * 24 * time.Hour)

	first := licenseDoc("LIC-T1", "delivery_temp", now.Add(-time.Hour), tempUntil, 15)
	require.NoError(t, importSigned(t, st, priv, pub, first))
	cur, err := Current(ctx, st)
	require.NoError(t, err)
	require.Equal(t, "LIC-T1", cur.LicenseID)

	second := licenseDoc("LIC-T2", "delivery_temp", now.Add(-time.Hour), tempUntil, 15)
	err = importSigned(t, st, priv, pub, second)
	require.EqualError(t, err, "临时授权只能导入一次")
	_, err = Get(ctx, st, "LIC-T2")
	require.Error(t, err)

	// The formal license ends sooner than the temp file. Current must still
	// switch to it, and the temp file must remain readable.
	formal := licenseDoc("LIC-S", "standard", now.Add(-time.Hour), now.Add(10*24*time.Hour), 15)
	require.NoError(t, importSigned(t, st, priv, pub, formal))
	cur, err = Current(ctx, st)
	require.NoError(t, err)
	require.Equal(t, "LIC-S", cur.LicenseID)
	kept, err := Get(ctx, st, "LIC-T1")
	require.NoError(t, err)
	require.Equal(t, "LIC-T1", kept.LicenseID)
	require.Equal(t, "delivery_temp", kept.Type)
}

func TestOverlapKeepsLater(t *testing.T) {
	st := openCP(t)
	pub, priv := vendorKey(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	early := licenseDoc("LIC-EARLY", "standard", now.Add(-time.Hour), now.Add(10*24*time.Hour), 15)
	late := licenseDoc("LIC-LATE", "standard", now.Add(-time.Hour), now.Add(400*24*time.Hour), 15)
	require.NoError(t, importSigned(t, st, priv, pub, early))
	require.NoError(t, importSigned(t, st, priv, pub, late))

	cur, err := Current(ctx, st)
	require.NoError(t, err)
	require.Equal(t, "LIC-LATE", cur.LicenseID)

	kept, err := Get(ctx, st, "LIC-EARLY")
	require.NoError(t, err)
	require.Equal(t, "LIC-EARLY", kept.LicenseID)
	require.True(t, kept.NotAfter.Before(cur.NotAfter))
}

func firingLicenseAlerts(t *testing.T, st *ControlPlane) []store.Alert {
	t.Helper()
	rows, err := st.Backend().ListAlerts(context.Background(), store.AlertFiring)
	require.NoError(t, err)
	var out []store.Alert
	for _, row := range rows {
		if row.RuleID == "license_expiry" {
			out = append(out, row)
		}
	}
	return out
}

func TestReminderWindows(t *testing.T) {
	for _, days := range []int{30, 7, 1} {
		t.Run(strconv.Itoa(days), func(t *testing.T) {
			st := openCP(t)
			pub, priv := vendorKey(t)
			now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
			body := licenseDoc("LIC-R", "standard", now.Add(-time.Hour), now.Add(time.Duration(days)*24*time.Hour), 15)
			require.NoError(t, importSigned(t, st, priv, pub, body))
			require.NoError(t, Evaluate(context.Background(), st, now))
			alerts := firingLicenseAlerts(t, st)
			require.Len(t, alerts, 1)
			var ann map[string]string
			require.NoError(t, json.Unmarshal([]byte(alerts[0].Annotations), &ann))
			require.Contains(t, ann["summary"], "到期")
			require.Equal(t, strconv.Itoa(days), ann["window"])
		})
	}
	t.Run("31", func(t *testing.T) {
		st := openCP(t)
		pub, priv := vendorKey(t)
		now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
		body := licenseDoc("LIC-R", "standard", now.Add(-time.Hour), now.Add(31*24*time.Hour), 15)
		require.NoError(t, importSigned(t, st, priv, pub, body))
		require.NoError(t, Evaluate(context.Background(), st, now))
		require.Empty(t, firingLicenseAlerts(t, st))
	})
}

func verifySiteSig(t *testing.T, ca *pki.CA, raw []byte) []byte {
	t.Helper()
	var env struct {
		Body json.RawMessage `json:"body"`
		Sig  string          `json:"sig"`
	}
	require.NoError(t, json.Unmarshal(raw, &env))
	sig, err := base64.StdEncoding.DecodeString(env.Sig)
	require.NoError(t, err)
	sum := sha256.Sum256(env.Body)
	require.True(t, ecdsa.VerifyASN1(&ca.Key.PublicKey, sum[:], sig))
	return env.Body
}

func TestActivationIsSignedBySiteCA(t *testing.T) {
	st := openCP(t)
	ca, err := pki.NewCA(time.Now())
	require.NoError(t, err)
	st.CA = ca
	ctx := context.Background()
	require.NoError(t, st.Backend().CreateNode(ctx, store.Node{
		ID: "n1", Hostname: "n1", Status: store.StatusOnline,
		CertNotAfter: time.Now().Add(365 * 24 * time.Hour),
		CreatedAt:    time.Now(),
	}))
	now := time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC)
	out, err := ExportActivation(ctx, st, "2.0.0", now)
	require.NoError(t, err)
	var doc struct {
		SiteID         string `json:"site_id"`
		CAFingerprint  string `json:"ca_fingerprint"`
		ProductVersion string `json:"product_version"`
		ServerCount    int    `json:"server_count"`
		GeneratedAt    string `json:"generated_at"`
	}
	require.NoError(t, json.Unmarshal(verifySiteSig(t, ca, out), &doc))
	require.NotEmpty(t, doc.SiteID)
	require.Equal(t, 1, doc.ServerCount)
	require.Equal(t, "2.0.0", doc.ProductVersion)
	require.Equal(t, pki.Fingerprint(ca.Cert), doc.CAFingerprint)
	require.Equal(t, now.UTC().Format(time.RFC3339), doc.GeneratedAt)

	again, err := ExportActivation(ctx, st, "2.0.0", now)
	require.NoError(t, err)
	var doc2 struct {
		SiteID string `json:"site_id"`
	}
	require.NoError(t, json.Unmarshal(verifySiteSig(t, ca, again), &doc2))
	require.Equal(t, doc.SiteID, doc2.SiteID)
}

func TestUsageExportDoesNotDial(t *testing.T) {
	st := openCP(t)
	ca, err := pki.NewCA(time.Now())
	require.NoError(t, err)
	st.CA = ca
	var dials int
	st.Dial = func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, errors.New("usage export dialed")
	}
	ctx := context.Background()
	month := time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)
	require.NoError(t, st.Backend().CreateNode(ctx, store.Node{
		ID: "n1", Hostname: "n1", Status: store.StatusOnline,
		CertNotAfter: month.Add(365 * 24 * time.Hour),
		CreatedAt:    month,
	}))
	require.NoError(t, st.Backend().CreateDeployment(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "app", PackageID: "pkg", Runtime: "systemd",
		Targets:   `{"nodes":["n1"]}`,
		Values:    `{}`,
		Bind:      `{}`,
		Rollout:   `{"batch":1,"max_failures":0}`,
		CreatedAt: month,
		UpdatedAt: month,
	}))

	out, err := ExportUsage(ctx, st, month)
	require.NoError(t, err)
	require.Equal(t, 0, dials)
	var doc struct {
		Month          string `json:"month"`
		ServerPeak     int    `json:"server_peak"`
		InstancePeak   int    `json:"instance_peak"`
		TenantPeak     int    `json:"tenant_peak"`
		ActiveUserPeak int    `json:"active_user_peak"`
	}
	require.NoError(t, json.Unmarshal(verifySiteSig(t, ca, out), &doc))
	require.Equal(t, "2026-11", doc.Month)
	require.Equal(t, 1, doc.ServerPeak)
	require.Equal(t, 1, doc.InstancePeak)
	require.Equal(t, 0, doc.TenantPeak)
	require.Equal(t, 0, doc.ActiveUserPeak)
}
