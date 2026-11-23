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
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

// ExportUsage writes a site-CA-signed usage report for month. It takes no
// network address and does not dial. Server and instance peaks come from
// the control plane. Tenant and active-user peaks come from
// ReportBusinessUsage; both are 0 when that month was never reported.
func ExportUsage(ctx context.Context, st Store, month time.Time) ([]byte, error) {
	ca, err := st.SiteCA()
	if err != nil {
		return nil, err
	}
	db, err := backend(st)
	if err != nil {
		return nil, err
	}
	key := month.Format("2006-01")
	var servers, instances int
	if err := db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM nodes`).Scan(&servers); err != nil {
		return nil, err
	}
	if err := db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM deployments`).Scan(&instances); err != nil {
		return nil, err
	}
	serverPeak, instancePeak, err := bumpPeaks(ctx, db, key, servers, instances)
	if err != nil {
		return nil, err
	}
	tenantPeak, userPeak, err := businessPeaks(ctx, db, key)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(struct {
		Month          string `json:"month"`
		ServerPeak     int    `json:"server_peak"`
		InstancePeak   int    `json:"instance_peak"`
		TenantPeak     int    `json:"tenant_peak"`
		ActiveUserPeak int    `json:"active_user_peak"`
	}{
		Month:          key,
		ServerPeak:     serverPeak,
		InstancePeak:   instancePeak,
		TenantPeak:     tenantPeak,
		ActiveUserPeak: userPeak,
	})
	if err != nil {
		return nil, err
	}
	return seal(ca, body)
}

// ReportBusinessUsage records the month's tenant and active-user peaks
// reported by a business service. Later reports keep the higher value.
// ExportUsage reads these numbers and does not contact the network.
func ReportBusinessUsage(ctx context.Context, st Store, month time.Time, tenants, activeUsers int) error {
	if tenants < 0 {
		tenants = 0
	}
	if activeUsers < 0 {
		activeUsers = 0
	}
	db, err := backend(st)
	if err != nil {
		return err
	}
	key := month.Format("2006-01")
	prevTenants, prevUsers, err := businessPeaks(ctx, db, key)
	if err != nil {
		return err
	}
	if tenants < prevTenants {
		tenants = prevTenants
	}
	if activeUsers < prevUsers {
		activeUsers = prevUsers
	}
	_, err = db.DB().ExecContext(ctx,
		`INSERT INTO license_business_usage (month, tenant_peak, active_user_peak) VALUES (?, ?, ?)
		 ON CONFLICT(month) DO UPDATE SET
		   tenant_peak = excluded.tenant_peak,
		   active_user_peak = excluded.active_user_peak`,
		key, tenants, activeUsers)
	return err
}

func bumpPeaks(ctx context.Context, db *store.Store, month string, servers, instances int) (int, int, error) {
	serverPeak, instancePeak := 0, 0
	err := db.DB().QueryRowContext(ctx,
		`SELECT server_peak, instance_peak FROM license_usage_peaks WHERE month = ?`, month).
		Scan(&serverPeak, &instancePeak)
	if errors.Is(err, sql.ErrNoRows) {
		serverPeak, instancePeak = 0, 0
	} else if err != nil {
		return 0, 0, err
	}
	if servers > serverPeak {
		serverPeak = servers
	}
	if instances > instancePeak {
		instancePeak = instances
	}
	_, err = db.DB().ExecContext(ctx,
		`INSERT INTO license_usage_peaks (month, server_peak, instance_peak) VALUES (?, ?, ?)
		 ON CONFLICT(month) DO UPDATE SET
		   server_peak = excluded.server_peak,
		   instance_peak = excluded.instance_peak`,
		month, serverPeak, instancePeak)
	if err != nil {
		return 0, 0, err
	}
	return serverPeak, instancePeak, nil
}

func businessPeaks(ctx context.Context, db *store.Store, month string) (int, int, error) {
	var tenants, users int
	err := db.DB().QueryRowContext(ctx,
		`SELECT tenant_peak, active_user_peak FROM license_business_usage WHERE month = ?`, month).
		Scan(&tenants, &users)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	return tenants, users, nil
}
