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

package gateway

import (
	"context"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return st
}

// routeManifest builds a GatewayRoute manifest through the real parser so
// registration tests exercise the same shape the API layer delivers.
func routeManifest(t *testing.T, name, host, path string, port int) *pkgformat.GatewayRouteManifest {
	t.Helper()
	y := "apiVersion: opsx.suaniao.tech/v1alpha1\nkind: GatewayRoute\nmetadata: { name: " + name + " }\n"
	if host != "" {
		y += "host: " + host + "\n"
	}
	y += "path: " + path + "\nport: " + strconv.Itoa(port) + "\n"
	m, err := pkgformat.ParseGatewayRoute([]byte(y))
	require.NoError(t, err)
	return m
}

func registerRoute(t *testing.T, s *Service, name, host, path string, port int) {
	t.Helper()
	require.NoError(t, s.Register(context.Background(), routeManifest(t, name, host, path, port)))
}

func TestRegisterRouteConflictRejects(t *testing.T) {
	s := NewService(openStore(t))
	ctx := context.Background()
	registerRoute(t, s, "system-api", "", "/system-api/", 8080)

	// Same path after trailing-slash normalization on the same (default)
	// host: registration is rejected and nothing is persisted.
	err := s.Register(ctx, routeManifest(t, "legacy-api", "", "/system-api", 9090))
	require.Error(t, err)
	require.Contains(t, err.Error(), "system-api")
	require.Contains(t, err.Error(), "legacy-api")

	list, err := s.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "system-api", list[0].Name)
}

func TestRegisterNestedAllowed(t *testing.T) {
	s := NewService(openStore(t))
	ctx := context.Background()
	registerRoute(t, s, "system", "", "/system/", 8080)

	// Prefix nesting only warns: registration succeeds and the overlap is
	// reported by Conflicts for the API layer to surface.
	require.NoError(t, s.Register(ctx, routeManifest(t, "system-sub", "", "/system/api/", 8081)))

	list, err := s.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)

	conflicts, err := s.Conflicts(ctx, nil)
	require.NoError(t, err)
	require.Len(t, conflicts, 1)
	require.True(t, conflicts[0].Nested)
	require.Equal(t, "system", conflicts[0].A)
	require.Equal(t, "system-sub", conflicts[0].B)
}

func TestRegisterDistinctHostsOK(t *testing.T) {
	s := NewService(openStore(t))
	ctx := context.Background()
	registerRoute(t, s, "default-api", "", "/api/", 8080)
	require.NoError(t, s.Register(ctx, routeManifest(t, "reports-api", "reports.example.com", "/api/", 9000)))

	conflicts, err := s.Conflicts(ctx, nil)
	require.NoError(t, err)
	require.Empty(t, conflicts)
}

func TestRegisterDuplicateName(t *testing.T) {
	s := NewService(openStore(t))
	ctx := context.Background()
	registerRoute(t, s, "dup", "", "/a/", 8080)

	// A reused name reports the store's existence error even when the path
	// differs (no self-conflict confusion).
	err := s.Register(ctx, routeManifest(t, "dup", "", "/b/", 8081))
	require.ErrorIs(t, err, store.ErrGatewayRouteExists)
}

func TestRegisterValidation(t *testing.T) {
	s := NewService(openStore(t))
	ctx := context.Background()

	require.Error(t, s.Register(ctx, nil))

	badPort := routeManifest(t, "bad-port", "", "/x/", 8080)
	badPort.Port = 0
	require.Error(t, s.Register(ctx, badPort))

	noName := routeManifest(t, "no-name", "", "/x/", 8080)
	noName.Metadata.Name = ""
	require.Error(t, s.Register(ctx, noName))

	noPath := routeManifest(t, "no-path", "", "/x/", 8080)
	noPath.Path = ""
	require.Error(t, s.Register(ctx, noPath))

	list, err := s.List(ctx)
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestGatewayEntries(t *testing.T) {
	s := NewService(openStore(t))
	ctx := context.Background()
	registerRoute(t, s, "local-tool", "", "/tool/", 8080)
	registerRoute(t, s, "reports", "reports.example.com", "/legacy/", 9000)

	entries, err := s.Entries(ctx)
	require.NoError(t, err)
	require.Equal(t, []pkgformat.RouteEntry{
		{Host: "", Path: "/tool/", Source: "local-tool"},
		{Host: "reports.example.com", Path: "/legacy/", Source: "reports"},
	}, entries)
}

func TestDeleteRoute(t *testing.T) {
	s := NewService(openStore(t))
	ctx := context.Background()
	registerRoute(t, s, "tool", "", "/tool/", 8080)

	require.NoError(t, s.Delete(ctx, "tool"))
	list, err := s.List(ctx)
	require.NoError(t, err)
	require.Empty(t, list)
	require.ErrorIs(t, s.Delete(ctx, "tool"), store.ErrNotFound)
}

func TestConflictsWithExtra(t *testing.T) {
	s := NewService(openStore(t))
	ctx := context.Background()
	registerRoute(t, s, "reg", "", "/a/", 8080)

	// Extra entries participate in the same check as registered routes.
	conflicts, err := s.Conflicts(ctx, []pkgformat.RouteEntry{{Path: "/a/", Source: "extra"}})
	require.NoError(t, err)
	require.Equal(t, []pkgformat.RouteConflict{{A: "extra", B: "reg", Nested: false}}, conflicts)

	// A different host does not conflict; no extras means no conflicts.
	conflicts, err = s.Conflicts(ctx, []pkgformat.RouteEntry{{Host: "other.example.com", Path: "/a/", Source: "extra"}})
	require.NoError(t, err)
	require.Empty(t, conflicts)
	conflicts, err = s.Conflicts(ctx, nil)
	require.NoError(t, err)
	require.Empty(t, conflicts)
}
