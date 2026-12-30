package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/wire"
)

func TestMaintenanceReadOnly(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")
	t.Setenv("OPSX_META_DSN", "")
	dir := t.TempDir()
	key := filepath.Join(dir, "custom.key")
	db := filepath.Join(dir, "opsx.db")
	ctx := context.Background()
	latest, err := store.LatestSchemaVersion()
	require.NoError(t, err)
	probe := func() (inspection, error) {
		r := inspection{Version: "0.5.0", TargetSchema: latest}
		err := r.inspect(ctx, dir, key)
		return r, err
	}
	_, err = probe()
	require.Error(t, err)
	_, err = os.Stat(db)
	require.ErrorIs(t, err, os.ErrNotExist)

	srv, err := server.New(ctx, server.Options{DataDir: dir, MasterKeyFile: key, Advertise: []string{"127.0.0.1:8443"}})
	require.NoError(t, err)
	require.NoError(t, srv.Close())
	st, err := store.Open(ctx, db, "")
	require.NoError(t, err)
	defer st.Close()
	_, err = st.DB().Exec(`INSERT INTO nodes(id,access_mode,cert_serial,agent_version,status) VALUES
    ('1','agent','1','abc','offline'),('2','ssh','2','9.0.0','online'),
    ('3','agent','','9.0.0','offline'),('4','agent','4','0.2.0','stopped')`)
	require.NoError(t, err)
	initial, err := probe()
	require.NoError(t, err)
	require.NoError(t, initial.rehearse(ctx, dir, key, t.TempDir()))
	initial.CA = "another-site"
	require.ErrorContains(t, initial.rehearse(ctx, dir, key, t.TempDir()), "站点")
	_, err = st.DB().Exec("DELETE FROM schema_version WHERE version = ?", latest)
	require.NoError(t, err)
	r, err := probe()
	require.NoError(t, err)
	require.Less(t, r.Schema, latest)
	require.Len(t, r.Agents, 2)
	require.Equal(t, wire.Unknown, r.Agents[0].Compatibility)
	require.Equal(t, wire.Incompatible, r.Agents[1].Compatibility)
	var current int
	require.NoError(t, st.DB().QueryRow("SELECT MAX(version) FROM schema_version").Scan(&current))
	require.Equal(t, r.Schema, current)
	_, err = st.DB().Exec("INSERT INTO tasks(id,node_id,status,created_at,updated_at) VALUES ('t','4','running',0,0)")
	require.NoError(t, err)
	_, err = probe()
	require.ErrorContains(t, err, "未完成")
	_, err = st.DB().Exec("INSERT INTO schema_version VALUES (?)", latest+1)
	require.NoError(t, err)
	_, err = probe()
	require.ErrorContains(t, err, "降级")
}
