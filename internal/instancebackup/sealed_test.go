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

package instancebackup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/streamingaead"

	"github.com/suaniao-tech/opsx/internal/apparchive"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/mysqlarchive"
)

func sealedFixture(t *testing.T, kind string) (Backup, []byte) {
	t.Helper()
	b := Backup{ID: "copy", Kind: kind, DeploymentID: "dep", NodeID: "node", PackageID: "pkg", Database: "app", SourceIdentity: "source"}
	// Synthetic data that crosses a segment even after compression.
	data := make([]byte, 1200<<10)
	_, err := rand.New(rand.NewSource(11)).Read(data)
	require.NoError(t, err)
	var buf bytes.Buffer
	switch kind {
	case KindPostgresCustom:
		buf.WriteString(testDump)
		buf.Write(data)
	case KindRedisRDB:
		b.Database = RedisDatabase
		buf.WriteString(testRDB[:9])
		buf.Write(data)
		buf.WriteString(testRDB[9:])
	case KindMySQLSQL:
		m := mysqlarchive.Manifest{Database: "app", Charset: "utf8mb4", Collation: "utf8mb4_bin", Tables: []string{"items"}}
		require.NoError(t, mysqlarchive.Write(m, &buf, func(w io.Writer) error {
			_, err := fmt.Fprint(w, "-- MySQL dump 10.13\nCREATE TABLE `items` (\n `id` int\n) ENGINE=InnoDB;\n-- Dumping data for table `items`\nINSERT INTO `items` VALUES ('", base64.StdEncoding.EncodeToString(data), "');\n-- Dump completed\n")
			return err
		}))
	case KindAppTar:
		b.Database = apparchive.ScopeBind
		tw := tar.NewWriter(&buf)
		for _, entry := range []struct {
			name string
			body []byte
			kind byte
		}{
			{"opsx.scope", []byte(b.Database), tar.TypeReg}, {"config/default.conf", []byte("fixture"), tar.TypeReg},
			{"html/", nil, tar.TypeDir}, {"html/data", data, tar.TypeReg},
		} {
			require.NoError(t, tw.WriteHeader(&tar.Header{Name: entry.name, Size: int64(len(entry.body)), Typeflag: entry.kind, Mode: 0755, Format: tar.FormatUSTAR}))
			_, err := tw.Write(entry.body)
			require.NoError(t, err)
		}
		require.NoError(t, tw.Close())
		buf.Write(make([]byte, (10240-buf.Len()%10240)%10240))
	}
	return b, buf.Bytes()
}

func sealFixtureFile(t *testing.T, svc *Service, b Backup, body []byte) (Backup, *os.File) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "archive")
	require.NoError(t, err)
	t.Cleanup(func() { f.Close() })
	result, err := svc.writeSealed(t.Context(), b, f, func(w io.Writer) error {
		_, err := w.Write(body)
		return err
	})
	require.NoError(t, err)
	return result, f
}

func TestSealedRoundTrip(t *testing.T) {
	base, _ := postgresService(t)
	ctx := t.Context()
	for _, kind := range []string{KindPostgresCustom, KindRedisRDB, KindMySQLSQL, KindAppTar} {
		t.Run(kind, func(t *testing.T) {
			svc := New(base.st, Options{MasterKey: &seal.Key{1}, ArchiveKind: func(string) (string, error) { return kind, nil },
				CheckDump: func(_ context.Context, src Source, in io.Reader) error { return CheckMySQLDumpFor(in, src.Database) }})
			meta, body := sealedFixture(t, kind)
			b, f := sealFixtureFile(t, svc, meta, body)
			raw, err := os.ReadFile(f.Name())
			require.NoError(t, err)
			require.Equal(t, StorageSealedV1, b.StorageFormat)
			require.Greater(t, len(raw), 1<<20)
			require.False(t, bytes.Contains(raw, body[len(body)/2:len(body)/2+64]))
			require.Equal(t, int64(len(raw)), b.StoredBytes)
			require.Equal(t, fmt.Sprintf("%x", sha256.Sum256(raw)), b.StoredSHA256)
			require.Equal(t, int64(len(body)), b.SizeBytes)
			require.Equal(t, fmt.Sprintf("%x", sha256.Sum256(body)), b.SHA256)
			require.NoError(t, svc.consumeArchive(ctx, f, b, svc.localChecker(ctx, b)))
			// A second pass starts at zero and leaves the file offset untouched.
			var restored bytes.Buffer
			require.NoError(t, svc.consumeArchive(ctx, f, b, func(r io.Reader) error {
				_, err := io.Copy(&restored, r)
				return err
			}))
			require.True(t, bytes.Equal(body, restored.Bytes()))
			offset, err := f.Seek(0, io.SeekCurrent)
			require.NoError(t, err)
			require.Equal(t, b.StoredBytes, offset)
			other, _ := sealFixtureFile(t, svc, meta, body)
			require.NotEqual(t, b.StoredSHA256, other.StoredSHA256)
			require.NotEqual(t, b.wrappedKeyset, other.wrappedKeyset)
			other.StoredSHA256 = b.StoredSHA256
			require.Error(t, svc.consumeArchive(ctx, f, other, svc.localChecker(ctx, other)))
			require.Error(t, svc.consumeArchive(ctx, f, b, func(r io.Reader) error { _, err := io.CopyN(io.Discard, r, b.SizeBytes-1); return err }))
			for _, key := range []*seal.Key{nil, {2}} {
				require.Error(t, New(base.st, Options{MasterKey: key}).consumeArchive(ctx, f, b, svc.localChecker(ctx, b)))
			}
			_, err = f.Write([]byte("extra"))
			require.NoError(t, err)
			require.Error(t, svc.consumeArchive(ctx, f, b, svc.localChecker(ctx, b)))
			require.NoError(t, f.Truncate(b.StoredBytes-1))
			require.Error(t, svc.consumeArchive(ctx, f, b, svc.localChecker(ctx, b)))
		})
	}
}

func TestArchiveConsumption(t *testing.T) {
	svc, _ := postgresService(t)
	svc.masterKey = &seal.Key{1}
	meta := Backup{Kind: KindPostgresCustom, ID: "copy", Database: "app"}
	b, f := sealFixtureFile(t, svc, meta, []byte(testDump))
	for name, change := range map[string]func(*Backup){
		"copy":         func(b *Backup) { b.ID = "other" },
		"source":       func(b *Backup) { b.SourceIdentity = "other" },
		"native hash":  func(b *Backup) { b.SHA256 = b.StoredSHA256 },
		"stored hash":  func(b *Backup) { b.StoredSHA256 = b.SHA256 },
		"native short": func(b *Backup) { b.SizeBytes++ },
		"native long":  func(b *Backup) { b.SizeBytes-- },
		"keyset":       func(b *Backup) { b.wrappedKeyset = "invalid" },
		"unknown":      func(b *Backup) { b.StorageFormat = "unknown" },
		"downgrade":    func(b *Backup) { b.StorageFormat = StoragePlainV0 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := b
			change(&bad)
			require.Error(t, svc.consumeArchive(t.Context(), f, bad, nil))
		})
	}
	for _, change := range []string{"append", "rewrite"} {
		t.Run(change+" during read", func(t *testing.T) {
			record, file := sealFixtureFile(t, svc, meta, []byte(testDump))
			epoch := time.Unix(1, 0)
			require.NoError(t, os.Chtimes(file.Name(), epoch, epoch))
			err := svc.consumeArchive(t.Context(), file, record, func(r io.Reader) error {
				_, err := io.CopyN(io.Discard, r, 12)
				require.NoError(t, err)
				offset := record.StoredBytes
				if change == "rewrite" {
					offset -= 5
				}
				_, err = file.WriteAt([]byte("extra"), offset)
				require.NoError(t, err)
				_, err = io.Copy(io.Discard, r)
				return err
			})
			require.Error(t, err)
		})
	}
	t.Run("invalid native stream", func(t *testing.T) {
		for _, bad := range []struct{ kind, body string }{
			{KindPostgresCustom, "not postgres"}, {KindPostgresCustom, testDump[:11]},
			{KindMySQLSQL, testDump}, {KindRedisRDB, testRDB + "extra"},
		} {
			record, file := sealFixtureFile(t, svc, Backup{Kind: bad.kind, Database: RedisDatabase}, []byte(bad.body))
			require.Error(t, svc.consumeArchive(t.Context(), file, record, func(r io.Reader) error {
				_, err := io.Copy(io.Discard, r)
				return err
			}))
		}
	})
	t.Run("cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		err := svc.consumeArchive(ctx, f, b, func(r io.Reader) error {
			cancel()
			_, err := io.Copy(io.Discard, r)
			return err
		})
		require.ErrorIs(t, err, context.Canceled)
		_, err = svc.writeSealed(ctx, meta, io.Discard, func(io.Writer) error { t.Fatal("dump after cancellation"); return nil })
		require.ErrorIs(t, err, context.Canceled)
	})
	t.Run("cancel during write", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result, err := svc.writeSealed(ctx, meta, io.Discard, func(w io.Writer) error {
			_, err := io.WriteString(w, testDump)
			require.NoError(t, err)
			cancel()
			_, err = io.WriteString(w, "ignored")
			require.ErrorIs(t, err, context.Canceled)
			return nil
		})
		require.ErrorIs(t, err, context.Canceled)
		require.Zero(t, result)
	})
	t.Run("close", func(t *testing.T) {
		dst := &fullArchive{}
		_, err := svc.writeSealed(t.Context(), meta, dst, func(w io.Writer) error {
			_, err := io.WriteString(w, testDump)
			require.NoError(t, err)
			dst.full = true
			return nil
		})
		require.ErrorIs(t, err, syscall.ENOSPC)
	})
	t.Run("missing master", func(t *testing.T) {
		var dst bytes.Buffer
		_, err := (&Service{}).writeSealed(t.Context(), meta, &dst, func(w io.Writer) error { _, err := io.WriteString(w, testDump); return err })
		require.Error(t, err)
		require.Zero(t, dst.Len())
	})
	t.Run("gzip limit", func(t *testing.T) {
		m := Backup{Kind: KindMySQLSQL, ID: "copy"}
		body := append([]byte("--"), make([]byte, 2<<20)...)
		small, file := sealFixtureFile(t, svc, m, body)
		small.SizeBytes = 10
		small.SHA256 = fmt.Sprintf("%x", sha256.Sum256(body[:10]))
		var received int64
		err := svc.consumeArchive(t.Context(), file, small, func(r io.Reader) error {
			var err error
			received, err = io.Copy(io.Discard, r)
			return err
		})
		require.Error(t, err)
		require.LessOrEqual(t, received, small.SizeBytes)
	})
	t.Run("legacy", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "old.dump")
		require.NoError(t, os.WriteFile(path, []byte(testDump), 0600))
		old, err := os.Open(path)
		require.NoError(t, err)
		defer old.Close()
		meta.StorageFormat = StoragePlainV0
		meta.SizeBytes, meta.SHA256 = b.SizeBytes, b.SHA256
		require.NoError(t, (&Service{}).consumeArchive(t.Context(), old, meta, nil))
	})
}

type fullArchive struct{ full bool }

func (w *fullArchive) Write(p []byte) (int, error) {
	if w.full {
		return 0, syscall.ENOSPC
	}
	return len(p), nil
}

// Check the wire format against literal AAD independently of archiveAAD.
// An empty second member changes neither the native digest nor the length.
func TestArchiveConsumptionGzip(t *testing.T) {
	svc := &Service{masterKey: &seal.Key{1}}
	meta := Backup{ID: "copy", Kind: KindMySQLSQL, DeploymentID: "dep", NodeID: "node", PackageID: "pkg", Database: "app", SourceIdentity: "source"}
	b, f := sealFixtureFile(t, svc, meta, []byte("-- SQL"))
	const fields = `["sealed_v1","copy","mysql_sql","dep","node","pkg","app","source"]`
	wrapped, err := base64.StdEncoding.DecodeString(b.wrappedKeyset)
	require.NoError(t, err)
	handle, err := keyset.ReadWithAssociatedData(keyset.NewBinaryReader(bytes.NewReader(wrapped)), keysetAEAD{svc.masterKey}, []byte("opsx/key/v1\x00"+fields))
	require.NoError(t, err)
	stream, err := streamingaead.New(handle)
	require.NoError(t, err)
	aad := []byte("opsx/body/v1\x00" + fields)
	body, err := stream.NewDecryptingReader(io.NewSectionReader(f, 0, b.StoredBytes), aad)
	require.NoError(t, err)
	first, err := io.ReadAll(body)
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(first, []byte{0x1f, 0x8b}))
	var dst bytes.Buffer
	out, err := stream.NewEncryptingWriter(&dst, aad)
	require.NoError(t, err)
	_, err = out.Write(first)
	require.NoError(t, err)
	require.NoError(t, gzip.NewWriter(out).Close())
	require.NoError(t, out.Close())
	require.NoError(t, os.WriteFile(f.Name(), dst.Bytes(), 0600))
	b.StoredSHA256 = fmt.Sprintf("%x", sha256.Sum256(dst.Bytes()))
	b.StoredBytes = int64(dst.Len())
	require.Error(t, svc.consumeArchive(t.Context(), f, b, func(r io.Reader) error {
		_, err := io.Copy(io.Discard, r)
		return err
	}))
}
