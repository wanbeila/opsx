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
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"os"

	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/streamingaead"

	"github.com/suaniao-tech/opsx/internal/apparchive"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
)

// Only the per-archive keyset goes through the control-plane envelope.
type keysetAEAD struct{ key *seal.Key }

func (a keysetAEAD) Encrypt(plaintext, aad []byte) ([]byte, error) {
	return seal.Seal(*a.key, plaintext, aad)
}

func (a keysetAEAD) Decrypt(ciphertext, aad []byte) ([]byte, error) {
	return seal.Open(*a.key, ciphertext, aad)
}

func (b Backup) archiveAAD(domain string) []byte {
	fields, _ := json.Marshal([]string{b.StorageFormat, b.ID, b.Kind, b.DeploymentID, b.NodeID, b.PackageID, b.Database, b.SourceIdentity})
	return append([]byte(domain+"\x00"), fields...)
}

func (b Backup) compressed() bool { return b.Kind == KindMySQLSQL || b.Kind == KindAppTar }

// Record the first write failure even when the producer ignores it.
type archiveWriter struct {
	ctx    context.Context
	dst    io.Writer
	digest hash.Hash
	size   int64
	err    error
}

func (w *archiveWriter) Write(p []byte) (int, error) {
	if w.err == nil {
		w.err = w.ctx.Err()
	}
	if w.err != nil {
		return 0, w.err
	}
	n, err := w.dst.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err == nil {
		w.digest.Write(p)
		w.size += int64(n)
	}
	w.err = err
	return n, err
}

func (s *Service) writeSealed(ctx context.Context, b Backup, dst io.Writer, dump func(io.Writer) error) (Backup, error) {
	if err := ctx.Err(); err != nil {
		return Backup{}, err
	}
	if s.masterKey == nil {
		return Backup{}, seal.ErrNoMasterKey
	}
	if !IsDataKind(b.Kind) {
		return Backup{}, errors.New("未知归档格式")
	}
	b.StorageFormat = StorageSealedV1
	handle, err := keyset.NewHandle(streamingaead.AES256GCMHKDF1MBKeyTemplate())
	if err != nil {
		return Backup{}, err
	}
	var wrapped bytes.Buffer
	if err := handle.WriteWithAssociatedData(keyset.NewBinaryWriter(&wrapped), keysetAEAD{s.masterKey}, b.archiveAAD("opsx/key/v1")); err != nil {
		return Backup{}, err
	}
	b.wrappedKeyset = base64.StdEncoding.EncodeToString(wrapped.Bytes())
	stream, err := streamingaead.New(handle)
	if err != nil {
		return Backup{}, err
	}
	stored := &archiveWriter{ctx: ctx, dst: dst, digest: sha256.New()}
	ciphertext, err := stream.NewEncryptingWriter(stored, b.archiveAAD("opsx/body/v1"))
	if err != nil {
		return Backup{}, err
	}
	native := &archiveWriter{ctx: ctx, dst: ciphertext, digest: sha256.New()}
	var gz *gzip.Writer
	if b.compressed() {
		gz = gzip.NewWriter(ciphertext)
		native.dst = gz
	}
	if b.Kind == KindAppTar {
		native.dst = &apparchive.BoundedWriter{Out: native.dst, Remaining: apparchive.MaxArchiveBytes}
	}
	err = dump(native)
	var gzipErr error
	if gz != nil {
		gzipErr = gz.Close()
	}
	closeErr := ciphertext.Close()
	for _, failure := range []error{ctx.Err(), stored.err, native.err, gzipErr, closeErr, err} {
		if failure != nil {
			return Backup{}, failure
		}
	}
	if native.size == 0 {
		return Backup{}, errArchiveIntegrity
	}
	b.SizeBytes, b.SHA256 = native.size, hex.EncodeToString(native.digest.Sum(nil))
	b.StoredBytes, b.StoredSHA256 = stored.size, hex.EncodeToString(stored.digest.Sum(nil))
	return b, nil
}

func (s *Service) consumeArchive(ctx context.Context, f *os.File, b Backup, consume func(io.Reader) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	size, digest, err := b.storageStats()
	if err != nil {
		return err
	}
	before, err := f.Stat()
	if err != nil {
		return err
	}
	if size <= 0 || !before.Mode().IsRegular() || before.Size() != size {
		return errArchiveIntegrity
	}
	section := io.NewSectionReader(f, 0, size)
	if b.StorageFormat == StoragePlainV0 {
		err = consumeNative(ctx, section, b, consume)
	} else {
		h := sha256.New()
		err = s.consumeSealed(ctx, io.TeeReader(section, h), b, consume)
		if err == nil && hex.EncodeToString(h.Sum(nil)) != digest {
			return errArchiveIntegrity
		}
	}
	if err != nil {
		return err
	}
	n, err := section.Seek(0, io.SeekCurrent)
	if err != nil || n != size {
		return errArchiveIntegrity
	}
	// A section hides appends and an authenticated segment may have been
	// buffered before a concurrent rewrite. Recheck the open file itself.
	after, err := f.Stat()
	if err != nil || after.Size() != size || !before.ModTime().Equal(after.ModTime()) {
		return errArchiveIntegrity
	}
	return nil
}

func (s *Service) consumeSealed(ctx context.Context, in io.Reader, b Backup, consume func(io.Reader) error) error {
	if s.masterKey == nil {
		return seal.ErrNoMasterKey
	}
	wrapped, err := base64.StdEncoding.DecodeString(b.wrappedKeyset)
	if err != nil {
		return errArchiveIntegrity
	}
	handle, err := keyset.ReadWithAssociatedData(keyset.NewBinaryReader(bytes.NewReader(wrapped)), keysetAEAD{s.masterKey}, b.archiveAAD("opsx/key/v1"))
	if err != nil {
		return errArchiveIntegrity
	}
	stream, err := streamingaead.New(handle)
	if err != nil {
		return errArchiveIntegrity
	}
	body, err := stream.NewDecryptingReader(in, b.archiveAAD("opsx/body/v1"))
	if err != nil {
		return errArchiveIntegrity
	}
	if !b.compressed() {
		return consumeNative(ctx, body, b, consume)
	}

	// A ByteReader lets gzip stop exactly at the end of one member.
	compressed := bufio.NewReader(body)
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return errArchiveIntegrity
	}
	gz.Multistream(false)
	err = consumeNative(ctx, gz, b, consume)
	closeErr := gz.Close()
	if err != nil {
		return err
	}
	if _, err := compressed.ReadByte(); err != io.EOF || closeErr != nil {
		return errArchiveIntegrity
	}
	return nil
}
