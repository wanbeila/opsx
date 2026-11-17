-- Copyright 2026 The opsx Authors
--
-- Licensed under the Apache License, Version 2.0 (the "License");
-- you may not use this file except in compliance with the License.
-- You may obtain a copy of the License at
--
--     https://www.apache.org/licenses/LICENSE-2.0
--
-- Unless required by applicable law or agreed to in writing, software
-- distributed under the License is distributed on an "AS IS" BASIS,
-- WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
-- See the License for the specific language governing permissions and
-- limitations under the License.

-- Imported installation packages and the publisher keys trusted to sign
-- them. Package id is name-version-revision; manifest/lock keep the
-- original package.yaml/artifacts.lock bytes. trust is signed|unsigned;
-- signer_key_id is empty for unsigned packages. Times are Unix milliseconds.

CREATE TABLE packages (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    revision INTEGER NOT NULL,
    manifest BLOB NOT NULL,             -- original package.yaml
    lock BLOB NOT NULL,                 -- original artifacts.lock
    trust TEXT NOT NULL,                -- signed|unsigned
    signer_key_id TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL         -- Unix milliseconds
);

CREATE INDEX idx_packages_name ON packages(name);

CREATE TABLE trusted_keys (
    key_id TEXT PRIMARY KEY,            -- hex(sha256(pubkey)[:8])
    name TEXT NOT NULL,
    pubkey BLOB NOT NULL,               -- raw ed25519 public key (32 bytes)
    created_at INTEGER NOT NULL         -- Unix milliseconds
);
