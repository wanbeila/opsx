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

-- Control-plane signing keys. pubkey is the raw ed25519 public key;
-- privkey_sealed is the MasterKey-sealed private key. Times are Unix
-- milliseconds. key_id is unique so a second put of the same id conflicts.

CREATE TABLE signing_keys (
    key_id TEXT NOT NULL PRIMARY KEY,
    name TEXT NOT NULL,
    pubkey BLOB NOT NULL,
    privkey_sealed BLOB NOT NULL,
    created_at INTEGER NOT NULL
);
