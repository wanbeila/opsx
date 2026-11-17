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

-- Admin users for the management UI.
-- Times are stored as Unix milliseconds.

CREATE TABLE users (
    username TEXT PRIMARY KEY,
    password_hash BLOB NOT NULL,  -- Argon2id hash including salt and parameters
    role TEXT NOT NULL DEFAULT 'admin',
    created_at INTEGER NOT NULL,  -- Unix milliseconds
    last_login_at INTEGER         -- Unix milliseconds, NULL until first login
);
