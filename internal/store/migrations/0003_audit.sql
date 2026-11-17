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

-- Audit log with SHA-256 hash chaining for tamper evidence.
-- Times are stored as Unix milliseconds.

CREATE TABLE audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp INTEGER NOT NULL,  -- Unix milliseconds
    actor TEXT NOT NULL,         -- username or "system"
    source_ip TEXT,
    action TEXT NOT NULL,        -- e.g. "user.login", "node.delete", "token.create"
    target_type TEXT,            -- e.g. "node", "token", "user"
    target_id TEXT,
    params TEXT,                 -- JSON, secrets masked
    result TEXT NOT NULL,        -- "success", "failure", "denied"
    prev_hash BLOB,              -- SHA-256 of the previous record
    hash BLOB NOT NULL           -- SHA-256 of this record
);

CREATE INDEX idx_audit_timestamp ON audit_logs(timestamp);
