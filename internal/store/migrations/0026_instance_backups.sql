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

-- Instance backup schedules and the copies they keep (M4-P7).
-- Times are Unix milliseconds.

CREATE TABLE backup_schedules (
    id TEXT PRIMARY KEY,
    deployment TEXT NOT NULL,
    every_ms INTEGER NOT NULL,
    keep INTEGER NOT NULL,
    dest_kind TEXT NOT NULL,
    dest_path TEXT NOT NULL,
    dest_endpoint TEXT NOT NULL DEFAULT '',
    verify INTEGER NOT NULL DEFAULT 0,
    same_disk_ack INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE instance_backups (
    id TEXT PRIMARY KEY,
    schedule_id TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
