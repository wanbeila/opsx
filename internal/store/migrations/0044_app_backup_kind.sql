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

-- SQLite cannot widen the kind CHECK in place. The migration runner wraps
-- the replacement and schema version update in the same transaction.
CREATE TABLE instance_backups_new (
    id TEXT PRIMARY KEY,
    schedule_id TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'metadata' CHECK (kind IN ('metadata', 'postgres_custom', 'mysql_sql', 'redis_rdb', 'app_tar')),
    deployment_id TEXT NOT NULL DEFAULT '',
    node_id TEXT NOT NULL DEFAULT '',
    package_id TEXT NOT NULL DEFAULT '',
    database_name TEXT NOT NULL DEFAULT '',
    dest_kind TEXT NOT NULL DEFAULT '',
    size_bytes BIGINT NOT NULL DEFAULT 0,
    source_identity TEXT NOT NULL DEFAULT ''
);

INSERT INTO instance_backups_new (
    id, schedule_id, path, sha256, created_at, kind, deployment_id, node_id,
    package_id, database_name, dest_kind, size_bytes, source_identity
)
SELECT id, schedule_id, path, sha256, created_at, kind, deployment_id, node_id,
       package_id, database_name, dest_kind, size_bytes, source_identity
FROM instance_backups;

DROP TABLE instance_backups;
ALTER TABLE instance_backups_new RENAME TO instance_backups;
