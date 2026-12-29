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

-- A deployment name can be reused. Leave legacy source identities unknown.
ALTER TABLE backup_schedules ADD COLUMN deployment_id TEXT NOT NULL DEFAULT '';
ALTER TABLE backup_schedules ADD COLUMN node_id TEXT NOT NULL DEFAULT '';
ALTER TABLE backup_schedules ADD COLUMN package_id TEXT NOT NULL DEFAULT '';
ALTER TABLE backup_schedules ADD COLUMN database_name TEXT NOT NULL DEFAULT '';

-- Capture the source separately so schedule changes cannot retarget a copy.
ALTER TABLE instance_backups ADD COLUMN kind TEXT NOT NULL DEFAULT 'metadata'
    CHECK (kind IN ('metadata', 'postgres_custom'));
ALTER TABLE instance_backups ADD COLUMN deployment_id TEXT NOT NULL DEFAULT '';
ALTER TABLE instance_backups ADD COLUMN node_id TEXT NOT NULL DEFAULT '';
ALTER TABLE instance_backups ADD COLUMN package_id TEXT NOT NULL DEFAULT '';
ALTER TABLE instance_backups ADD COLUMN database_name TEXT NOT NULL DEFAULT '';
ALTER TABLE instance_backups ADD COLUMN dest_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE instance_backups ADD COLUMN size_bytes BIGINT NOT NULL DEFAULT 0;
