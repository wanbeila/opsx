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

-- Notification channels, silences, and maintenance windows (M3-P5).
-- Times are Unix milliseconds. Channel config is JSON; secrets stay in
-- that column and are masked by the API.

CREATE TABLE alert_channels (
    id TEXT NOT NULL PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    config TEXT NOT NULL DEFAULT '{}',
    match_labels TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE alert_silences (
    id TEXT NOT NULL PRIMARY KEY,
    matchers TEXT NOT NULL DEFAULT '{}',
    comment TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    starts_at INTEGER NOT NULL,
    ends_at INTEGER NOT NULL
);

CREATE TABLE maintenance (
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    until_ms INTEGER NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (target_type, target_id)
);

ALTER TABLE alerts ADD COLUMN notified_at INTEGER NOT NULL DEFAULT 0;
