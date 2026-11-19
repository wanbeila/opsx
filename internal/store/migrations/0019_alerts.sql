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

-- Alert rules and firing state (M3-P5). Times are Unix milliseconds.
-- state is firing, resolved, or suppressed. builtin rules are seeded
-- and not overwritten on later startups.

CREATE TABLE alert_rules (
    id TEXT NOT NULL PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    expr TEXT NOT NULL DEFAULT '',
    threshold TEXT NOT NULL DEFAULT '',
    for_seconds INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL,
    builtin INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE alerts (
    id TEXT NOT NULL PRIMARY KEY,
    rule_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL,
    labels TEXT NOT NULL DEFAULT '{}',
    annotations TEXT NOT NULL DEFAULT '{}',
    starts_at INTEGER NOT NULL,
    ends_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE alert_cursors (
    rule_id TEXT NOT NULL PRIMARY KEY,
    cursor INTEGER NOT NULL
);
