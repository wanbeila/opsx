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

-- Package jobs declared in package.yaml (M4-P12).
-- next_run is the planned Unix millisecond of the next dispatch.
-- A failed trigger advances next_run by every_ms from that planned
-- time. Cron expressions are not stored.

CREATE TABLE package_jobs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    every_ms INTEGER NOT NULL,
    builtin TEXT NOT NULL,
    next_run INTEGER NOT NULL
);
