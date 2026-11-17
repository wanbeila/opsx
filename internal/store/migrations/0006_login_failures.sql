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

-- Consecutive login failure counters for the management UI lockout
-- (5 failures within 15 minutes lock the username for 15 minutes).
-- One row per username; rows are deleted on successful login or when
-- the failure streak expires. Times are stored as Unix milliseconds.

CREATE TABLE login_failures (
    username TEXT PRIMARY KEY,
    failure_count INTEGER NOT NULL DEFAULT 0,
    last_failure_at INTEGER NOT NULL  -- Unix milliseconds
);