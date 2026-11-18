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

-- External services (M3-P2, spec 03 section 9.3, decision D-26). Services
-- the platform can bind and health-check but never installs, upgrades or
-- backs up. outputs holds the output map as JSON with secretRef references
-- preserved ({"password":{"secretRef":"customer-pg-password"}}); plaintext
-- secret values never reach this table — they are sealed in the secrets
-- table under dep:ext:<name>:<output>. health holds the probe configuration
-- as JSON. Times are stored as Unix milliseconds.

CREATE TABLE external_services (
    name TEXT PRIMARY KEY,
    provides TEXT NOT NULL,             -- capability name, e.g. postgres/mysql
    version TEXT NOT NULL,              -- service version, may be empty
    outputs TEXT NOT NULL,              -- JSON outputs, secretRef kept, no plaintext
    health TEXT NOT NULL,               -- JSON health probe configuration
    created_at INTEGER NOT NULL,        -- Unix milliseconds
    updated_at INTEGER NOT NULL
);
