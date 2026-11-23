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

-- Product license files and monthly usage peaks (M4-P16).
-- body is the original JSON bytes the vendor signature covered.
-- Times are Unix milliseconds. The control plane stores files and
-- reminds; it does not enforce agora limits.

CREATE TABLE licenses (
    license_id TEXT NOT NULL PRIMARY KEY,
    type TEXT NOT NULL,
    customer TEXT NOT NULL DEFAULT '',
    body BLOB NOT NULL,
    signature BLOB NOT NULL,
    not_before INTEGER NOT NULL,
    not_after INTEGER NOT NULL,
    grace_days INTEGER NOT NULL,
    imported_at INTEGER NOT NULL
);

CREATE TABLE license_usage_peaks (
    month TEXT NOT NULL PRIMARY KEY,
    server_peak INTEGER NOT NULL,
    instance_peak INTEGER NOT NULL
);

CREATE TABLE license_business_usage (
    month TEXT NOT NULL PRIMARY KEY,
    tenant_peak INTEGER NOT NULL,
    active_user_peak INTEGER NOT NULL
);
