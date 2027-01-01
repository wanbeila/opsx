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

-- Per-channel alert delivery receipts (M3). One row per event and channel.
-- Times are Unix milliseconds. last_error is redacted and never stores
-- channel secrets or destination URLs.

CREATE TABLE alert_deliveries (
    event_id TEXT NOT NULL,
    channel_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    starts_at INTEGER NOT NULL,
    kind TEXT NOT NULL,
    round INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at INTEGER NOT NULL DEFAULT 0,
    succeeded_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (event_id, channel_id)
);

CREATE INDEX alert_deliveries_due ON alert_deliveries (succeeded_at, next_at, attempts);
CREATE INDEX alert_deliveries_fp ON alert_deliveries (fingerprint, kind, starts_at);
