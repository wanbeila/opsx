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

-- TOTP secrets, the one-time login challenge, and whether a session is
-- only allowed to finish enrollment (M4-P3).

ALTER TABLE users ADD COLUMN totp_pending BLOB NOT NULL DEFAULT X'';
ALTER TABLE users ADD COLUMN totp_secret BLOB NOT NULL DEFAULT X'';
ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;

ALTER TABLE sessions ADD COLUMN purpose TEXT NOT NULL DEFAULT 'full';

CREATE TABLE login_challenges (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
);
