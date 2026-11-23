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

-- External identity (M4-P15). Email matches an OIDC email claim to a
-- local user. OIDC state is single-use. An empty email is not an identity.

ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT '';

CREATE UNIQUE INDEX idx_users_email ON users(email) WHERE email <> '';

CREATE TABLE oidc_states (
    state TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
