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

-- Dual-mode node access: agent (mTLS outbound) vs ssh (agentless SSH).
-- Credentials in ssh_secret_sealed hold MasterKey-sealed bytes when
-- ssh_credential_mode is 'stored'; ephemeral mode always stores empty bytes.

ALTER TABLE nodes ADD COLUMN access_mode TEXT NOT NULL DEFAULT 'agent';
ALTER TABLE nodes ADD COLUMN ssh_host TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN ssh_port INTEGER NOT NULL DEFAULT 22;
ALTER TABLE nodes ADD COLUMN ssh_user TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN ssh_auth_type TEXT NOT NULL DEFAULT 'key';
ALTER TABLE nodes ADD COLUMN ssh_credential_mode TEXT NOT NULL DEFAULT 'ephemeral';
ALTER TABLE nodes ADD COLUMN ssh_secret_sealed BLOB NOT NULL DEFAULT X'';
ALTER TABLE nodes ADD COLUMN ssh_host_key_fp TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN deploy_root TEXT NOT NULL DEFAULT '/opt/apps';
