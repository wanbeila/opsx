# Multi-Mode App Delivery & Agentless SSH Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Enable opsx to deliver Docker applications cleanly across three switchable control-plane execution modes — **(1) Agentless SSH Direct Deploy**, **(2) Push-Only / Offline Standalone Delivery Bundle (`install.sh`/`upgrade.sh`/`rollback.sh`)**, and **(3) Optional Persistent `opsx-agent` with Remote One-Click Uninstall** — all sharing one App Store, one node inventory, one task center, and one audit log.

**Architecture:** Keep the App Store, parameter rendering, preflight definitions, OCI registry matching, and task/audit recording unchanged as the single control-plane core, and decouple target-host execution into three drivers behind one dispatch layer: `AgentDriver` (existing gRPC `opsx-agent`), `SSHDriver` (zero-agent Docker Compose & preflight over `golang.org/x/crypto/ssh`), and `BundleDriver` (self-contained single-app `.tar.gz` generator supporting direct download or SSH/tar push without remote execution). Every node in `nodes` declares `access_mode` (`ssh` | `agent`) and can transition seamlessly (`ssh` ↔ `agent`) without duplicating `node_id` or losing history; control-plane settings govern allowed modes and defaults.

**Tech Stack:** Go 1.26 (`CGO_ENABLED=0`), SQLite (`modernc.org/sqlite`), `golang.org/x/crypto/ssh`, `internal/crypto/seal` (AES-256-GCM), `internal/storebundle.OCIPuller`, React 18 + Ant Design v5 + TypeScript (`web/`), embedded UI (`internal/ui/dist`).

**Spec:** Product discussion & benchmark research (Kamal, Coolify, Portainer, 1Panel v2, Replicated KOTS) captured in this plan; builds on `docs/specs/01-architecture.md`, `docs/specs/02-agent-protocol.md`, `docs/specs/03-package-format.md`, and `docs/specs/04-security-model.md`.

## Global Constraints

- Zero new Go dependencies (`go.mod` must not add `pkg/sftp` or any new module); file/bundle transfer over SSH uses `golang.org/x/crypto/ssh` session stdin (`cat`/`tar`) with SHA-256 verification.
- Zero protobuf regeneration (`agent.uninstall` is implemented as an existing `TaskSpec` step module, not a new gRPC RPC).
- `CGO_ENABLED=0` and `-buildvcs=false` for all Go binaries (`bin/opsx.exe`, `bin/opsx-linux-amd64`, `bin/opsx-agent-linux-amd64`).
- Secrets (SSH passwords, SSH private keys, SSH passphrases, registry passwords) must NEVER appear in API responses, audit log `params`, task logs, or on-disk plaintext on target hosts (`0700` ephemeral `DOCKER_CONFIG` removed via `trap` immediately after `docker compose pull`).
- Pre-RC API: extend `/api/v1/*` directly, no `/api/v2/*`; document every new route in `internal/api/openapi.go` and assert it in `internal/api/openapi_test.go`.
- Stay on `main`; use `git -c safe.directory=D:/hbt/opsx`; do not push (no remote).
- No AI-fluff UI copy (`一键`、`闭环`、`v0.2` etc.); follow the restrained `#2563eb` / `#18181b` engineering console theme.

## Review Focus

1. **SSH credential exposure & ephemeral-credential cleanup:** A node saved with `credential_mode = "ephemeral"` must never persist passwords/private keys to SQLite, and any request passing one-shot SSH credentials to `/packages/deploy` or `/packages/deliver` must write a handler-owned audit log that strips all secret fields (`password`, `private_key_pem`, `passphrase`).
2. **Agent self-uninstall ACK race:** When `agent.uninstall` runs on a live `opsx-agent`, stopping `opsx-agent.service` synchronously would kill the gRPC stream before `step_succeeded` reaches the control plane. The module must schedule detached cleanup (e.g., `systemd-run --on-active=2s /opt/opsx/bin/opsx-agent uninstall --purge`, with injectable runner for unit tests) and return `step_succeeded` immediately.
3. **`ssh` ↔ `agent` transition identity preservation:** Installing `opsx-agent` onto an existing `ssh` node, or uninstalling `opsx-agent` from an `agent` node that retains SSH config, must reuse the exact same `node.ID` (no duplicate node rows) and never touch business containers or `/opt/apps` data.
4. **Large offline image transfer idempotency & partial-file cleanup:** When `SSHDriver` or push-only `BundleDriver` uploads an offline `.tar` artifact over SSH, it must check the remote file's SHA-256 first to skip identical transfers, write to a sibling `.part` file, verify SHA-256, and atomically rename; failed transfers must remove the `.part` file.
5. **Control-plane delivery policy enforcement (backend + UI):** Disabling a mode in settings (e.g., `allowed_access_modes: "ssh"` or `allowed_delivery_modes: "push_bundle,export_bundle"`) must reject disallowed API calls with HTTP `403` on the server — not merely hide buttons in React.

---

## File Structure

### Phase 1: Node Access Modes, Remote Agent Uninstall & Delivery Policy Settings
- Create: `internal/store/migrations/0037_node_access_modes.sql` — adds `access_mode`, `ssh_host`, `ssh_port`, `ssh_user`, `ssh_auth_type`, `ssh_credential_mode`, `ssh_secret_sealed`, `ssh_host_key_fp`, `deploy_root` columns to `nodes`.
- Create: `internal/agent/task/uninstall.go` — `agent.uninstall` task module scheduling detached self-uninstall (`opsx-agent uninstall [--purge]`).
- Create: `internal/agent/task/uninstall_test.go` — verifies detached scheduling, `--purge` flag, and policy enforcement.
- Create: `internal/api/ssh_nodes.go` — CRUD + connectivity/Docker test + `POST /api/v1/nodes/{id}/install-agent` + `POST /api/v1/nodes/{id}/uninstall-agent` handlers.
- Create: `internal/api/ssh_nodes_test.go` — unit tests for SSH node CRUD, encrypted vs ephemeral secrets, audit redaction, mode transitions, and remote uninstall.
- Modify: `internal/store/nodes.go` — add `AccessMode` (`AccessModeAgent`, `AccessModeSSH`), `SSHConfig` struct, `UpdateNodeSSH`, `SetNodeAccessMode`.
- Modify: `internal/api/nodes.go` — expose `access_mode` & sanitized `ssh` metadata (`has_credential`, never raw secrets) on `nodeView`.
- Modify: `internal/api/settings.go` — add `default_delivery_mode`, `allowed_delivery_modes`, `allowed_access_modes` settings with validation and enforcement helpers.
- Modify: `internal/api/router.go`, `internal/api/middleware.go`, `internal/api/openapi.go`, `internal/api/openapi_test.go` — wire routes, handler-owned audit entries, and OpenAPI docs.
- Modify: `web/src/api/client.ts`, `web/src/pages/Nodes.tsx`, `web/src/pages/NodeDetail.tsx`, `web/src/pages/Settings.tsx`, `web/src/components/AppLayout.tsx` — SSH host modal, mode badge, remote uninstall & install-agent actions, delivery policy settings, sidebar adaptation when `agent` mode is disabled.

### Phase 2: Agentless SSH Docker Driver (`SSHDriver`)
- Create: `internal/sshdeploy/client.go` — SSH dialer with TOFU/pinned host-key check, sudo wrapper, SHA-256-verified file upload with remote-hash skip and `.part` atomic rename.
- Create: `internal/sshdeploy/preflight.go` — remote SSH probes (`docker_ready`, `disk_free`, `port_free`, `kernel`, `cgroup`, `conflicts`) returning `[]PreflightOutcome` matching agent probe output.
- Create: `internal/sshdeploy/compose.go` — agentless Docker Compose deploy/upgrade/rollback/status/logs executor + optional online Docker installation, writing temporary `0700` `DOCKER_CONFIG` cleaned via shell `trap`.
- Create: `internal/sshdeploy/driver_test.go` — in-process mock SSH server tests covering preflight, hash-skip upload, ephemeral `DOCKER_CONFIG` cleanup, deploy/upgrade/rollback, and status/logs.
- Modify: `internal/api/deploy.go`, `internal/api/deploy_test.go` — route `ssh` nodes in `/packages/deploy` and `/packages/deploy/preview` to `internal/sshdeploy`, recording live `TaskEventRecord` steps into the shared `tasks` table so `Tasks.tsx` works identically.
- Modify: `internal/api/deployments.go` — support live status/logs/upgrade/rollback for instances deployed on `ssh` nodes.
- Modify: `web/src/components/DeployPackageModal.tsx`, `web/src/pages/Instances.tsx` — allow selecting `ssh` nodes alongside `agent` nodes, support one-shot SSH credential prompt when a node uses `credential_mode = "ephemeral"`.

### Phase 3: Standalone Delivery Bundles & Push-Only Distribution (`BundleDriver`)
- Create: `internal/deliver/bundle.go` — renders self-contained single-app `.tar.gz` bundle (`docker-compose.yml`, rendered `shared/` files, optional offline OCI image `.tar` via `storebundle.OCIPuller`, `SHA256SUMS`, idempotent `install.sh`, `upgrade.sh`, `rollback.sh`, `status.sh`, `README.txt`).
- Create: `internal/deliver/push.go` — pushes rendered bundle directory to 1..N SSH hosts under `<deploy_root>/<instance>/` via `sshdeploy` WITHOUT executing any install command; verifies `SHA256SUMS` and returns exact operator run commands.
- Create: `internal/deliver/deliver_test.go` — verifies generated bundle contents, script syntax/idempotency markers, checksums, OCI offline image inclusion, and push-only non-execution guarantee.
- Create: `internal/api/deliver.go`, `internal/api/deliver_test.go` — `POST /api/v1/catalog/apps/{id}/delivery-bundle` (streaming `.tar.gz` download) and `POST /api/v1/packages/push-bundle` (push-only batch distribution to SSH hosts with audit log & policy check).
- Modify: `internal/api/router.go`, `internal/api/middleware.go`, `internal/api/openapi.go`, `internal/api/openapi_test.go`.
- Modify: `web/src/api/client.ts`, `web/src/components/DeployPackageModal.tsx`, `web/src/pages/Audit.tsx` — 3-way delivery mode segmented selector (`直接部署` / `仅推送部署包` / `导出离线交付包`) inside `DeployPackageModal`, respecting control-plane allowed modes and defaults.

---

## Phase 1: Node Access Modes, Remote Agent Uninstall & Control-Plane Delivery Policy

### Task 1: Schema Migration & Store Support for Dual-Mode Nodes (`ssh` / `agent`)

**Files:**
- Create: `internal/store/migrations/0037_node_access_modes.sql`
- Modify: `internal/store/nodes.go`
- Test: `internal/store/nodes_ssh_test.go`

**Interfaces:**
- Consumes: `internal/store.Store`, existing `nodes` table schema.
- Produces:
  - Constants in `internal/store`: `AccessModeAgent = "agent"`, `AccessModeSSH = "ssh"`, `SSHCredentialStored = "stored"`, `SSHCredentialEphemeral = "ephemeral"`.
  - Struct `store.NodeSSHConfig{Host string; Port int; User string; AuthType string; CredentialMode string; SecretSealed []byte; HostKeyFP string; DeployRoot string}`.
  - Fields on `store.Node`: `AccessMode string`, `SSH NodeSSHConfig`.
  - Methods on `*store.Store`: `UpdateNodeSSH(ctx context.Context, id string, cfg NodeSSHConfig) error`, `SetNodeAccessMode(ctx context.Context, id, mode string) error`.

- [ ] **Step 1: Write the failing test in `internal/store/nodes_ssh_test.go`**

```go
func TestNodeAccessModeAndSSHConfigPersistence(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	// 1. Existing agent-style node defaults to AccessModeAgent.
	require.NoError(t, st.CreateNode(ctx, Node{
		ID: "n-agent", Hostname: "agent-1", Role: pki.RoleAgent, Group: "prod", Status: StatusOnline, CreatedAt: time.Now(),
	}))
	gotAgent, err := st.GetNode(ctx, "n-agent")
	require.NoError(t, err)
	require.Equal(t, AccessModeAgent, gotAgent.AccessMode)

	// 2. SSH-only node round-trips Host/Port/User/CredentialMode/SecretSealed/DeployRoot.
	require.NoError(t, st.CreateNode(ctx, Node{
		ID: "n-ssh", Hostname: "app-01", Role: pki.RoleAgent, Group: "prod", Status: StatusOnline,
		AccessMode: AccessModeSSH,
		SSH: NodeSSHConfig{
			Host: "10.0.0.12", Port: 2222, User: "ops", AuthType: "key",
			CredentialMode: SSHCredentialStored, SecretSealed: []byte("sealed-blob"),
			HostKeyFP: "SHA256:abc", DeployRoot: "/opt/apps",
		},
		CreatedAt: time.Now(),
	}))
	gotSSH, err := st.GetNode(ctx, "n-ssh")
	require.NoError(t, err)
	require.Equal(t, AccessModeSSH, gotSSH.AccessMode)
	require.Equal(t, "10.0.0.12", gotSSH.SSH.Host)
	require.Equal(t, 2222, gotSSH.SSH.Port)
	require.Equal(t, []byte("sealed-blob"), gotSSH.SSH.SecretSealed)
	require.Equal(t, "/opt/apps", gotSSH.SSH.DeployRoot)

	// 3. Transitioning ssh -> agent preserves ID and SSH config.
	require.NoError(t, st.SetNodeAccessMode(ctx, "n-ssh", AccessModeAgent))
	after, err := st.GetNode(ctx, "n-ssh")
	require.NoError(t, err)
	require.Equal(t, AccessModeAgent, after.AccessMode)
	require.Equal(t, "10.0.0.12", after.SSH.Host)

	// 4. Updating SSH to ephemeral clears SecretSealed.
	require.NoError(t, st.UpdateNodeSSH(ctx, "n-ssh", NodeSSHConfig{
		Host: "10.0.0.12", Port: 22, User: "ops", AuthType: "password",
		CredentialMode: SSHCredentialEphemeral, SecretSealed: nil, DeployRoot: "/opt/apps",
	}))
	ephem, err := st.GetNode(ctx, "n-ssh")
	require.NoError(t, err)
	require.Equal(t, SSHCredentialEphemeral, ephem.SSH.CredentialMode)
	require.Empty(t, ephem.SSH.SecretSealed)
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test -count=1 -run TestNodeAccessModeAndSSHConfigPersistence ./internal/store`
Expected: FAIL with undefined `AccessModeAgent` / `NodeSSHConfig`.

- [ ] **Step 3: Create `internal/store/migrations/0037_node_access_modes.sql` and update `internal/store/nodes.go`**

In `0037_node_access_modes.sql`, add columns to `nodes` with safe defaults:
- `access_mode TEXT NOT NULL DEFAULT 'agent'`
- `ssh_host TEXT NOT NULL DEFAULT ''`
- `ssh_port INTEGER NOT NULL DEFAULT 22`
- `ssh_user TEXT NOT NULL DEFAULT ''`
- `ssh_auth_type TEXT NOT NULL DEFAULT 'key'`
- `ssh_credential_mode TEXT NOT NULL DEFAULT 'ephemeral'`
- `ssh_secret_sealed BLOB NOT NULL DEFAULT x''`
- `ssh_host_key_fp TEXT NOT NULL DEFAULT ''`
- `deploy_root TEXT NOT NULL DEFAULT '/opt/apps'`

In `internal/store/nodes.go`:
- Update `nodeColumns`, `CreateNode`, `scanNode`, and `ReenrollNode` (ensure `ReenrollNode` sets `access_mode = 'agent'` while keeping any stored SSH config intact!).
- Default empty `n.AccessMode` to `AccessModeAgent` in `CreateNode`, empty `n.SSH.DeployRoot` to `"/opt/apps"`, zero `n.SSH.Port` to `22`.
- Implement `UpdateNodeSSH` and `SetNodeAccessMode` using `checkUpdated`.

- [ ] **Step 4: Run store tests to verify pass**

Run: `go test -count=1 ./internal/store`
Expected: PASS (`ok github.com/suaniao-tech/opsx/internal/store`).

- [ ] **Step 5: Commit**

```bash
git -c safe.directory=D:/hbt/opsx add internal/store/migrations/0037_node_access_modes.sql internal/store/nodes.go internal/store/nodes_ssh_test.go
git -c safe.directory=D:/hbt/opsx commit -m "feat(store): add node access_mode and encrypted SSH configuration"
```

---

### Task 2: Agent Self-Uninstall Task Module (`agent.uninstall`)

**Files:**
- Create: `internal/agent/task/uninstall.go`
- Create: `internal/agent/task/uninstall_test.go`
- Modify: `internal/agent/run.go` (register `agent.uninstall` in agent task registry)

**Interfaces:**
- Consumes: `internal/agent/task.Module`, `internal/install.DefaultBinDir`.
- Produces:
  - `NewAgentUninstallModule(schedule func(ctx context.Context, binPath string, purge bool, delay time.Duration) error) Module` with `Name() == "agent.uninstall"`.
  - JSON args: `{"purge": true, "delay_seconds": 2}` (default `delay_seconds: 2`, clamped to `1..30`).

- [ ] **Step 1: Write the failing test in `internal/agent/task/uninstall_test.go`**

```go
func TestAgentUninstallModuleSchedulesDetachedCleanup(t *testing.T) {
	var gotBin string
	var gotPurge bool
	var gotDelay time.Duration
	mod := NewAgentUninstallModule(func(_ context.Context, bin string, purge bool, delay time.Duration) error {
		gotBin, gotPurge, gotDelay = bin, purge, delay
		return nil
	})
	require.Equal(t, "agent.uninstall", mod.Name())

	res, err := mod.Execute(context.Background(), json.RawMessage(`{"purge":true,"delay_seconds":3}`), nil)
	require.NoError(t, err)
	require.Equal(t, "/opt/opsx/bin/opsx-agent", gotBin)
	require.True(t, gotPurge)
	require.Equal(t, 3*time.Second, gotDelay)
	require.Contains(t, string(res), `"scheduled":true`)
}

func TestAgentUninstallModuleClampsDelayAndRejectsInvalidJSON(t *testing.T) {
	var gotDelay time.Duration
	mod := NewAgentUninstallModule(func(_ context.Context, _ string, _ bool, delay time.Duration) error {
		gotDelay = delay
		return nil
	})
	_, err := mod.Execute(context.Background(), json.RawMessage(`{}`), nil)
	require.NoError(t, err)
	require.Equal(t, 2*time.Second, gotDelay)

	_, err = mod.Execute(context.Background(), json.RawMessage(`not-json`), nil)
	require.Error(t, err)
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test -count=1 -run TestAgentUninstallModule ./internal/agent/task`
Expected: FAIL with undefined `NewAgentUninstallModule`.

- [ ] **Step 3: Implement `internal/agent/task/uninstall.go` and register in `internal/agent/run.go`**

Default production scheduler (when `schedule == nil`):
- Try `systemd-run --unit=opsx-agent-self-uninstall --on-active=<N>s <binPath> uninstall [--purge]` (detached transient systemd timer so `opsx-agent` finishes returning `step_succeeded` before `systemctl stop opsx-agent` fires).
- Fallback when `systemd-run` is unavailable: spawn detached background `sh -c "sleep <N> && <binPath> uninstall [--purge]"` with `SysProcAttr{Setsid: true}` (Linux build tag helper).
- Register `task.NewAgentUninstallModule(nil)` in `internal/agent/run.go` alongside existing task modules, and allow `"agent.uninstall"` in default `ModeManage` policy allowlist when `opsx-agent join --enable-manage` runs.

- [ ] **Step 4: Run agent & task tests to verify pass**

Run: `go test -count=1 ./internal/agent/task ./internal/agent`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git -c safe.directory=D:/hbt/opsx add internal/agent/task/uninstall.go internal/agent/task/uninstall_test.go internal/agent/run.go internal/agent/join.go
git -c safe.directory=D:/hbt/opsx commit -m "feat(agent): add detached agent.uninstall self-removal task module"
```

---

### Task 3: Control-Plane Delivery Policy Settings & SSH Node / Mode-Transition APIs

**Files:**
- Modify: `internal/api/settings.go`
- Modify: `internal/api/nodes.go`
- Create: `internal/api/ssh_nodes.go`
- Create: `internal/api/ssh_nodes_test.go`
- Modify: `internal/api/router.go`, `internal/api/middleware.go`, `internal/api/openapi.go`, `internal/api/openapi_test.go`

**Interfaces:**
- Consumes: Task 1 (`store.NodeSSHConfig`, `UpdateNodeSSH`, `SetNodeAccessMode`), Task 2 (`agent.uninstall`), `seal.Seal`/`seal.Open`, `sshtunnel.BootstrapAgent`.
- Produces:
  - Settings keys in `internal/api/settings.go`:
    - `SettingDefaultDeliveryMode = "default_delivery_mode"` (default `"direct"`, allowed: `direct` | `push_bundle` | `export_bundle`)
    - `SettingAllowedDeliveryModes = "allowed_delivery_modes"` (default `"direct,push_bundle,export_bundle"`)
    - `SettingAllowedAccessModes = "allowed_access_modes"` (default `"ssh,agent"`)
    - Helper `isDeliveryModeAllowed(ctx context.Context, st *store.Store, mode string) bool` and `isAccessModeAllowed(ctx context.Context, st *store.Store, mode string) bool`.
  - Endpoints:
    - `POST /api/v1/nodes/ssh` (`node.write`) — create an agentless SSH node (encrypts credential with `master` when `credential_mode == "stored"`, stores zero bytes when `"ephemeral"`).
    - `PUT /api/v1/nodes/{id}/ssh` (`node.write`) — update SSH config/credentials of any node.
    - `POST /api/v1/nodes/{id}/test-ssh` (`node.write`) — verify SSH auth, host fingerprint, Linux arch, and Docker version (updates `node.Status` & `Facts`).
    - `POST /api/v1/nodes/{id}/install-agent` (`node.write`) — install `opsx-agent` onto an `ssh` node reusing stored (or one-shot) SSH config and transition `access_mode` → `agent` while preserving `node.ID`.
    - `POST /api/v1/nodes/{id}/uninstall-agent` (`node.write`) — dispatch `agent.uninstall` task (or SSH fallback), revoke agent cert; if node has SSH config transition `access_mode` → `ssh`, else mark `stopped` (or delete when `delete_node: true`).
  - Handler-owned audit actions (never logging secrets): `node.ssh_create`, `node.ssh_update`, `node.agent_install`, `node.agent_uninstall`.

- [ ] **Step 1: Write failing tests in `internal/api/ssh_nodes_test.go`**

Test cases:
1. `TestSSHNodeCreateUpdateAndSecretRedaction`: `POST /api/v1/nodes/ssh` with `credential_mode: "stored"` encrypts secret via `seal.Seal`, `GET /api/v1/nodes` returns `access_mode: "ssh"` and `ssh.has_credential: true` with zero secret fields, and audit log `node.ssh_create` contains no password/private key substring.
2. `TestSSHNodeEphemeralNeverStoresSecret`: `POST /api/v1/nodes/ssh` with `credential_mode: "ephemeral"` and a password leaves `SecretSealed` empty in SQLite.
3. `TestNodeRemoteUninstallAgentDowngradesToSSHOrStops`: `POST /api/v1/nodes/{id}/uninstall-agent` dispatches `agent.uninstall` step to online agent; node with `SSH.Host != ""` transitions to `access_mode: "ssh"` preserving `node.ID`; agent-only node transitions to `StatusStopped` (or removed with `delete_node: true`).
4. `TestDeliveryPolicySettingsRejectDisallowedMode`: setting `allowed_access_modes: "ssh"` causes `POST /api/v1/nodes/{id}/install-agent` to return `403`, and setting `allowed_delivery_modes: "export_bundle"` causes `isDeliveryModeAllowed(ctx, st, "direct") == false`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -count=1 -run "TestSSHNode|TestNodeRemoteUninstall|TestDeliveryPolicy" ./internal/api`
Expected: FAIL.

- [ ] **Step 3: Implement `settings.go`, `nodes.go`, `ssh_nodes.go`, `router.go`, `middleware.go`, `openapi.go`, `openapi_test.go`**

- Encrypt SSH secret JSON (`{"password":...,"private_key_pem":...,"passphrase":...}`) using `seal.Seal(master, raw, []byte("node-ssh:"+nodeID))`.
- Register all mutating SSH/agent routes in `handlerOwnedAuditRoutes` in `middleware.go` so the middleware never logs raw request bodies containing SSH keys/passwords.
- Validate `allowed_delivery_modes` / `allowed_access_modes` are non-empty comma lists of valid tokens and that `default_delivery_mode` is in `allowed_delivery_modes`.

- [ ] **Step 4: Run API tests to verify pass**

Run: `go test -count=1 -run "TestSSHNode|TestNodeRemoteUninstall|TestDeliveryPolicy|TestOpenAPI" ./internal/api`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git -c safe.directory=D:/hbt/opsx add internal/api/settings.go internal/api/nodes.go internal/api/ssh_nodes.go internal/api/ssh_nodes_test.go internal/api/router.go internal/api/middleware.go internal/api/openapi.go internal/api/openapi_test.go
git -c safe.directory=D:/hbt/opsx commit -m "feat(api): add SSH node management, remote agent uninstall, and delivery mode policy"
```

---

### Task 4: Phase 1 Frontend — Dual-Mode Nodes UI, Remote Uninstall & Settings Policy

**Files:**
- Modify: `web/src/api/client.ts`
- Modify: `web/src/pages/Nodes.tsx`
- Modify: `web/src/pages/NodeDetail.tsx`
- Modify: `web/src/pages/Settings.tsx`
- Modify: `web/src/components/AppLayout.tsx`
- Modify: `web/src/pages/Audit.tsx`

**Interfaces:**
- Consumes: Task 3 endpoints (`POST /nodes/ssh`, `PUT /nodes/{id}/ssh`, `POST /nodes/{id}/test-ssh`, `POST /nodes/{id}/install-agent`, `POST /nodes/{id}/uninstall-agent`, delivery policy keys on `/settings`).
- Produces:
  - `NodeView.access_mode: 'ssh' | 'agent'` and `NodeView.ssh?: NodeSSHView` in `web/src/api/client.ts`.
  - Clean modal to add/edit an agentless SSH host (with toggle: `加密托管凭据` vs `不保存凭据（部署时临时输入）`).
  - Per-node action buttons: `测试连通`、`安装监控 Agent` (when `ssh` and `agent` allowed)、`远程卸载 Agent` (when `agent`, with Popconfirm explaining business containers are untouched).
  - Settings section 「交付模式与接入策略」 in `Settings.tsx`, and `AppLayout.tsx` automatically hides Agent-only menus (监控与告警) when `allowed_access_modes` excludes `agent`.

- [ ] **Step 1: Add client types & API helpers in `web/src/api/client.ts`**

Add `NodeSSHView`, `UpsertSSHNodeRequest`, `createSSHNode`, `updateSSHNode`, `testSSHNode`, `installNodeAgent`, `uninstallNodeAgent`.

- [ ] **Step 2: Update `Nodes.tsx`, `NodeDetail.tsx`, `Settings.tsx`, `AppLayout.tsx`, and `Audit.tsx`**

- In `Nodes.tsx`: add `接入方式` column (`SSH 无 Agent` / `常驻 Agent` tag), primary button `添加 SSH 服务器` (and secondary `SSH 纳管 Agent` when `agent` mode is allowed), and row actions for `测试` / `安装 Agent` / `卸载 Agent`.
- In `NodeDetail.tsx`: display SSH connection summary & mode transition buttons.
- In `Settings.tsx`: add 「交付与接入模式」 card with checkboxes for `allowed_access_modes`, `allowed_delivery_modes`, and selector for `default_delivery_mode`.
- In `Audit.tsx`: add labels for `node.ssh_create`, `node.ssh_update`, `node.agent_install`, `node.agent_uninstall`.

- [ ] **Step 3: Verify TypeScript & production build**

Run: `node D:\hbt\opsx\web\node_modules\typescript\bin\tsc -p D:\hbt\opsx\web\tsconfig.json --noEmit`
Expected: exit 0 with zero errors.

- [ ] **Step 4: Commit Phase 1 UI**

```bash
git -c safe.directory=D:/hbt/opsx add web/src/api/client.ts web/src/pages/Nodes.tsx web/src/pages/NodeDetail.tsx web/src/pages/Settings.tsx web/src/components/AppLayout.tsx web/src/pages/Audit.tsx
git -c safe.directory=D:/hbt/opsx commit -m "feat(ui): add dual-mode SSH/Agent node management, remote uninstall, and delivery policy settings"
```

---

## Phase 2: Agentless SSH Docker Driver (`SSHDriver`)

### Task 5: `internal/sshdeploy` Core Client, Remote Preflight & Docker Compose Executor

**Files:**
- Create: `internal/sshdeploy/client.go`
- Create: `internal/sshdeploy/preflight.go`
- Create: `internal/sshdeploy/compose.go`
- Create: `internal/sshdeploy/driver_test.go`

**Interfaces:**
- Consumes: `golang.org/x/crypto/ssh`, `internal/deploy.RenderedFile`, `internal/deploy.RegistryCredential`, `internal/pkgformat.PreflightItem`.
- Produces:
  - `type ConnParams struct { Host string; Port int; User string; AuthType string; Password string; PrivateKeyPEM string; Passphrase string; HostKeyFP string }`
  - `type PreflightResult struct { ID string; Type string; Args map[string]any; OK bool; Message string }`
  - `type DeployInput struct { Instance string; DeployRoot string; Files []deploy.RenderedFile; OfflineArtifacts []ArtifactUpload; Registries []deploy.RegistryCredential; Health *HealthCheck; Emit func(stepID, msg string) }`
  - `func Dial(ctx context.Context, p ConnParams) (*Client, string, error)`
  - `func (c *Client) Probe(ctx context.Context, items []pkgformat.PreflightItem) ([]PreflightResult, error)`
  - `func (c *Client) UploadFile(ctx context.Context, remotePath string, body io.Reader, wantSHA256 string, mode os.FileMode) (skipped bool, err error)`
  - `func (c *Client) DeployCompose(ctx context.Context, in DeployInput) error`
  - `func (c *Client) ComposeStatus(ctx context.Context, instanceDir string) ([]ContainerStatus, error)`
  - `func (c *Client) ComposeLogs(ctx context.Context, instanceDir string, tail int) (string, error)`
  - `func (c *Client) InstallDockerOnline(ctx context.Context, mirror, dataRoot string, emit func(string)) error`

- [ ] **Step 1: Write failing tests in `internal/sshdeploy/driver_test.go`**

Using an in-process Go `golang.org/x/crypto/ssh` test server (matching `internal/sshtunnel/bootstrap_test.go`), assert:
1. `TestSSHUploadSkipsMatchingSHA256AndCleansPartOnFailure`: when remote `sha256sum` matches `wantSHA256`, `UploadFile` returns `skipped == true` and does not stream bytes; when checksum mismatches, remote `.part` file is removed and error returned.
2. `TestSSHProbeChecksDockerDiskAndPort`: `Probe` evaluates `docker_ready`, `disk_free` (walking up missing ancestor directory via `df -Pk`), `port_free` (`ss -Htanl`), `kernel`, `cgroup`, returning structured `PreflightResult` items.
3. `TestSSHDeployComposeUsesEphemeralDockerConfig`: `DeployCompose` writes files under `<DeployRoot>/<Instance>`, loads any offline `.tar` via `docker load`, creates a `mktemp -d` (`0700`) `DOCKER_CONFIG` with `trap 'rm -rf "$D"' EXIT` when registry creds are present, runs `docker compose pull && docker compose up -d`, and runs readiness check.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -count=1 ./internal/sshdeploy`
Expected: FAIL (package does not exist).

- [ ] **Step 3: Implement `client.go`, `preflight.go`, and `compose.go`**

- Reuse safe shell quoting (`'...'`) on every parameter and remote path; reject paths containing `..` or newlines.
- Support both `root` and non-root `sudo` execution seamlessly (identical `runPriv` pattern to `internal/sshtunnel/bootstrap.go`).
- Never leave plaintext registry credentials on the remote host (`DOCKER_CONFIG` lives only in `mktemp -d` chmod `0700` with `trap` cleanup).

- [ ] **Step 4: Run `internal/sshdeploy` tests to verify pass**

Run: `go test -count=1 ./internal/sshdeploy`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git -c safe.directory=D:/hbt/opsx add internal/sshdeploy/
git -c safe.directory=D:/hbt/opsx commit -m "feat(sshdeploy): add agentless SSH Docker preflight, hash-skip upload, and compose driver"
```

---

### Task 6: Wire `SSHDriver` into `/packages/deploy`, Preview, Task Center & Instances

**Files:**
- Modify: `internal/api/deploy.go`
- Modify: `internal/api/deployments.go`
- Modify: `internal/api/deploy_test.go`
- Modify: `web/src/components/DeployPackageModal.tsx`
- Modify: `web/src/pages/Instances.tsx`

**Interfaces:**
- Consumes: Task 3 (`isDeliveryModeAllowed`, sealed SSH config), Task 5 (`internal/sshdeploy`).
- Produces:
  - `deployRequest.SSHCredentials map[string]OneShotSSHCred` (optional per-node ephemeral creds; never logged in audit).
  - `POST /api/v1/packages/deploy/preview` with `check_env: true` executes `sshdeploy.Probe` when target node has `access_mode == "ssh"`.
  - `POST /api/v1/packages/deploy` dispatches `ssh` nodes asynchronously via `SSHDriver` while writing standard `store.Task` + `store.TaskEventRecord` rows (`task_started`, `step_started`, `log`, `step_succeeded`/`step_failed`, `task_succeeded`/`task_failed`) so `Tasks.tsx` live drawer displays real-time progress identically to agent tasks.
  - `GET /api/v1/deployments/{id}/ssh-status` & `GET /api/v1/deployments/{id}/ssh-logs` (for live status/logs on agentless SSH instances).

- [ ] **Step 1: Write failing API tests in `internal/api/deploy_test.go`**

Test cases:
1. `TestDeployPreviewOnSSHNodeRunsSSHPreflight`: `POST /api/v1/packages/deploy/preview` with `check_env: true` against an `access_mode: "ssh"` node executes injected `sshdeploy` probe and returns `preflight_results`.
2. `TestDeployOnSSHNodeCreatesTaskAndStreamsEvents`: `POST /api/v1/packages/deploy` against an `ssh` node creates a `store.Task` and persists step events to `task_events` without requiring an active gRPC agent session; respects `ignore_soft_preflight` and `allowed_delivery_modes`.
3. `TestDeployRejectsEphemeralSSHNodeWithoutCredentials`: returns `400` with clear message when node has `credential_mode: "ephemeral"` and caller did not supply one-shot credentials.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -count=1 -run "TestDeploy.*SSH" ./internal/api`
Expected: FAIL.

- [ ] **Step 3: Implement `SSHDriver` routing in `deploy.go`, `deployments.go`, and update `DeployPackageModal.tsx` & `Instances.tsx`**

- Inject a small `sshDeployer` interface on `deployHandler` / `deployPreviewHandler` (defaulting to real `sshdeploy` calls, stubbed in tests).
- Ensure `POST /api/v1/packages/deploy` strips `ssh_credentials` before auditing (move `/api/v1/packages/deploy` to `handlerOwnedAuditRoutes` with structured `package.deploy` audit entry recording `delivery_mode`, `ignore_soft_preflight`, `node_ids`, `package_id` — zero secrets!).
- In `DeployPackageModal.tsx`: show both `agent` and `ssh` nodes in the selector (labeled `在线 · Agent` / `SSH 无 Agent`); if any selected node has `credential_mode === 'ephemeral'`, display an inline one-shot SSH password/key input that is only sent in memory for that request.

- [ ] **Step 4: Run Go tests & TypeScript check**

Run: `go test -count=1 ./internal/api ./internal/sshdeploy` and `node D:\hbt\opsx\web\node_modules\typescript\bin\tsc -p D:\hbt\opsx\web\tsconfig.json --noEmit`
Expected: PASS with zero errors.

- [ ] **Step 5: Commit**

```bash
git -c safe.directory=D:/hbt/opsx add internal/api/deploy.go internal/api/deployments.go internal/api/deploy_test.go internal/api/middleware.go internal/api/router.go internal/api/openapi.go internal/api/openapi_test.go web/src/api/client.ts web/src/components/DeployPackageModal.tsx web/src/pages/Instances.tsx
git -c safe.directory=D:/hbt/opsx commit -m "feat: integrate agentless SSH Docker deploy into deploy API, tasks, and UI"
```

---

## Phase 3: Standalone Delivery Bundles & Push-Only Distribution (`BundleDriver`)

### Task 7: Self-Contained Single-App Delivery Bundle Generator & Push-Only Distributor (`internal/deliver`)

**Files:**
- Create: `internal/deliver/bundle.go`
- Create: `internal/deliver/push.go`
- Create: `internal/deliver/deliver_test.go`

**Interfaces:**
- Consumes: `internal/deploy.BuildComposeSteps`, `internal/storebundle.OCIPuller`, `internal/sshdeploy.Client`.
- Produces:
  - `type BundleOptions struct { Package *pkgformat.Package; Lock *pkgformat.Lock; Templates map[string]string; Instance string; Arch string; Params map[string]any; IncludeImages bool; Registries []deploy.RegistryCredential; Puller storebundle.ImagePuller; ArtifactOpener func(sha256 string) (io.ReadCloser, error) }`
  - `func BuildDeliveryBundle(ctx context.Context, opts BundleOptions, w io.Writer) (BundleSummary, error)` — streams a `.tar.gz` containing:
    - `docker-compose.yml` & any rendered config files
    - `images/*.tar` (when `IncludeImages == true`, pulled via `storebundle.OCIPuller` or loaded from offline artifact store)
    - `install.sh` (idempotent: checks `docker compose`, verifies `SHA256SUMS`, runs `docker load -i` on `images/*.tar`, backs up previous `docker-compose.yml` if upgrading, runs `docker compose up -d`, runs basic health check)
    - `upgrade.sh` (snapshots current compose + image tags into `.opsx-backup/<timestamp>/`, loads new images, applies `docker compose up -d`)
    - `rollback.sh` (restores latest `.opsx-backup/` compose & runs `docker compose up -d`)
    - `status.sh` (`docker compose ps` + recent logs)
    - `SHA256SUMS` & `README.txt`
  - `func PushBundleToHost(ctx context.Context, client *sshdeploy.Client, remoteDir string, bundlePath string, bundleSHA string) (PushResult, error)` — uploads files/archive and extracts into `remoteDir` ONLY (never runs `install.sh` or `docker`), verifies `SHA256SUMS`, returns `RunCommand: "cd <remoteDir> && sudo ./install.sh"`.

- [ ] **Step 1: Write failing tests in `internal/deliver/deliver_test.go`**

Test cases:
1. `TestBuildDeliveryBundleContainsScriptsComposeAndChecksums`: builds a bundle with a fake `ImagePuller`, unpacks the `.tar.gz`, asserts `docker-compose.yml`, `install.sh` (`0755`), `upgrade.sh` (`0755`), `rollback.sh` (`0755`), `status.sh` (`0755`), `images/*.tar`, and validates every line of `SHA256SUMS` matches the extracted file bytes.
2. `TestPushBundleToHostNeverExecutesInstallScript`: runs `PushBundleToHost` against an in-process mock SSH server and asserts zero received SSH commands invoke `install.sh`, `upgrade.sh`, or `docker`, while `remoteDir` receives verified files and `PushResult.RunCommand` is returned.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -count=1 ./internal/deliver`
Expected: FAIL (package does not exist).

- [ ] **Step 3: Implement `internal/deliver/bundle.go` and `internal/deliver/push.go`**

- Write deterministic POSIX-compatible `/bin/sh` / `bash` scripts with `set -euo pipefail`, clear Chinese+English progress messages, and safe quoting.
- Reuse `sshdeploy.Client.UploadFile` for SHA-256 hash-skip on large image tarballs so repeated pushes skip unchanged images automatically.

- [ ] **Step 4: Run `internal/deliver` tests to verify pass**

Run: `go test -count=1 ./internal/deliver`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git -c safe.directory=D:/hbt/opsx add internal/deliver/
git -c safe.directory=D:/hbt/opsx commit -m "feat(deliver): add standalone app delivery bundle generator and push-only SSH distributor"
```

---

### Task 8: Delivery Bundle Download & Push-Only API Endpoints

**Files:**
- Create: `internal/api/deliver.go`
- Create: `internal/api/deliver_test.go`
- Modify: `internal/api/router.go`, `internal/api/middleware.go`, `internal/api/openapi.go`, `internal/api/openapi_test.go`

**Interfaces:**
- Consumes: Task 3 (`isDeliveryModeAllowed`), Task 5 (`internal/sshdeploy`), Task 7 (`internal/deliver`).
- Produces:
  - `POST /api/v1/catalog/apps/{id}/delivery-bundle` (`package.read`) — enforces `export_bundle` policy, builds & streams `<instance>-<version>-<arch>-delivery.tar.gz` with `Content-Disposition: attachment` and audit action `deliver.export_bundle`.
  - `POST /api/v1/packages/push-bundle` (`deployment.apply`) — enforces `push_bundle` policy, pushes rendered delivery bundle to 1..N `ssh` nodes (using stored or one-shot credentials, never executing install scripts), records audit action `deliver.push_bundle` (secrets redacted), returns per-node `{ node_id, remote_dir, skipped_images, run_command, error }`.

- [ ] **Step 1: Write failing tests in `internal/api/deliver_test.go`**

Test cases:
1. `TestExportDeliveryBundleStreamsTarGzAndAudits`: `POST /api/v1/catalog/apps/{id}/delivery-bundle` returns `200`, valid gzip tar containing `install.sh` + `docker-compose.yml` + `SHA256SUMS`, and writes `deliver.export_bundle` audit log.
2. `TestExportDeliveryBundleRespectsPolicy`: returns `403` when `allowed_delivery_modes` excludes `export_bundle`.
3. `TestPushBundleDistributesWithoutExecutingAndRedactsSecrets`: `POST /api/v1/packages/push-bundle` respects `push_bundle` policy, returns `run_command` per node, and leaves zero SSH secret values in `deliver.push_bundle` audit log.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -count=1 -run "TestExportDeliveryBundle|TestPushBundle" ./internal/api`
Expected: FAIL.

- [ ] **Step 3: Implement `internal/api/deliver.go`, register routes, handler-owned audit entries, and OpenAPI docs**

- Add `"POST /api/v1/catalog/apps/{id}/delivery-bundle": true` and `"POST /api/v1/packages/push-bundle": true` to `handlerOwnedAuditRoutes` in `internal/api/middleware.go`.

- [ ] **Step 4: Run API tests to verify pass**

Run: `go test -count=1 -run "TestExportDeliveryBundle|TestPushBundle|TestOpenAPI" ./internal/api`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git -c safe.directory=D:/hbt/opsx add internal/api/deliver.go internal/api/deliver_test.go internal/api/router.go internal/api/middleware.go internal/api/openapi.go internal/api/openapi_test.go
git -c safe.directory=D:/hbt/opsx commit -m "feat(api): add delivery bundle export and push-only distribution endpoints"
```

---

### Task 9: Unified 3-Mode Delivery Switcher UI & Final End-to-End Build Verification

**Files:**
- Modify: `web/src/api/client.ts`
- Modify: `web/src/components/DeployPackageModal.tsx`
- Modify: `web/src/pages/Audit.tsx`
- Rebuild: `web/dist` → `internal/ui/dist`, `bin/opsx.exe`, `bin/opsx-linux-amd64`, `bin/opsx-agent-linux-amd64`

**Interfaces:**
- Consumes: Task 3 (`/settings` delivery policy), Task 6 (`SSHDriver` deploy), Task 8 (`exportDeliveryBundle`, `pushDeliveryBundle`).
- Produces:
  - 3-way `Segmented` selector at top of `DeployPackageModal.tsx` filtered by control-plane `allowed_delivery_modes` and initialized from `default_delivery_mode`:
    1. `直接部署` (auto-dispatches `agent` or `ssh` nodes)
    2. `仅推送部署包` (select 1..N SSH nodes + target dir + toggle `打包离线镜像`, pushes files and displays copyable `cd <dir> && sudo ./install.sh` per host)
    3. `导出离线交付包` (no node required; choose target arch `amd64`/`arm64`/`loong64` + toggle `包含离线镜像`, downloads `.tar.gz`)
  - Audit labels for `deliver.export_bundle` and `deliver.push_bundle`.

- [ ] **Step 1: Add `exportDeliveryBundle` and `pushDeliveryBundle` to `web/src/api/client.ts` and update `DeployPackageModal.tsx` & `Audit.tsx`**

- Keep the modal uncluttered: only show inputs relevant to the selected delivery mode (e.g., hide node selector in `导出离线交付包` mode; show `目标目录` and `包含离线镜像` switch in `仅推送部署包` mode).

- [ ] **Step 2: Run full frontend & backend verification suite**

Run:
- `node D:\hbt\opsx\web\node_modules\typescript\bin\tsc -p D:\hbt\opsx\web\tsconfig.json --noEmit`
- `node D:\hbt\opsx\web\node_modules\vite\bin\vite.js build D:\hbt\opsx\web`
- Sync `web/dist` → `internal/ui/dist`
- `go test -count=1 ./internal/store ./internal/agent/... ./internal/sshdeploy ./internal/deliver ./internal/api ./internal/ui`
Expected: ALL PASS with zero errors.

- [ ] **Step 3: Rebuild all binaries & commit**

Rebuild `bin/opsx.exe`, `bin/opsx-linux-amd64`, and `bin/opsx-agent-linux-amd64` with `CGO_ENABLED=0` and `-buildvcs=false`, restart local `opsx.exe` server, and commit:

```bash
git -c safe.directory=D:/hbt/opsx add -A
git -c safe.directory=D:/hbt/opsx commit -m "feat(ui): add 3-mode delivery switcher (direct deploy, push-only bundle, offline export)"
```
