# OPSX Delivery Hardening & Release Readiness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Resolve all P0/P1 engineering defects identified in the 2026-12-29 delivery audit and close the remaining build, packaging, Xinchuang/air-gapped Linux, and operational documentation gaps so `opsx` can be safely shipped and operated in customer private-cloud and air-gapped Linux environments.

**Architecture:** Preserve the single-binary Go control plane + optional Go `opsx-agent` + embedded React UI architecture (`CGO_ENABLED=0`, zero external dependencies). Fix defects in four ordered waves:
1. **Phase 0 — Baseline & Test Green:** Commit pending preflight normalization work, fix the 3 failing unit tests, and clean repo hygiene.
2. **Phase 1 — P0 Delivery Blockers:** Fix `opsx install` systemd startup, co-located Server/Agent directory isolation, duplicate `opsx-agent exec` subcommand, SSH Compose `-p/-f` lifecycle targeting, built-in template escaping & Redis systemd password, and the two broken UI integrations.
3. **Phase 2 — P1 Security, Reliability & Multi-Mode Edge Cases:** Fix SSH node offline sweeping, Agent uninstall cert revocation & SSH fallback, RBAC/scope/policy bypasses, SSH preflight stderr separation & Bastion timeouts/TOFU, deploy ledger & rollback snapshot integrity, OCI pull validation, task cancellation, graceful shutdown, and backup/restore safety.
4. **Phase 3 — Release Engineering, Xinchuang/Air-Gapped Parity & Acceptance:** Add `Makefile`/version injection/multi-arch release pipeline + CI, adapt Docker/built-in packages for openEuler/Kylin/ARM64/Loong64, publish root `README.md`/`CHANGELOG.md`/Production Deployment SOP, align `e2e-linux-checklist.md`, expand Playwright E2E, and verify on real Linux hosts.

**Tech Stack:** Go 1.26 (`CGO_ENABLED=0`), SQLite (`modernc.org/sqlite`), `golang.org/x/crypto/ssh`, `internal/crypto/seal`, `internal/storebundle.OCIPuller`, React 18 + Ant Design v5 + TypeScript (`web/`), Playwright (`web/e2e/`).

## Global Constraints

- Zero new Go dependencies in `go.mod` unless explicitly approved; prefer stdlib and existing dependencies.
- Zero protobuf wire-breaking changes; keep `/api/v1/*` backward compatible and update `internal/api/openapi.go` + `internal/api/openapi_test.go` for any route/request-shape changes.
- All release binaries built with `CGO_ENABLED=0 -buildvcs=false` and `-ldflags` injecting `internal/version.Version`, `Commit`, and `BuildDate`.
- Secrets (SSH credentials, jump-host credentials, registry passwords, DB passwords) must never leak into API responses, audit `params`, task logs, or world-readable (`0644`) files.
- Every task must leave `go test ./...`, `go vet ./...`, and `node web/node_modules/typescript/bin/tsc -p web --noEmit` green before moving to the next task.
- Stay on `main`; do not push without explicit user confirmation.

## Review Focus

1. **Co-located data safety:** Uninstalling `opsx-agent --purge-data` on a co-located host must NEVER touch `/var/lib/opsx/server` or `/etc/opsx/master.key`; uninstalling `opsx --purge-data` must NEVER touch agent PKI/config.
2. **Revocation completeness:** Uninstalling an agent (whether `delete_node=true` or `false`) must immediately prevent the old mTLS client certificate from reconnecting on `gateway.go`.
3. **RBAC & delivery policy consistency:** Every node-scoped or remote-execution endpoint (`tasks`, `alert-*`, `baseline`, `deployments/{id}/actions`, `products`, `configgroups`, `drift`, `mcp`/`store`) must enforce both RBAC/scope and `allowed_delivery_modes`.
4. **Template & shell injection safety:** Built-in Compose/conf templates and all SSH commands (`sshdeploy`, `deliver`) must escape user-provided parameters and forbid destructive operations on `/` or top-level system directories.
5. **Cross-platform binary & path parity:** Paths documented in `opsx install`, `install-offline.sh`, `sshtunnel.ResolveAgentBinary`, `storebundle.resolveOpsxBinaries`, and `docs/acceptance/e2e-linux-checklist.md` must all agree.

---

## File Structure

### Phase 0: Baseline Clean-up & Test Green
- Modify: `internal/store/deployments.go` (or query order tie-breaker) & `internal/api/deployments_test.go`
- Modify: `internal/api/ssh_nodes_test.go`
- Modify: `internal/auth/external_test.go`
- Commit existing working tree changes: `internal/agent/probe/probe.go`, `internal/agent/probe/probe_test.go`, `internal/api/deploy.go`, `internal/pkgformat/preflight.go`, `internal/server/builtin/{mysql,nginx,postgres,redis}.yaml`, `internal/task/preflight.go`, `internal/task/preflight_test.go`, `web/src/components/DeployPackageModal.tsx`, `internal/ui/dist/`

### Phase 1: P0 Delivery Blockers
- Modify: `internal/install/templates/opsx.service.tmpl`, `internal/install/server.go`, `internal/install/server_test.go`, `internal/cli/server.go`
- Modify: `internal/install/uninstall.go`, `internal/install/uninstall_test.go`, `internal/cli/agent.go`, `internal/sshtunnel/bootstrap.go`, `internal/storebundle/bundle.go`
- Modify: `cmd/opsx-agent/main.go`, `cmd/opsx-agent/exec.go`, `internal/cli/agent.go`
- Modify: `internal/sshdeploy/compose.go`, `internal/sshdeploy/client.go`, `internal/sshdeploy/driver_test.go`, `internal/api/ssh_nodes.go`, `internal/api/deployments.go`, `internal/api/deliver.go`
- Modify: `internal/server/builtin/{mysql,postgres,redis,nginx}.yaml`, `internal/server/builtin/templates/{mysql,postgres,redis}-compose.yml.tmpl`, `internal/server/builtin/templates/daemon.json.tmpl`, `internal/server/builtin/templates/redis.conf.tmpl`, `internal/server/builtin/builtin_test.go`
- Modify: `internal/api/agentupgrade.go`, `internal/api/vendor.go`, `internal/server/server.go`, `web/src/pages/Nodes.tsx`, `web/src/pages/Users.tsx`, `web/src/pages/Approvals.tsx`, `web/package.json`

### Phase 2: P1 Security, Reliability & Multi-Mode Edge Cases
- Modify: `internal/server/gateway.go`, `internal/server/gateway_test.go`
- Modify: `internal/api/ssh_nodes.go`, `internal/api/ssh_nodes_test.go`, `internal/store/nodes.go`
- Modify: `internal/api/router.go`, `internal/api/tasks.go`, `internal/api/baseline.go`, `internal/api/store_submissions.go`, `internal/api/deployments.go`, `internal/api/products.go`, `internal/api/configgroups.go`, `internal/api/drift.go`, plus corresponding `*_test.go`
- Modify: `internal/sshdeploy/preflight.go`, `internal/sshdeploy/client.go`, `internal/sshdeploy/driver_test.go`, `internal/store/migrations/` (if storing `ssh_jump_host_key_fp`), `internal/store/nodes.go`
- Modify: `internal/api/deploy.go`, `internal/sshdeploy/compose.go`, `internal/deliver/bundle.go`, `internal/deliver/push.go`, `internal/api/deliver.go`, `internal/deliver/deliver_test.go`
- Modify: `internal/storebundle/oci.go`, `internal/storebundle/oci_test.go`, `internal/api/registries.go`, `internal/deploy/compose.go`
- Modify: `internal/server/server.go`, `internal/cli/server.go`, `internal/backup/backup.go`, `internal/backup/restore.go`, `internal/backup/backup_test.go`

### Phase 3: Release Engineering, Xinchuang/Air-Gapped Parity & Acceptance
- Create: `Makefile`, `scripts/build-release.sh`, `.github/workflows/ci.yml`, `README.md`, `CHANGELOG.md`, `docs/operations/production-deployment-guide.md`
- Modify: `internal/version/version.go`, `internal/cli/server.go`, `internal/server/server.go`, `internal/storebundle/bundle.go`, `internal/sshtunnel/bootstrap.go`
- Modify: `internal/sshdeploy/compose.go`, `internal/agent/task/docker_install.go`, `internal/api/deploy.go`, `internal/server/builtin/{docker,mysql,redis,nginx,postgres}.yaml`, `internal/server/builtin/{mysql,redis}.lock.yaml`
- Modify: `docs/acceptance/e2e-linux-checklist.md`, `web/e2e/opsx.spec.ts`

---

## Phase 0: Baseline Clean-up & Test Green

### Task 0: Commit Pending Preflight Fixes, Fix 3 Failing Unit Tests & Clean Repo Hygiene

**Files:**
- Inspect/Commit: existing dirty files (`internal/agent/probe/*`, `internal/api/deploy.go`, `internal/pkgformat/preflight.go`, `internal/server/builtin/*.yaml`, `internal/task/preflight*`, `web/src/components/DeployPackageModal.tsx`, `internal/ui/dist/*`)
- Modify: `internal/store/deployments.go` (or wherever `ListDeployments` sorts), `internal/api/ssh_nodes_test.go:317`, `internal/auth/external_test.go:206`, `internal/agent/probe/probe.go:236`

- [ ] **Step 1: Fix `parseSize` NaN/Inf guard in `internal/agent/probe/probe.go`**
  Match `internal/sshdeploy/preflight.go`: reject `math.IsNaN(v) || math.IsInf(v, 0)` in `parseSize`.

- [ ] **Step 2: Fix deterministic ordering in `ListDeployments` (`TestDeploymentAPICRUD`)**
  Inspect `ListDeployments` in `internal/store/deployments.go` (likely `ORDER BY created_at DESC` with 1-second or equal timestamp precision). Add a deterministic secondary key (`ORDER BY created_at DESC, rowid DESC`) so newly inserted deployments always sort strictly newest-first even within the same millisecond/second.

- [ ] **Step 3: Sync the 2 outdated test assertions**
  - `internal/api/ssh_nodes_test.go:317`: update expected OS from `"Linux"` to `"linux"` to match platform normalization from `7b31a42`.
  - `internal/auth/external_test.go:206`: update assertion on `Login.tsx` from `"登 录"` to `"登录"` (or assert the submit button text cleanly).

- [ ] **Step 4: Clean local repo hygiene**
  - Run `git worktree prune` to remove the 17 stale Windows `D:/hbt/opsx-wt/*` prunable worktree entries.
  - Fix executable bits on `web/node_modules/.bin/*` (`chmod +x web/node_modules/.bin/*`) so `npx tsc` / `npm run build` work natively on macOS/Linux.

- [ ] **Step 5: Verify full suite is green and commit**
  Run:
  ```bash
  go vet ./...
  go test ./...
  cd web && npm run build && npx tsc --noEmit
  ```
  Commit:
  - Commit 1: `fix(preflight): normalize rendered preflight args, broaden probe size/port parsing, and refine remediation hints`
  - Commit 2: `test: fix deployment list ordering tie-breaker and sync platform/login test assertions`

---

## Phase 1: P0 Delivery Blockers

### Task 1: Fix `opsx install` Systemd Unit, Flags & Unify Installation Paths

**Files:**
- Modify: `internal/install/templates/opsx.service.tmpl`
- Modify: `internal/install/server.go`
- Modify: `internal/install/server_test.go`
- Modify: `internal/cli/server.go`
- Modify: `internal/storebundle/bundle.go` (`install-offline.sh`)

- [ ] **Step 1: Write failing tests in `internal/install/server_test.go`**
  - Verify `InstallServer` fails with a clear validation error when `Advertise` is empty.
  - Verify rendered `opsx.service` includes `EnvironmentFile=-/etc/opsx/server/server.env` (or explicit flags) and passes `--advertise`, `--listen`, `--agent-listen`, `--data-dir`, `--master-key-file` (and optional `--tls-cert`, `--tls-key`, `--trusted-proxies`), so the rendered `ExecStart` passes `opsx server` flag validation.

- [ ] **Step 2: Extend `ServerInstallOptions` and `opsx install` CLI flags**
  In `internal/install/server.go` & `internal/cli/server.go:108-146`:
  - Add flags to `opsx install`:
    - `--advertise` (required, repeatable/comma-separated, e.g. `10.0.0.10:8443`)
    - `--listen` (default `:8443` or `:443`, consistent with `opsx server`)
    - `--agent-listen` (optional, default `:8444` if distinct or shared)
    - `--data-dir` (default `/var/lib/opsx/server`)
    - `--master-key-file` (default `/etc/opsx/server/master.key`)
    - `--tls-cert`, `--tls-key`, `--trusted-proxies` (optional)
  - Write `/etc/opsx/server/server.env` (mode `0600`) or render explicit validated arguments in `opsx.service.tmpl`.
  - Keep `CPUQuota=100%` / `MemoryMax=1536M` when `--co-located`.

- [ ] **Step 3: Align `install-offline.sh` in `internal/storebundle/bundle.go:1218-1236`**
  - Install binaries to `/opt/opsx/bin` (matching `DefaultBinDir`) and copy `opsx-agent-linux-*` to `${DATA_DIR}/agent-binaries/` so `sshtunnel.ResolveAgentBinary` finds them out-of-the-box.
  - Use `/var/lib/opsx/server` as default `DATA_DIR` and `/etc/opsx/server/master.key` as default master key path; print ready-to-run `opsx install --advertise ...` command.

- [ ] **Step 4: Run tests and commit**
  Run: `go test -count=1 ./internal/install/... ./internal/cli/... ./internal/storebundle/...`
  Commit: `fix(install): require and render --advertise in opsx.service and unify server install paths`

---

### Task 2: Isolate Co-Located Server & Agent Data/Config Directories

**Files:**
- Modify: `internal/install/server.go`
- Modify: `internal/install/uninstall.go`
- Modify: `internal/install/uninstall_test.go`
- Modify: `internal/cli/agent.go`
- Modify: `internal/cli/server.go`
- Modify: `internal/sshtunnel/bootstrap.go`

- [ ] **Step 1: Write failing co-located uninstall safety test in `internal/install/uninstall_test.go`**
  - Create both server files (`/var/lib/opsx/server/opsx.db`, `/etc/opsx/server/master.key`) and agent files (`/var/lib/opsx/agent/state`, `/etc/opsx/agent/agent.yaml`, `/etc/opsx/agent/pki/node.crt`) under a temp root.
  - Run `UninstallAgent(UninstallOptions{PurgeData: true, ...})` and assert server DB, TSDB, and `master.key` remain intact.
  - Run `UninstallServer(UninstallOptions{PurgeData: true, ...})` and assert agent config/PKI remain intact.

- [ ] **Step 2: Separate default directories cleanly**
  - Server:
    - `DefaultServerDataDir = "/var/lib/opsx/server"`
    - `DefaultServerConfigDir = "/etc/opsx/server"` (master key `/etc/opsx/server/master.key`)
  - Agent:
    - `DefaultAgentDataDir = "/var/lib/opsx/agent"` (instead of parent `/var/lib/opsx`)
    - `DefaultAgentConfigDir = "/etc/opsx/agent"` (or keep legacy `/etc/opsx/agent.yaml` fallback on read while `UninstallAgent` ONLY removes explicit agent paths `agent.yaml`, `policy.yaml`, `pki/`, `agent/` rather than `os.RemoveAll("/etc/opsx")`).
  - **Backward-compatibility guard:** In `UninstallAgent`, if `ConfigDir == "/etc/opsx"`, explicitly remove only agent-owned files (`agent.yaml`, `policy.yaml`, `pki`) and never delete `master.key` or `server/`. Similarly, `UninstallServer` never deletes `agent.yaml`, `policy.yaml`, `pki/`, or `agent/`.
  - Update `internal/sshtunnel/bootstrap.go` and `internal/cli/agent.go` to keep agent install/join/uninstall paths consistent.

- [ ] **Step 3: Run tests and commit**
  Run: `go test -count=1 ./internal/install/... ./internal/cli/... ./internal/sshtunnel/... ./internal/agent/...`
  Commit: `fix(install): isolate server and agent data/config paths so --purge-data cannot wipe co-located control plane`

---

### Task 3: Remove Duplicate `opsx-agent exec` Subcommand & Fix Policy-Absent Fallback

**Files:**
- Modify: `cmd/opsx-agent/main.go`
- Modify: `cmd/opsx-agent/exec.go` (or consolidate into `internal/cli/agent.go`)
- Test: `internal/cli/agent_exec_test.go` (create)

- [ ] **Step 1: Write failing test in `internal/cli/agent_exec_test.go`**
  - Construct root command via `cli.NewAgentCommand()` and verify there is **exactly one** subcommand with `Name() == "exec"`.
  - Verify `--socket` and `--config` flags are both registered on that single `exec` subcommand.
  - Verify when `cfg.PolicyFile` does not exist on disk, `exec` resolves the policy path via `execd.LoadedPolicyPath(cfg.PolicyFile)` (empty string → default `collect-only` fallback instead of `ENOENT` denying every step).

- [ ] **Step 2: Consolidate `exec` subcommand into one implementation**
  - Move `--socket` support and `execd.LoadedPolicyPath(cfg.PolicyFile)` into `newAgentExecCommand()` in `internal/cli/agent.go:221-244` (or remove `newAgentExecCommand()` from `NewAgentCommand()` and keep `cmd/opsx-agent/exec.go` — prefer keeping one canonical implementation in `internal/cli/agent.go` and removing `cmd/opsx-agent/exec.go` + `cmd.AddCommand(newExecCommand())` from `cmd/opsx-agent/main.go:26` so tests and binary share the exact same Cobra tree).

- [ ] **Step 3: Run tests and commit**
  Run: `go test -count=1 ./cmd/... ./internal/cli/... ./internal/agent/...`
  Commit: `fix(agent): remove duplicate exec subcommand and preserve --socket and policy-absent fallback`

---

### Task 4: Fix SSH Compose `-p`/`-f` Targeting & Tighten Destructive Path Guards

**Files:**
- Modify: `internal/sshdeploy/compose.go`
- Modify: `internal/sshdeploy/client.go`
- Modify: `internal/sshdeploy/driver_test.go`
- Modify: `internal/api/ssh_nodes.go`
- Modify: `internal/api/deployments.go`
- Modify: `internal/api/deliver.go`

- [ ] **Step 1: Write failing tests in `internal/sshdeploy/driver_test.go` and `internal/api/ssh_nodes_test.go`**
  - Verify `ComposeStatus`, `ComposeLogs`, `ComposeAction` (`start`/`stop`/`restart`/`uninstall`), and `RollbackCompose` pass `-p <project>` (when provided) and `-f <composeFile>` (auto-detected or explicitly passed), so a `target_dir` whose basename differs from `instance` still targets the exact same Compose project.
  - Verify `validateRemotePath("/")`, `validateRemotePath("/etc")`, `validateRemotePath("/var")`, `validateRemotePath("/usr")`, `validateRemotePath("/opt")` (for uninstall target) and `validateDeployRoot("/")` are rejected.

- [ ] **Step 2: Pass project name (`instance`) and compose file through SSH Compose methods**
  - Update `ComposeStatus`, `ComposeLogs`, `ComposeAction`, `RollbackCompose` in `internal/sshdeploy/compose.go:454-545` to accept `project string` (falling back gracefully only if empty) and `composeFile string` (resolving `docker-compose.yml` / `docker-compose.yaml` / `compose.yml` / `compose.yaml` or `.opsx-compose-meta` written during deploy/push).
  - Persist project name & relative compose file in a lightweight `<instanceDir>/.opsx-meta` (or pass `dn.Instance` / `dep.Name` from `internal/api/deployments.go:924,1463,1645`).
  - Update `validateDeployRoot` (`internal/api/ssh_nodes.go:332-347`) to forbid `"/"` and top-level system directories (`/bin`, `/boot`, `/dev`, `/etc`, `/lib`, `/proc`, `/root`, `/run`, `/sbin`, `/sys`, `/usr`, `/var`).
  - Add `validateRemovableInstanceDir(dir)` in `internal/sshdeploy/compose.go` before `rm -rf` in `ComposeAction(..., "uninstall", true)` requiring an absolute clean path with depth `>= 2` and not equal to a system root.

- [ ] **Step 3: Run tests and commit**
  Run: `go test -count=1 ./internal/sshdeploy/... ./internal/api/... ./internal/deliver/...`
  Commit: `fix(sshdeploy): pass compose project/file on status, lifecycle actions, and rollback; harden uninstall path guard`

---

### Task 5: Fix Built-In Template Escaping, Redis Systemd Password, IPv6/Empty Bind & Secret Annotations

**Files:**
- Modify: `internal/server/builtin/templates/mysql-compose.yml.tmpl`
- Modify: `internal/server/builtin/templates/postgres-compose.yml.tmpl`
- Modify: `internal/server/builtin/templates/redis-compose.yml.tmpl`
- Modify: `internal/server/builtin/templates/daemon.json.tmpl`
- Modify: `internal/server/builtin/templates/redis.conf.tmpl`
- Modify: `internal/server/builtin/{mysql,postgres,redis}.yaml`
- Modify: `internal/render/render.go` (add `composeEscape` helper if needed for `$` → `$$`)
- Test: `internal/server/builtin/builtin_test.go`

- [ ] **Step 1: Write failing tests in `internal/server/builtin/builtin_test.go`**
  - Render `mysql`, `postgres`, `redis` Compose templates with hostile passwords containing `"`, `\`, `$HOME`, `$$`, and whitespace; parse resulting YAML with `yaml.v3` and verify exact uncorrupted values and zero injected keys/args.
  - Render `mysql`, `postgres`, `redis` with `bind: ""`, `bind: "0.0.0.0"`, `bind: "::"`, `bind: "::1"` and assert valid Docker Compose port specs (`"3306:3306"`, `"[::1]:3306:3306"`) and valid `health.readiness.tcp.addr` (`"[::1]:3306"` via `hostport` or bracket helper).
  - Render `templates/redis.conf.tmpl` with `password: "s3cr\"et"` and assert `requirepass` is emitted properly (and omitted only when password is empty, with `protected-mode yes` when password is set or bound to loopback).
  - Render `templates/daemon.json.tmpl` with special characters and assert `json.Valid(...) == true`.

- [ ] **Step 2: Fix templates and built-in schemas**
  - Add a `composeQuote` (escapes `$` → `$$` then JSON/YAML-quotes) or use `toJson` + `$` escaping in `internal/render/render.go` and apply across `mysql-compose.yml.tmpl`, `postgres-compose.yml.tmpl`, `redis-compose.yml.tmpl`, `daemon.json.tmpl`.
  - Fix port binding formatting in Compose templates when `bind` is `""` / `"0.0.0.0"` / `"::"` vs IPv4 vs IPv6 (wrap IPv6 in `[...]`).
  - Fix `health.readiness.tcp.addr` in `mysql.yaml`, `postgres.yaml`, `redis.yaml` to bracket IPv6 bind addresses.
  - Update `redis.conf.tmpl` to emit `requirepass` when `.Params.password` is non-empty and set `protected-mode yes` when appropriate.
  - Add `secret: true` (or `format: password` matching schema spec) to `root_password` (`mysql.yaml`), `password` (`postgres.yaml`, `redis.yaml`).

- [ ] **Step 3: Run tests and commit**
  Run: `go test -count=1 ./internal/render/... ./internal/server/builtin/...`
  Commit: `fix(builtin): escape template params safely, wire Redis systemd requirepass, and fix IPv6/empty bind ports`

---

### Task 6: Resolve Broken UI Features (Agent Batch Upgrade & Vendor Assist) + Clean Orphaned Terminal Remnants

**Files:**
- Modify: `internal/api/agentupgrade.go`, `internal/server/server.go`, `internal/cli/server.go`
- Modify: `internal/api/vendor.go`, `internal/auth/vendor.go`
- Modify: `web/src/pages/Nodes.tsx`, `web/src/pages/Users.tsx`, `web/src/pages/Approvals.tsx`, `web/package.json`
- Modify: `internal/cli/agent.go`

> **Product Decision (confirmed 2026-12-29 — Option A: 补全):**
> - **Agent Batch Upgrade:** Wire real remote binary staging + dynamic node resolution into `AgentUpgrader` so `POST /api/v1/agents/upgrade` works end-to-end in production.
> - **Vendor Assist Accounts:** Wire an audit-backed `auth.Recorder` into `api.VendorRecorder` (since Web Terminal is intentionally disabled) so `POST /api/v1/vendor-accounts` works end-to-end with mandatory approval, TOTP, expiry, and audit trail.

- [ ] **Step 1: Wire real Agent Batch Upgrade backend (`internal/api/agentupgrade.go`, `internal/server/server.go`, `internal/cli/server.go`)**
  - Update `AgentUpgrader` to resolve target nodes dynamically from `st.ListNodes(ctx)` (filtering `access_mode == "agent"` and `status == "online"`, or explicit requested node IDs) when static `nodes` are not injected by unit tests.
  - Implement remote staging via existing agent/SSH transport (pushing verified `opsx-agent-linux-<arch>` binary for each node's arch and staging upgrade cleanly) with unit tests verifying real production wiring.

- [ ] **Step 2: Wire audit-backed `VendorRecorder` (`internal/api/vendor.go`, `internal/server/server.go`)**
  - Implement a store/audit-backed `auth.Recorder` that records vendor session open/append/close events into the tamper-evident audit log, and wire it as default `VendorRecorder` at server startup so `POST /api/v1/vendor-accounts` succeeds once approved and records every lifecycle event.
  - Add API test verifying end-to-end vendor account creation + login TOTP/expiry enforcement.

- [ ] **Step 3: Clean stale Web Terminal remnants**
  - Remove unused `@xterm/xterm` and `@xterm/addon-fit` from `web/package.json` (and lockfile).
  - Update `web/src/pages/Approvals.tsx:22,40` label for `terminal.open` from `'打开终端'` to `'端口转发 / 临时隧道'` (matching actual router usage).
  - Deprecate/remove misleading `--enable-terminal` help text in `internal/cli/agent.go:181-183,207`.

- [ ] **Step 4: Rebuild embedded UI, run tests and commit**
  Run:
  ```bash
  cd web && npm run build && npx tsc --noEmit
  cd .. && go test -count=1 ./internal/api/... ./internal/auth/... ./internal/server/... ./internal/cli/...
  ```
  Commit: `fix(ui,api): resolve broken agent-upgrade and vendor-account flows and clean obsolete terminal remnants`

---

## Phase 2: P1 Security, Reliability & Multi-Mode Edge Cases

### Task 7: Exclude SSH Agentless Nodes from `sweepOrphanedOnline`

**Files:**
- Modify: `internal/server/gateway.go:246-288`
- Test: `internal/server/gateway_test.go`

- [ ] **Step 1: Write failing test in `internal/server/gateway_test.go`**
  - Create an `AccessModeSSH` node with `StatusOnline` and `LastSeen = now - 5*time.Minute`, and an `AccessModeAgent` node with the same stale `LastSeen` and no live session.
  - Call `srv.sweepOrphanedOnline()`.
  - Assert the `agent` node transitions to `StatusOffline`, while the `ssh` node **remains `StatusOnline`**.

- [ ] **Step 2: Guard `sweepOrphanedOnline` in `internal/server/gateway.go`**
  Skip any node where `n.AccessMode == store.AccessModeSSH` (both in the initial loop check and the locked re-read `cur.AccessMode != store.AccessModeSSH`).

- [ ] **Step 3: Run tests and commit**
  Run: `go test -count=1 ./internal/server/...`
  Commit: `fix(server): exclude agentless SSH nodes from orphaned-online offline sweep`

---

### Task 8: Harden Agent Uninstall Certificate Revocation & Offline SSH Fallback

**Files:**
- Modify: `internal/server/gateway.go:65-86`
- Modify: `internal/api/ssh_nodes.go:1303-1411`
- Modify: `internal/store/nodes.go` (if needed for cert serial check)
- Test: `internal/server/gateway_test.go`, `internal/api/ssh_nodes_test.go`

- [ ] **Step 1: Write failing tests**
  - In `internal/server/gateway_test.go`: enroll a node with cert serial `S1`, clear `cert_serial` / switch `access_mode` to `ssh` (simulating `uninstall-agent` with `delete_node=false`), then attempt to reconnect with the old mTLS cert `S1`. Expect `403 Forbidden` (`"node revoked"` / `"certificate revoked"`).
  - In `internal/api/ssh_nodes_test.go`: test `POST /api/v1/nodes/{id}/uninstall-agent` when the agent session is offline and the node has valid SSH config; verify it executes the SSH fallback uninstall (`systemctl disable --now opsx-agent` + remove unit/binary + optional purge) before flipping DB `access_mode` to `ssh`, and returns an error (leaving DB unchanged) if neither Agent nor SSH succeeds (unless `force: true` is explicitly passed).

- [ ] **Step 2: Enforce `cert_serial` and `access_mode` on agent mTLS admission**
  In `internal/server/gateway.go:65-86`:
  - Read `node, err := s.store.GetNode(ctx, nodeID)`.
  - Reject with `403 Forbidden` if `node.AccessMode == store.AccessModeSSH`, `node.CertSerial == ""`, or `cert.SerialNumber.Text(16)` does not match `node.CertSerial` (case-insensitive normalized hex).

- [ ] **Step 3: Add SSH fallback & honest error handling in `uninstallAgentHandler`**
  In `internal/api/ssh_nodes.go:1303-1411`:
  - Pass `MasterKey` / SSH dialer into `uninstallAgentHandler`.
  - When agent task dispatch fails because the agent is offline, attempt SSH-based uninstall using stored or one-shot SSH credentials (removing `/etc/systemd/system/opsx-agent.service`, `/opt/opsx/bin/opsx-agent`, and agent-only config/data when `purge=true`).
  - If both Agent and SSH fail and `req.Force` is false, return `502`/`409` without silently switching DB state to `ssh`.

- [ ] **Step 4: Run tests and commit**
  Run: `go test -count=1 ./internal/server/... ./internal/api/...`
  Commit: `fix(security): reject revoked/stale agent cert serials in gateway and add SSH fallback for agent uninstall`

---

### Task 9: Close RBAC, Node-Scope & Delivery-Policy Bypasses

**Files:**
- Modify: `internal/api/tasks.go:234-367`
- Modify: `internal/api/router.go:366-392`
- Modify: `internal/api/baseline.go:197-245`
- Modify: `internal/api/store_submissions.go:491-533`
- Modify: `internal/api/deployments.go:1376-1546`
- Modify: `internal/api/products.go`, `internal/api/configgroups.go`, `internal/api/drift.go`
- Test: `internal/api/rbac_scope_test.go` (create)

- [ ] **Step 1: Write failing authorization & policy regression tests in `internal/api/rbac_scope_test.go`**
  - Scoped `ops` user (group `staging`) cannot `GET /api/v1/tasks/{prodTaskID}`, cannot see prod tasks in `GET /api/v1/tasks`, and cannot `POST /api/v1/tasks/{prodTaskID}/cancel` (expects `404`/`403`).
  - `auditor` cannot `GET /api/v1/alert-channels`, `GET /api/v1/alert-silences`, or `GET /api/v1/baseline/params` (expects `403`); scoped user cannot query out-of-scope `node_id` on `baseline/params`.
  - Session with `Purpose == "enroll"` (incomplete TOTP enrollment) is rejected (`403`) on `/api/v1/store/submissions`, `/api/v1/store/spec`, and `/mcp`.
  - When `allowed_delivery_modes` excludes `"direct"`, `POST /api/v1/deployments/{id}/actions` returns `403`.
  - `POST /api/v1/deployments/{id}/actions` with `action: "uninstall"` enforces `authorizeChange` and `requireReadyApproval(..., "deployment.delete", ...)`.

- [ ] **Step 2: Apply authorization and policy checks across all identified handlers**
  - `internal/api/tasks.go`: filter `listTasksHandler` by `hideOutOfScope` (via node lookup) and guard `getTaskHandler` / `cancelTaskHandler`.
  - `internal/api/router.go` & `internal/api/baseline.go`: add `requireAction` on `alert-channels`, `alert-silences`, and `baseline/params`, plus `hideOutOfScope` in `baselineParamsHandler`.
  - `internal/api/store_submissions.go`: reject `sess.Purpose == "enroll"` and enforce session idle timeout inside `authenticateStoreSubmitter`.
  - `internal/api/deployments.go`: enforce `isDeliveryModeAllowed(ctx, st, "direct")`, `authorizeChange`, and (for `uninstall`) `requireReadyApproval(..., "deployment.delete", ...)` in `deploymentActionHandler`.
  - `internal/api/products.go`, `internal/api/configgroups.go`, `internal/api/drift.go`: enforce `isDeliveryModeAllowed(ctx, st, "direct")` on remote-apply/overwrite endpoints.

- [ ] **Step 3: Run tests and commit**
  Run: `go test -count=1 ./internal/api/...`
  Commit: `fix(authz): enforce node scope on tasks/baseline, requireAction on alerts, enroll check on store/MCP, and delivery/change gates on actions`

---

### Task 10: Harden SSH Preflight (Split Stderr) & Bastion Timeouts + TOFU Pinning

**Files:**
- Modify: `internal/sshdeploy/preflight.go`
- Modify: `internal/sshdeploy/client.go`
- Modify: `internal/sshdeploy/driver_test.go`
- Modify: `internal/store/nodes.go` + migration `0038_ssh_jump_host_key_fp.sql` (or reuse existing column if already present — inspect schema first!)
- Modify: `internal/api/ssh_nodes.go`

- [ ] **Step 1: Write failing tests in `internal/sshdeploy/driver_test.go`**
  - Mock remote command that prints `sudo: unable to resolve host app-01\n` to stderr while stdout is empty/valid; verify `probePortFree`, `probeDockerReady`, `probeDiskFree`, `probeConflicts`, `probeClock`, `probeHTTP`, `probeKernel`, `probeCgroup` all parse stdout cleanly and succeed.
  - Verify `probePortFree` fails (returns `OK: false` with actionable message) when neither `ss` nor `netstat` is present.
  - Verify Bastion `Dial` honors `ctx` cancellation / timeout even when target port blackholes TCP or hangs during SSH handshake, and returns observed jump-host fingerprint (`JumpObservedFP`).

- [ ] **Step 2: Fix stderr mixing & missing tool handling in `internal/sshdeploy/preflight.go`**
  - Use `runPrivSplit` / `execSplit` in all probe functions so only `stdout` is parsed and `stderr` is kept for error diagnostics.
  - Update `probePortFree` command to emit a sentinel (e.g. `OPSX_NO_PORT_TOOL`) or exit non-zero when neither `ss` nor `netstat` exists, returning `false, "port_free: target host lacks ss and netstat"`.

- [ ] **Step 3: Fix Bastion timeouts & Jump HostKey TOFU in `internal/sshdeploy/client.go`**
  - Wrap `jumpClient.Dial("tcp", addr)` and target `ssh.NewClientConn(tunConn, ...)` in a context-aware goroutine that closes `jRaw`/`tunConn` when `ctx.Done()` or `dialTimeout` fires, preventing indefinite hangs.
  - Capture observed jump-host SHA-256 fingerprint in `jHostKeyCB`, return it on `Client` (e.g. `JumpHostKeyFP()`), and TOFU-pin it in `testSSHNodeHandler` / `ssh_nodes.go` alongside target `HostKeyFP`.

- [ ] **Step 4: Run tests and commit**
  Run: `go test -count=1 ./internal/sshdeploy/... ./internal/api/... ./internal/store/...`
  Commit: `fix(sshdeploy): split preflight stdout/stderr, enforce bastion dial/handshake timeouts, and TOFU-pin jump host keys`

---

### Task 11: Fix Version Ledger Consistency, Complete Rollback Snapshots & Delivery Script Reliability

**Files:**
- Modify: `internal/api/deploy.go`
- Modify: `internal/sshdeploy/compose.go`
- Modify: `internal/deliver/bundle.go`
- Modify: `internal/deliver/push.go`
- Modify: `internal/api/deliver.go`
- Test: `internal/api/deploy_test.go`, `internal/deliver/deliver_test.go`, `internal/sshdeploy/driver_test.go`

- [ ] **Step 1: Write failing tests**
  - Failed SSH connect/preflight/compose-up or failed Agent preflight must NOT overwrite `deployments.package_id` or `deployment_nodes.current_version` / `previous_version` of an already-installed instance.
  - `sshdeploy.DeployCompose` + `RollbackCompose` restores both `docker-compose.yml` AND `shared/` config files (e.g. `shared/default.conf`) and `.env`.
  - Offline `deliver/bundle.go` `rollback.sh` restores `shared/` configs and updates/re-verifies `SHA256SUMS` cleanly so a subsequent `./upgrade.sh` succeeds.
  - Generated `install.sh` / `upgrade.sh` exits non-zero when readiness health check times out (and bounds `/dev/tcp` probe with `timeout 3 bash -c ...` or `curl --max-time`).
  - `pushBundleHandler` builds the bundle staging dir **once** per arch (not twice) and removes stale `images/*.tar` on the remote host when pushing an upgraded bundle.

- [ ] **Step 2: Fix `recordInstalledApp` timing in `internal/api/deploy.go`**
  - For Agent deploys (`deployToNode:889`): do not call `recordInstalledApp` when `t.Status == "failed"` (preflight failure), or record version transitions only upon task success (or store `pending_version` and commit `current_version`/`previous_version` on success).
  - For SSH deploys (`deployToSSHNode:1645`): move `recordInstalledApp` inside `runSSHDeployTask` **after** `DeployCompose` succeeds (keep lightweight task record creation before launch, without mutating existing deployment version metadata on failure).

- [ ] **Step 3: Fix rollback snapshots & generated scripts**
  - `internal/sshdeploy/compose.go:151-155,542`: snapshot top-level compose files, `.env` (if present), and `shared/` into `.opsx-prev`, and restore them atomically on `RollbackCompose`.
  - `internal/deliver/bundle.go:631-662,717-734,869-873`:
    - Return non-zero from `check_health` on readiness timeout (allow `--skip-health` opt-out for operators).
    - Wrap `/dev/tcp` check with `timeout 3` (also in `internal/sshdeploy/compose.go:327`).
    - Snapshot `shared/` + `.env` in `snapshot_backup`, and refresh or exclude runtime-mutated state from `SHA256SUMS` in `rollback.sh`.
  - `internal/api/deliver.go:455-540` & `internal/deliver/push.go:59-70`: reuse the single staged directory per arch instead of rebuilding per node, and prune stale `images/*.tar` not in the new bundle's `images/` manifest after successful upload.

- [ ] **Step 4: Run tests and commit**
  Run: `go test -count=1 ./internal/api/... ./internal/sshdeploy/... ./internal/deliver/...`
  Commit: `fix(deliver,deploy): avoid version ledger corruption on failed deploy, complete rollback snapshots, and eliminate double push staging`

---

### Task 12: Harden OCI Pull Integrity & Secret Hygiene

**Files:**
- Modify: `internal/storebundle/oci.go`
- Modify: `internal/storebundle/oci_test.go` (create or extend)
- Modify: `internal/api/registries.go:391-421`
- Modify: `internal/deploy/compose.go:167`, `internal/deliver/bundle.go:254`, `internal/sshdeploy/compose.go:172`
- Modify: `internal/api/deliver.go:714-728`, `internal/api/ssh_nodes.go:60-65,725-792,957`, `internal/api/deployments.go:1058-1068`

- [ ] **Step 1: Write failing tests**
  - `OCIPuller.PullToDockerTar`:
    - Rejects corrupted config/layer blobs whose SHA-256 doesn't match manifest digest.
    - Rejects single-arch manifest whose config `architecture` mismatches requested `targetArch`.
    - Handles digest-pinned refs (`repo@sha256:...`) without emitting invalid `RepoTags` in `manifest.json`.
    - Deduplicates repeated layer digests so no duplicate `<hex>/layer.tar` tar headers are written.
    - Parses `WWW-Authenticate` with comma-separated `scope="repository:a/b:pull,push"` correctly and refuses sending Basic credentials over plaintext `http://` realm unless explicitly allowed (`insecure`).
  - Secret hygiene:
    - Rendered `docker-compose.yml` written with mode `0600`.
    - `collectOneShotSSHSecrets` and `testSSHNodeHandler` redact `JumpPassword`, `JumpPrivateKeyPEM`, `JumpPassphrase`; `redactRegistryError` also redacts base64 `user:password`.
    - `sshComposeQueryRequest` accepts jump credentials for ephemeral bastion nodes.
    - `updateSSHNodeHandler` clears `HostKeyFP` when `host` changes or `clear_host_key_fp: true`, allows updating jump fields without re-sending `jump_host`, and returns `500` (never silently wiping stored secrets) if `openNodeSSHSecret` fails.

- [ ] **Step 2: Implement OCI & secret fixes**
  - Update `internal/storebundle/oci.go` and `internal/api/registries.go` with digest verification, single-arch validation, `RepoTags` sanitization, layer deduplication, proper quoted-param `WWW-Authenticate` parser, and HTTPS realm check.
  - Change compose file mode from `0644` to `0600` in `internal/deploy/compose.go`, `internal/deliver/bundle.go`, `internal/sshdeploy/compose.go`.
  - Apply jump-secret redaction, `sshComposeQueryRequest` jump fields, and `updateSSHNodeHandler` fixes.

- [ ] **Step 3: Run tests and commit**
  Run: `go test -count=1 ./internal/storebundle/... ./internal/api/... ./internal/deploy/... ./internal/deliver/... ./internal/sshdeploy/...`
  Commit: `fix(oci,security): verify OCI digests/arch, enforce 0600 on compose files, and harden SSH jump/secret handling`

---

### Task 13: Fix SSH Task Cancellation, Graceful Shutdown, HA Orphan Recovery & Backup/Restore Safety

**Files:**
- Modify: `internal/api/deploy.go:213,1648-1695`
- Modify: `internal/api/deployments.go:591,669,802,876,1592`
- Modify: `internal/server/server.go:286,308,358,499-506,540,720-738,825,910-942`
- Modify: `internal/cli/server.go:559-562`
- Modify: `internal/backup/backup.go:66-120`
- Modify: `internal/backup/restore.go:254-281`
- Test: `internal/server/server_test.go`, `internal/backup/backup_test.go`, `internal/api/deploy_test.go`

- [ ] **Step 1: Write failing tests**
  - Cancelling an in-flight SSH deploy task via `POST /api/v1/tasks/{id}/cancel` cancels its context and keeps final task status `cancelled`.
  - `Server.Close()` drains HTTP servers via `Shutdown(ctx)` and waits for tracked background loops before closing `s.store` / `s.tsdb`.
  - Standby server acquiring HA leadership calls `RecoverOrphanSSHTasks`.
  - `opsx server --advertise ""` returns a clean error instead of panicking on `advertise[0]`.
  - Two backups created within the same second do not collide; `backup.Restore` performs stage-and-swap on the target filesystem so a copy error does not destroy the live DB.

- [ ] **Step 2: Implement reliability & operational fixes**
  - Register active SSH task cancel funcs in a thread-safe map on `task.Service` (or API deploy manager) wired into `cancelTaskHandler` and `Server.wg`.
  - Replace `httpSrv.Close()` / `agentHTTPSrv.Close()` with `Shutdown(ctx)` (e.g. 10s grace) and track `runAlerts`, `driftSvc`, `runInstanceBackups`, and async deploy goroutines in `s.wg`; use `s.ctx` in `alertInterval()`.
  - Call `RecoverOrphanSSHTasks` when transitioning to leader in `leaseLoop` (`internal/server/server.go:720-738`).
  - Use `o.MetaDSN` consistently (falling back to `os.Getenv("OPSX_META_DSN")`) in `server.New` (`server.go:286`).
  - Bound `io.ReadAll(http.MaxBytesReader(...))` on `deploy.go:213` and `deployments.go:591,802,1592`.
  - Guard `len(advertise) == 0` in `internal/cli/server.go:559-562`.
  - Fix mixed SSH+Agent deployments in `upgradeDeploymentHandler`/`rollbackDeploymentHandler` (`deployments.go:669,876`) so both SSH and Agent targets are processed rather than silently dropping SSH targets.
  - In `internal/backup/backup.go` & `restore.go`: add millisecond/random suffix to archive names, include `artifacts/` (or make configurable with default `true`), explicitly reject/warn on non-SQLite `OPSX_META_DSN` with clear instructions (`pg_dump`), and restore into `<dataDir>/.restore-staging` on the same filesystem before atomic rename swap (keeping `.pre-restore` backup until swap succeeds).

- [ ] **Step 3: Run tests and commit**
  Run: `go test -count=1 ./internal/server/... ./internal/api/... ./internal/backup/... ./internal/cli/...`
  Commit: `fix(server,backup): support SSH task cancel, graceful shutdown, HA orphan recovery, and atomic backup/restore`

---

## Phase 3: Release Engineering, Xinchuang/Air-Gapped Parity & Acceptance

### Task 14: Build System (`Makefile`), Version Injection, Binary Discovery Unification & CI

**Files:**
- Create: `Makefile`
- Create: `scripts/build-release.sh`
- Create: `.github/workflows/ci.yml`
- Modify: `internal/version/version.go`
- Modify: `internal/cli/server.go`, `internal/server/server.go`, `internal/storebundle/bundle.go`, `internal/sshtunnel/bootstrap.go`

- [ ] **Step 1: Extend `internal/version/version.go`**
  Add `Commit = "unknown"` and `BuildDate = "unknown"` alongside `Version = "0.1.0-dev"`, and print all three in `opsx version` / `opsx-agent version`.

- [ ] **Step 2: Create `Makefile` and `scripts/build-release.sh`**
  - Targets:
    - `make ui`: `cd web && npm ci && npm run build` (syncs `internal/ui/dist`).
    - `make test`: `go vet ./... && go test ./... && cd web && npx tsc --noEmit`.
    - `make build`: builds local host `opsx` + `opsx-agent` with `-ldflags` injecting `Version`, `Commit`, `BuildDate`.
    - `make release VERSION=v0.1.0`: builds UI once, then cross-compiles `CGO_ENABLED=0 -buildvcs=false` for:
      - `linux/amd64` (`opsx-linux-amd64`, `opsx-agent-linux-amd64`)
      - `linux/arm64` (`opsx-linux-arm64`, `opsx-agent-linux-arm64`)
      - `linux/loong64` (`opsx-linux-loong64`, `opsx-agent-linux-loong64`)
      - optional `windows/amd64` (`opsx.exe`)
      and writes `bin/SHA256SUMS` + archives release bundles (`opsx-<version>-linux-<arch>.tar.gz` containing `opsx`, `opsx-agent`, and `README.txt`).

- [ ] **Step 3: Unify agent binary discovery & wire `StoreBundleBinDir`**
  - Add `--bin-dir` flag (env `OPSX_BIN_DIR`) to `opsx server` and pass it into both `api.RouterOptions.StoreBundleBinDir` and `sshtunnel.ResolveAgentBinary`.
  - Make `storebundle.resolveOpsxBinaries` search the exact same locations as `sshtunnel.ResolveAgentBinary` (`$OPSX_AGENT_BIN_DIR`, `<dataDir>/agent-binaries/`, `<exeDir>/`, `bin/`).

- [ ] **Step 4: Add `.github/workflows/ci.yml`**
  Run Go vet + Go tests, frontend `npm ci` + `tsc --noEmit` + `npm run build`, embedded UI freshness check, and `linux/{amd64,arm64,loong64}` cross-compile verification on PRs and pushes to `main`.

- [ ] **Step 5: Verify release build across all 3 Linux architectures and commit**
  Run: `make test && make release VERSION=0.1.0-rc.1`
  Verify `bin/opsx-linux-amd64`, `bin/opsx-linux-arm64`, `bin/opsx-linux-loong64` and matching `opsx-agent-linux-*` all exist with matching `version` output and `SHA256SUMS`.
  Commit: `build: add Makefile, multi-arch release script with version ldflags, unified bin discovery, and GitHub CI`

---

### Task 15: Xinchuang (openEuler / Kylin V10 / ARM64 / Loong64) & Air-Gapped Docker/Builtin Parity

**Files:**
- Modify: `internal/sshdeploy/compose.go:580-645`
- Modify: `internal/agent/task/docker_install.go:177-189`
- Modify: `internal/api/deploy.go:1515-1610`
- Modify: `internal/server/builtin/docker.yaml`
- Modify: `internal/server/builtin/{mysql,redis,nginx,postgres}.yaml`
- Modify: `internal/server/builtin/{mysql,redis}.lock.yaml`
- Test: `internal/sshdeploy/driver_test.go`, `internal/server/builtin/builtin_test.go`

- [ ] **Step 1: Fix online Docker installation for openEuler / Kylin V10 / Rocky / Ubuntu / Debian**
  - In both `internal/sshdeploy/compose.go:580-645` and `internal/agent/task/docker_install.go:177-189`:
    - Inspect `/etc/os-release` (`ID`, `ID_LIKE`, `VERSION_ID`).
    - For `openEuler` / `kylin` / `uos`, map RPM repo baseurl properly (e.g. distro native repo or `centos/8` / `centos/9` compatible releasever rather than broken raw `$releasever`), or fall back cleanly with a clear message instructing offline static tarball install on `loong64`/unsupported distros.
    - Pass `registry_mirrors`, `log_max_size`, and `log_max_file` parameters from `docker.yaml` into `InstallDockerOnline` when rendering `/etc/docker/daemon.json` (instead of hardcoding `100m`/`3` and dropping mirrors).

- [ ] **Step 2: Enable offline Docker tarball installation over SSH**
  - Remove the hard rejection of `install_mode: offline` for SSH nodes in `internal/api/deploy.go:1521-1524`.
  - Implement `InstallDockerOffline` in `internal/sshdeploy/compose.go`: upload verified `docker-<ver>-<arch>.tgz` (hash-skip + `.part` atomic rename), extract binaries to `/usr/local/bin`, install `docker.service` / `containerd.service` + `/etc/docker/daemon.json`, enable & start Docker.
  - Align `internal/server/builtin/docker.yaml` version to a real upstream Docker static release (e.g. `27.5.1` or `28.0.x`) and document exact offline tarball naming & import command.

- [ ] **Step 3: Clarify & fix built-in middleware platform/lock matrix**
  - Verify `mysql.lock.yaml` & `redis.lock.yaml` either ship valid `amd64` + `arm64` entries or leave `artifacts: {}` for offline import (matching `docker.yaml` / `postgres.yaml` / `nginx.yaml`), rather than failing mysteriously on `arm64` systemd deploys.
  - For `linux/loong64`: document supported runtimes per middleware clearly, and add `linux/loong64` where native/compose artifacts are verified (per D-38: `postgres`, `redis`, `nginx`).
  - Also review `internal/server/builtin/mysql.yaml` systemd `--initialize-insecure` comment/behavior so production deployments do not initialize root with an empty password.

- [ ] **Step 4: Run tests and commit**
  Run: `go test -count=1 ./internal/sshdeploy/... ./internal/agent/task/... ./internal/api/... ./internal/server/builtin/...`
  Commit: `feat(xinchuang): adapt Docker installer for openEuler/Kylin, support SSH offline Docker install, and honor daemon.json params`

---

### Task 16: Customer Documentation, E2E Expansion & Real-Linux Acceptance Regression

**Files:**
- Create: `README.md`
- Create: `CHANGELOG.md`
- Create: `docs/operations/production-deployment-guide.md`
- Modify: `docs/acceptance/e2e-linux-checklist.md`
- Modify: `web/e2e/opsx.spec.ts`

- [ ] **Step 1: Create root `README.md` and `CHANGELOG.md`**
  - `README.md`: project overview, architecture diagram, supported OS/arch matrix (`amd64`/`arm64`/`loong64`), quickstart (`opsx install`, `opsx server`), 3 delivery modes summary, build-from-source commands (`make`), security model highlights, license (`Apache-2.0`).
  - `CHANGELOG.md`: summarize `v0.1.0` capabilities and known limitations (e.g. 国密 SM2/3/4 on-demand, MySQL external service TCP-only check due to MPL-2.0).

- [ ] **Step 2: Create `docs/operations/production-deployment-guide.md`**
  Cover end-to-end customer field operations:
  1. Hardware/OS prerequisites & port matrix (`443`/`8443` Web, `8444` Agent mTLS, `22` SSH).
  2. Fresh online & air-gapped installation (`opsx install --advertise ...`, `master.key` `0600` offline backup, formal TLS cert & hot reload, reverse proxy `--trusted-proxies`).
  3. Co-located vs dedicated control plane deployment & resource limits.
  4. Multi-arch `opsx-agent` binary placement (`/var/lib/opsx/server/agent-binaries/`).
  5. Upgrade SOP & backup/restore drill SOP (including `POST /api/v1/audit/verify`).
  6. Troubleshooting playbook (preflight failures, Bastion/TOFU reset, offline image loading, HIDS/sudo alerts).

- [ ] **Step 3: Sync `docs/acceptance/e2e-linux-checklist.md`**
  Fix all 4 drifts found in the audit:
  - Line 22: change `--data-dir /var/lib/opsx` → `--data-dir /var/lib/opsx/server` (and `--master-key-file /etc/opsx/server/master.key`).
  - Line 77: change `ls /usr/local/bin/opsx-agent` → `ls /opt/opsx/bin/opsx-agent`.
  - Line 89: sync UI mode labels (`标准` / `全部（含高级配置）`).
  - Add explicit acceptance items for `opsx install` systemd start, co-located agent uninstall non-destruction, and openEuler/Kylin Docker install.

- [ ] **Step 4: Expand `web/e2e/opsx.spec.ts` and fix macOS binary lookup**
  - Update `resolveOpsxBinary()` (`web/e2e/opsx.spec.ts:27-35`) to check `bin/opsx-darwin-arm64` / `bin/opsx` on macOS.
  - Add Playwright E2E coverage for: delivery policy toggle (`allowed_access_modes` / `allowed_delivery_modes`), offline delivery bundle export download, backup trigger + audit chain verification, and verifying no broken 400/409 buttons remain in UI.

- [ ] **Step 5: Execute real-Linux E2E regression & tag release**
  - Run full `make test`, `make release VERSION=0.1.0`, and `cd web && npx playwright test`.
  - Execute every scenario in `docs/acceptance/e2e-linux-checklist.md` on Host A (Ubuntu/Rocky or Kylin/openEuler, non-root sudo) and Host B (isolated air-gapped host behind Bastion).
  - Commit docs & E2E updates: `docs: add README, CHANGELOG, production deployment guide, and sync E2E checklist/tests`.
  - Once all acceptance boxes pass, tag `v0.1.0`.

---

## Execution Tracking Summary

| Phase | Tasks | Priority | Gate Criteria |
|---|---|---|---|
| **Phase 0** | Task 0 | Immediate | `go test ./...` + `go vet ./...` + `tsc` 100% green; clean working tree & worktrees |
| **Phase 1** | Tasks 1–6 | P0 Blocker | `opsx install` boots cleanly; co-located uninstall safe; `opsx-agent exec` unified; SSH compose `-p/-f` & templates safe; zero 100%-broken UI buttons |
| **Phase 2** | Tasks 7–13 | P1 High | SSH nodes stay online; revoked agents rejected; RBAC/policy watertight; Bastion/preflight/rollback/OCI/backup hardened |
| **Phase 3** | Tasks 14–16 | Release | `make release` builds all Linux arches with real version; openEuler/Kylin/offline verified; README + SOP + real-Linux E2E checklist passed |
