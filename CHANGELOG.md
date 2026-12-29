# Changelog

All notable changes to `opsx` are documented in this file.

## [Unreleased] / v0.1.0-rc.1

### Added
- **Multi-Mode App Delivery**: Agentless SSH direct Compose deploy, push-only distribution (`push_bundle`), and standalone air-gapped `.tar.gz` delivery bundle export (`export_bundle`) with `install.sh`, `upgrade.sh`, `rollback.sh`, `status.sh`, and `SHA256SUMS`.
- **Dual-Mode Node Management (`ssh` ↔ `agent`)**: Non-root `sudo`, ProxyJump Bastion tunneling with bounded timeouts and TOFU host-key pinning, seamless SSH-to-Agent bootstrap preserving `node_id`, and remote Agent uninstall with certificate serial revocation and SSH fallback.
- **Control-Plane Production Hardening**: Web TLS hot reload, `--trusted-proxies`, security headers, `/readyz`, orphan SSH task recovery (including HA leader acquisition), graceful HTTP shutdown, and atomic same-filesystem backup/restore (including `artifacts/`).
- **Remote Agent Batch Upgrade & Vendor Assist**: End-to-end `agent.upgrade` task module dispatched via mTLS `artifact.fetch` and audit-backed vendor session recorder.
- **Xinchuang & Air-Gapped Support**: Online Docker CE installer adapted for openEuler, Kylin V10, UOS, and Anolis; offline Docker static tarball installation over SSH; `Makefile` and `scripts/build-release.sh` producing `linux/{amd64,arm64,loong64}` release archives with `SHA256SUMS`.
- **Browser E2E Suite & CI**: Playwright E2E tests (`web/e2e/opsx.spec.ts`) and GitHub Actions CI workflow (`.github/workflows/ci.yml`).

### Security & Fixes
- Require and render `--advertise` in `opsx install` systemd unit; isolate co-located server (`/var/lib/opsx/server`, `/etc/opsx/server`) and agent (`/var/lib/opsx/agent`) directories so `--purge-data` never wipes sibling components.
- Remove duplicate `opsx-agent exec` registration and restore `--socket` + policy-absent fallback.
- Enforce node-group scope on tasks & baseline params, RBAC on alert channels/silences, TOTP enrollment checks on store/MCP endpoints, and delivery-mode/change-gate/approval checks on deployment lifecycle actions.
- Verify OCI config/layer SHA-256 digests and target architecture in `OCIPuller.PullToDockerTar`, enforce `0600` on rendered Compose files, escape built-in template parameters, and wire `requirepass` in Redis systemd config.
- Exclude agentless SSH nodes from `sweepOrphanedOnline` and preserve deployment version ledger when deploy/upgrade fails.

### Known Scope Notes
- National cryptography (`gm` SM2/SM3/SM4) remains an on-demand extension point (D-51).
- External MySQL service validation performs TCP reachability + SQL script generation (PostgreSQL performs full DB/privilege verification; see D-26).
