# Web Package Lifecycle, In-Platform Signing & Core CLI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver full-lifecycle application package management in the opsx web UI (artifacts, trusted keys, managed signing keys with Step-Up TOTP, single-package and offline-bundle import, safe deletion/overwrite protection, and a visual form+YAML package builder) together with matching core CLI commands (`opsx pkg keygen/sign/build`).

**Architecture:** Phase 1 closes the operational loop on existing control-plane services by adding SQLite migration `0034_signing_keys.sql`, reference-checked deletion/overwrite guards, MasterKey-sealed ed25519 signing keys gated by Step-Up TOTP (`auth.Verify` + `AdvanceTotpStep`), streaming 10 GiB upload endpoints for artifacts and offline bundles, and a 3-tab `Packages` page plus `Products` bundle import. Phase 2 introduces a shared `internal/pkgbuild` engine backing both `/api/v1/packages/{validate,build}` (with optional TOTP-gated signing) and `opsx pkg keygen/sign/build`, paired with a lossless form↔YAML `PackageBuilderModal` using the `yaml` npm package.

**Tech Stack:** Go 1.26 (`chi/v5`, `modernc.org/sqlite`, `cobra`, `go.yaml.in/yaml/v3`, `internal/crypto/seal`, `internal/auth`), React 18 + TypeScript + Ant Design + Axios + `yaml` (npm), embedded UI via `internal/ui/embed.go`.

**Spec:** `docs/specs/03-package-format.md`, `docs/specs/04-security-model.md`, `docs/specs/06-vendor-pipeline.md`, plus the design decisions settled in the 2026-11-24 grilling session (Q1–Q18).

## Global Constraints

- Package API group/version is fixed to `opsx.suaniao.tech/v1alpha1`; package ID format is `<name>-<version>-<revision>` with `revision >= 1`.
- Unsigned packages containing `scripts/` are **always** rejected regardless of `allow_unsigned_packages`.
- Managed signing private keys must be encrypted at rest via `seal.Seal` with `MasterKey` and context AAD `"opsx:signing-key:" + keyID`, and must never be returned in plaintext by any HTTP API.
- Every signing-key write (`POST/DELETE /api/v1/signing-keys`) and signing operation (`POST /api/v1/packages/sign`, signed `POST /api/v1/packages/build`) requires the caller to have TOTP enabled and provide a fresh 6-digit TOTP code verified via `auth.Verify` + `Store.AdvanceTotpStep`.
- Streaming upload limits: `10 GiB` (`10 << 30`) for artifacts (`POST /api/v1/artifacts`) and offline bundles (`POST /api/v1/bundles/import`), never buffered in memory; single `.opsx` archive stays capped at `256 MiB` (`256 << 20`).
- All new package/artifact/bundle/signing-key write endpoints use RBAC action `package.upload` and write audit entries; setting `allow_unsigned_packages` uses existing `PUT /api/v1/settings` (`user.manage`).
- Builtin packages (`trust == "builtin"`) cannot be deleted or overwritten; packages referenced by `deployments` or `adoptions` cannot be deleted or overwritten (`409`); packages that are the last remaining revision for a `product_bundles` component cannot be deleted (`409`); only orphan artifacts unreferenced by any `packages.lock` can be deleted (`409`).
- Frontend rules: no inline imports (top-of-file imports only); exhaustive `switch` with `never` check on TypeScript discriminated unions; no sidebar menu additions (keep 3 tabs inside `Packages.tsx` and bundle import inside `Products.tsx`).
- Every new API route must be documented in `internal/api/openapi.go` and pass `openapi_test.go`, `router_test.go`, and `rbac_test.go`.

## Review Focus

- **Streaming upload edge cases (0-byte, >10 GiB, duplicate content with new name):** 0-byte artifact upload returns `400`, uploads exceeding `10 GiB` abort streaming without OOM and return `413`/`400`, and duplicate SHA-256 content returns `200` with `deduplicated: true` while preserving existing metadata (pinned in Task 3).
- **Step-Up TOTP replay & unenrolled user bypass:** Reusing the same 6-digit TOTP code within the same 30s window for two signing calls returns `401` on the second call via atomic `AdvanceTotpStep`; an admin without TOTP enrolled receives `403` with guidance to bind TOTP in Personal Security (pinned in Task 4).
- **Product-bundle multi-revision delete boundary:** When a registered `product_bundles` component requires `myapp@1.0.0` and both `myapp-1.0.0-1` and `myapp-1.0.0-2` exist, deleting one succeeds (`204`), whereas deleting the last remaining revision returns `409` naming the bundle (pinned in Task 1).
- **`/api/v1/artifacts` routing split vs. mTLS agent download & admin security:** Agent mTLS `GET /api/v1/artifacts/<sha256>` continues returning `200` without an admin session, while unauthenticated or `reader`-role `POST /api/v1/artifacts` and `DELETE /api/v1/artifacts/<sha256>` are rejected with `401`/`403` through the full admin middleware chain (pinned in Task 3).
- **`pkgbuild` path traversal / unsigned-scripts guard & lossless form↔YAML round-trip:** Path entries escaping `templates/` or `scripts/` (e.g., `../x`, `templates/../scripts/a.sh`) and unsigned `mode: "import"` with `scripts/*` are rejected with `400`; editing basic fields in the UI form preserves hand-authored `requires`/`gateway`/`metrics`/`siteKey` in YAML, and invalid YAML syntax blocks switching back to form with line error (pinned in Tasks 7, 8, and 10).

---

## File Structure

### Phase 1 — Backend & Web Operational Loop + In-Platform Signing
- Create: `internal/store/migrations/0034_signing_keys.sql` — `signing_keys` table schema.
- Create: `internal/store/signing_keys.go` + `internal/store/signing_keys_test.go` — signing key CRUD.
- Modify: `internal/store/packages.go` + `internal/store/packages_test.go` — `DeletePackage`, `PackageUsage` reference queries (`deployments`, `adoptions`, `product_bundles`), `ArtifactReferrers`.
- Modify: `internal/store/artifacts.go` + `internal/store/artifacts_test.go` — `DeleteArtifactMeta`.
- Modify: `internal/artifact/service.go` + `internal/artifact/service_test.go` — `Service.Delete`, `Service.Put` dedup indicator (`PutWithStatus` or return `created bool` via helper).
- Create: `internal/pkgsign/seal.go` + `internal/pkgsign/seal_test.go` — ed25519 keygen, PKCS8 private / PKIX public PEM codecs, `MasterKey` envelope seal/open.
- Modify: `internal/pkgimport/import.go` + `internal/pkgimport/import_test.go` — dynamic `allowUnsignedFn`, `ErrPackageProtected` overwrite guard (`builtin` / in-use).
- Modify: `internal/api/settings.go` + `internal/api/settings_test.go` — `allow_unsigned_packages` setting default & boolean validator.
- Modify: `internal/api/totp.go` — export package-internal helper `verifyStepUpTOTP`.
- Create: `internal/api/signing_keys.go` + `internal/api/signing_keys_test.go` — `/signing-keys` CRUD & `POST /packages/sign` with Step-Up TOTP.
- Modify: `internal/api/packages.go` + `internal/api/packages_test.go` — `GET /packages/{id}` (`templates`, `used_by`), `DELETE /packages/{id}`, `POST /packages/import` overwrite guard, streaming `POST /artifacts`, `DELETE /artifacts/{sha256}`, streaming `POST /bundles/import`.
- Modify: `internal/api/router.go`, `internal/api/middleware.go`, `internal/api/openapi.go`, `internal/server/server.go`, `internal/server/packages_test.go` — route wiring, ServeMux `/api/v1/artifacts` split, dynamic importer initialization, audit map, OpenAPI spec.
- Modify: `web/src/api/client.ts`, `web/src/pages/Settings.tsx`, `web/src/pages/Audit.tsx`, `web/src/pages/Products.tsx`, `web/src/pages/Packages.tsx`.

### Phase 2 — Shared Package Builder, Visual Wizard & Core CLI
- Modify: `internal/render/context.go` + `internal/render/render_test.go` — `RenderValidateTemplates` returning rendered outputs.
- Create: `internal/pkgbuild/build.go` + `internal/pkgbuild/build_test.go` — `Input`, `ValidationResult`, `ValidateAndPreview`, `BuildArchive`, `BuildSignedZip`.
- Create: `internal/api/pkgbuild.go` + `internal/api/pkgbuild_test.go` — `POST /api/v1/packages/validate` & `POST /api/v1/packages/build` (download/import × unsigned/TOTP-signed).
- Modify: `internal/api/router.go`, `internal/api/middleware.go`, `internal/api/openapi.go`.
- Modify: `internal/cli/pkg.go` + `internal/cli/pkg_test.go` — `opsx pkg keygen`, `opsx pkg sign`, `opsx pkg build`.
- Modify: `web/package.json` — add `yaml` dependency.
- Create: `web/src/lib/packageYaml.ts` — form state ↔ YAML lossless object-level merge + 3 starter presets (Go binary systemd, Spring Boot JAR systemd, Docker Compose).
- Create: `web/src/components/PackageBuilderModal.tsx` — visual builder + YAML dual mode, clone-from-package, inline artifact upload, templates/scripts editors, live validation/preview, optional TOTP signing.
- Modify: `web/src/pages/Packages.tsx` — wire "制作安装包" and per-row "克隆制作" buttons.
- Rebuild: `internal/ui/dist/` via `npm run build` and verify `internal/ui/embed_test.go` + `go test ./...`.

---

## Phase 1 Tasks

### Task 1: Store & Artifact Layer — Signing Keys Table, Safe Deletion & Reference Queries

**Files:**
- Create: `internal/store/migrations/0034_signing_keys.sql`
- Create: `internal/store/signing_keys.go`
- Test: `internal/store/signing_keys_test.go`
- Modify: `internal/store/packages.go`
- Test: `internal/store/packages_test.go`
- Modify: `internal/store/artifacts.go`
- Test: `internal/store/artifacts_test.go`
- Modify: `internal/artifact/service.go`
- Test: `internal/artifact/service_test.go`

**Interfaces:**
- Produces:
  - `store.SigningKey{KeyID string, Name string, PubKey ed25519.PublicKey, PrivKeySealed []byte, CreatedAt time.Time}`
  - `(*store.Store).PutSigningKey(ctx context.Context, k SigningKey) error`
  - `(*store.Store).GetSigningKey(ctx context.Context, keyID string) (SigningKey, error)`
  - `(*store.Store).ListSigningKeys(ctx context.Context) ([]SigningKey, error)`
  - `(*store.Store).DeleteSigningKey(ctx context.Context, keyID string) error`
  - `store.PackageUsage{Deployments []string, Adoptions []string, Bundles []string}` (with `InUse() bool` and `InRuntimeUse() bool`)
  - `(*store.Store).PackageUsage(ctx context.Context, pkgID string) (PackageUsage, error)`
  - `(*store.Store).DeletePackage(ctx context.Context, id string) error`
  - `(*store.Store).ArtifactReferrers(ctx context.Context, sha string) ([]string, error)`
  - `(*store.Store).DeleteArtifactMeta(ctx context.Context, sha string) error`
  - `(*artifact.Service).Delete(ctx context.Context, sha string) error`
  - `(*artifact.Service).PutDedup(ctx context.Context, name string, r io.Reader) (ArtifactMeta, bool, error)` (`deduplicated` is `true` when SHA-256 already existed)

- [ ] **Step 1: Write failing store & artifact tests**

In `internal/store/signing_keys_test.go`, add `TestSigningKeysCRUD` asserting put, get, duplicate `key_id` conflict error, list ordering (`name, key_id`), delete, and `ErrNotFound` on missing key.
In `internal/store/packages_test.go`, add:
- `TestPackageUsageAndDelete`: seeds a deployment referencing `app-1.0.0-1`, an adoption referencing `app-1.0.0-1`, and a `product_bundles` manifest requiring `app@1.0.0`. Assert `PackageUsage("app-1.0.0-1")` reports deployment, adoption, and bundle; assert adding a second revision `app-1.0.0-2` clears `Bundles` from `PackageUsage("app-1.0.0-1")` (multi-revision Review Focus); assert after deleting `app-1.0.0-2`, `PackageUsage("app-1.0.0-1").Bundles` again contains the bundle name; assert `DeletePackage` removes an unreferenced package and returns `ErrNotFound` for unknown ID.
- `TestArtifactReferrers`: inserts two packages whose `Lock` YAML references `shaA`, asserts `ArtifactReferrers(ctx, shaA)` returns both package IDs sorted, and returns empty slice for unreferenced `shaB`.
In `internal/artifact/service_test.go`, add `TestPutDedupAndDelete`: uploads bytes once (`deduplicated == false`), uploads identical bytes under a different name (`deduplicated == true`, original name preserved), deletes artifact and asserts file is removed from disk and `Open` returns `ErrNotFound`, and deleting an invalid/missing sha returns `ErrNotFound`.

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/store/... ./internal/artifact/... -run "TestSigningKeysCRUD|TestPackageUsageAndDelete|TestArtifactReferrers|TestPutDedupAndDelete"`
Expected: FAIL (undefined methods/types).

- [ ] **Step 3: Implement migration, store queries, and artifact service methods**

- Create `internal/store/migrations/0034_signing_keys.sql` with `CREATE TABLE signing_keys (key_id TEXT NOT NULL PRIMARY KEY, name TEXT NOT NULL, pubkey BLOB NOT NULL, privkey_sealed BLOB NOT NULL, created_at INTEGER NOT NULL);`.
- Implement `internal/store/signing_keys.go` following `internal/store/packages.go` conventions (UnixMilli timestamps, `ErrNotFound` on `sql.ErrNoRows` or `RowsAffected() == 0`).
- In `internal/store/packages.go`:
  - Implement `DeletePackage(ctx, id)` using `DELETE FROM packages WHERE id = ?` and `RowsAffected == 0 -> ErrNotFound`.
  - Implement `PackageUsage(ctx, pkgID)`: query `SELECT name FROM deployments WHERE package_id = ?`, `SELECT external_name FROM adoptions WHERE package_id = ?`, and for `product_bundles`: load the target package's `(name, version)`, count rows in `packages` with same `(name, version)`; only if count <= 1, scan `ListProductBundles` and parse each manifest with `pkgformat.ParseBundle` to collect bundle `<name>@<version>` entries having a component matching `(name, version)`.
  - Implement `ArtifactReferrers(ctx, sha)`: scan `ListPackages`, parse each non-empty `Lock` with `pkgformat.ParseLock`, and collect sorted package IDs containing an entry with `SHA256 == sha`.
- In `internal/store/artifacts.go`: implement `DeleteArtifactMeta(ctx, sha)` (`RowsAffected == 0 -> ErrNotFound`).
- In `internal/artifact/service.go`:
  - Implement `PutDedup(ctx, name, r)` sharing the exact streaming/hashing/commit flow of `Put`, checking `s.st.HasArtifact(ctx, sha)` before `PutArtifactMeta` so `deduplicated` accurately reports pre-existence; keep `Put` delegating to `PutDedup`.
  - Implement `Delete(ctx, sha)`: validate `validSHA256(sha)`, call `s.st.DeleteArtifactMeta(ctx, sha)`, then `os.Remove(filepath.Join(s.dir, sha))` ignoring `fs.ErrNotExist`.

- [ ] **Step 4: Run tests to verify pass**

Run: `go test ./internal/store/... ./internal/artifact/...`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/store/migrations/0034_signing_keys.sql internal/store/signing_keys.go internal/store/signing_keys_test.go internal/store/packages.go internal/store/packages_test.go internal/store/artifacts.go internal/store/artifacts_test.go internal/artifact/service.go internal/artifact/service_test.go
git commit -m "feat(store,artifact): add signing_keys table, reference checks, and safe deletion"
```

---

### Task 2: Signing Key Seal Helpers, Dynamic `allow_unsigned_packages` & Overwrite Protection

**Files:**
- Create: `internal/pkgsign/seal.go`
- Test: `internal/pkgsign/seal_test.go`
- Modify: `internal/pkgimport/import.go`
- Test: `internal/pkgimport/import_test.go`
- Modify: `internal/api/settings.go`
- Test: `internal/api/settings_test.go`
- Modify: `internal/server/server.go`

**Interfaces:**
- Consumes: `seal.Seal`, `seal.Open`, `seal.Key`, `store.Store.PackageUsage`, `store.Store.GetSetting`, `store.Store.PutSetting`.
- Produces:
  - `pkgsign.GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error)`
  - `pkgsign.EncodePublicPEM(pub ed25519.PublicKey) ([]byte, error)`
  - `pkgsign.EncodePrivatePEM(priv ed25519.PrivateKey) ([]byte, error)`
  - `pkgsign.ParsePrivatePEM(pemBytes []byte) (ed25519.PrivateKey, error)`
  - `pkgsign.SealPrivateKey(master seal.Key, keyID string, priv ed25519.PrivateKey) ([]byte, error)`
  - `pkgsign.OpenPrivateKey(master seal.Key, keyID string, sealed []byte) (ed25519.PrivateKey, error)`
  - `pkgimport.NewDynamicImporter(st *store.Store, arts *artifact.Service, allowUnsigned func(context.Context) bool) *Importer`
  - `pkgimport.ErrPackageProtected` (sentinel returned when overwriting a `builtin` or runtime-in-use package)
  - Setting key `api.SettingAllowUnsignedPackages = "allow_unsigned_packages"` (`"true"` | `"false"`, default `"false"`).

- [ ] **Step 1: Write failing tests**

- In `internal/pkgsign/seal_test.go`: `TestKeyPairPEMAndSealRoundTrip` asserting keygen → PEM encode/parse → seal/open with `MasterKey` succeeds, wrong `keyID` AAD fails with `seal.ErrDecrypt`, wrong key type PEM returns error.
- In `internal/pkgimport/import_test.go`:
  - `TestDynamicAllowUnsigned`: creates importer via `NewDynamicImporter` backed by an atomic boolean; verifies flipping `false -> true -> false` immediately toggles acceptance of unsigned script-free packages, while unsigned packages containing `scripts/` stay rejected in both states.
  - `TestImportOverwriteProtection`: seeds a `builtin` package and a package referenced by a deployment; asserts re-importing either ID returns `errors.Is(err, ErrPackageProtected)`, while re-importing an unreferenced `unsigned`/`signed` package succeeds.
- In `internal/api/settings_test.go`: `TestAllowUnsignedPackagesSetting` asserting default `"false"`, `PUT /api/v1/settings` accepts `"true"` / `"false"` and rejects `"yes"` with `400`.

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/pkgsign/... ./internal/pkgimport/... ./internal/api/... -run "TestKeyPairPEMAndSealRoundTrip|TestDynamicAllowUnsigned|TestImportOverwriteProtection|TestAllowUnsignedPackagesSetting"`
Expected: FAIL.

- [ ] **Step 3: Implement seal helpers, dynamic importer, setting, and server bootstrap**

- Create `internal/pkgsign/seal.go`: use `x509.MarshalPKIXPublicKey` (`"PUBLIC KEY"`), `x509.MarshalPKCS8PrivateKey` / `x509.ParsePKCS8PrivateKey` (`"PRIVATE KEY"`), and `seal.Seal`/`seal.Open` with AAD `[]byte("opsx:signing-key:" + keyID)`.
- Modify `internal/pkgimport/import.go`:
  - Add `ErrPackageProtected = errors.New("pkgimport: package cannot be overwritten")`.
  - Replace `allowUnsigned bool` with `allowUnsignedFn func(context.Context) bool`; keep `NewImporter(st, arts, allowUnsigned)` wrapping a constant func; add `NewDynamicImporter`.
  - Inside `preparePackage` (before returning `rec`), check `im.st.GetPackage(ctx, p.ID())`: if found and `existing.Trust == "builtin"`, return wrapped `ErrPackageProtected`; call `im.st.PackageUsage(ctx, p.ID())` and if `usage.InRuntimeUse()` (deployments or adoptions non-empty), return wrapped `ErrPackageProtected` naming the references and suggesting `revision + 1`.
- Modify `internal/api/settings.go`: add `SettingAllowUnsignedPackages = "allow_unsigned_packages"` to `settingDefaults` (`"false"`) and validate `"true"`/`"false"` in `validateSetting`.
- Modify `internal/server/server.go`: when `o.AllowUnsignedPackages` is `true` and `st.GetSetting(ctx, "allow_unsigned_packages")` returns `store.ErrNotFound`, initialize it to `"true"`; construct `s.importer` with `pkgimport.NewDynamicImporter` reading `st.GetSetting(ctx, "allow_unsigned_packages") == "true"`.

- [ ] **Step 4: Run tests to verify pass**

Run: `go test ./internal/pkgsign/... ./internal/pkgimport/... ./internal/api/... ./internal/server/...`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/pkgsign/seal.go internal/pkgsign/seal_test.go internal/pkgimport/import.go internal/pkgimport/import_test.go internal/api/settings.go internal/api/settings_test.go internal/server/server.go
git commit -m "feat(pkg): add signing-key sealing, dynamic allow_unsigned setting, and overwrite guard"
```

---

### Task 3: Backend API — Package Detail/Delete, Streaming Artifact Upload/Delete, Streaming Bundle Import & Route Split

**Files:**
- Modify: `internal/api/packages.go`
- Test: `internal/api/packages_test.go`
- Modify: `internal/api/router.go`
- Modify: `internal/api/middleware.go`
- Modify: `internal/server/server.go`
- Test: `internal/server/packages_test.go`

**Interfaces:**
- Consumes: `store.Store.DeletePackage`, `store.Store.PackageUsage`, `store.Store.ArtifactReferrers`, `artifact.Service.PutDedup`, `artifact.Service.Delete`, `pkgimport.Importer.ImportBundleProduct`, `pkgimport.ErrPackageProtected`.
- Produces HTTP endpoints:
  - `GET /api/v1/packages/{id}` → adds `templates: map[string]string` and `used_by: {deployments, adoptions, bundles}`
  - `POST /api/v1/packages/import` → maps `ErrPackageProtected` to `409 Conflict`
  - `DELETE /api/v1/packages/{id}` → `204` | `400` (`builtin`) | `404` | `409` (with `used_by` detail)
  - `POST /api/v1/artifacts` (multipart `file` + optional `name`, streaming up to `10 GiB`) → `200 {artifact, deduplicated}` | `400` (empty/invalid) | `413` (>10 GiB)
  - `DELETE /api/v1/artifacts/{sha256}` → `204` | `404` | `409` (with referencing package IDs)
  - `POST /api/v1/bundles/import` (multipart `bundle` `.tar`, streaming to temp file up to `10 GiB`) → `200 {bundle, packages}` | `400` | `413`
- Audit actions in `internal/api/middleware.go`: `"DELETE /api/v1/packages/{id}": "package.delete"`, `"POST /api/v1/artifacts": "artifact.upload"`, `"DELETE /api/v1/artifacts/{sha256}": "artifact.delete"`, `"POST /api/v1/bundles/import": "bundle.import"`.

- [ ] **Step 1: Write failing API and Server routing tests**

- In `internal/api/packages_test.go`, add:
  - `TestPackageDetailIncludesTemplatesAndUsage`: asserts `GET /api/v1/packages/{id}` returns decoded `templates` map and `used_by`.
  - `TestDeletePackageAndOverwriteConflict`: asserts deleting `builtin` returns `400`, deleting or overwriting deployed package returns `409`, deleting unreferenced package returns `204` and disappears from list.
  - `TestUploadAndDeleteArtifactStreaming`: asserts valid upload returns `200` with `deduplicated: false`; uploading identical bytes with a different name returns `200` with `deduplicated: true` and keeps original name; uploading 0 bytes returns `400`; uploading past configurable limit (inject package-var `maxLargeUploadBytes` in test) aborts with `413`; deleting referenced artifact returns `409` naming the package; deleting orphan artifact returns `204` and removes file from disk.
  - `TestImportBundleHTTP`: uploads a signed offline bundle `.tar` with `kind: Bundle` via `POST /api/v1/bundles/import`, asserts `200`, product bundle registered, packages imported; tampered bundle returns `400`.
- In `internal/server/packages_test.go`, add `TestArtifactsRouteSplitPreservesMTLSAndEnforcesAdminAuth`:
  - Verifies agent mTLS `GET /api/v1/artifacts/<sha>` returns `200` without session cookie.
  - Verifies unauthenticated `POST /api/v1/artifacts` and `DELETE /api/v1/artifacts/<sha>` return `401`, `reader` role returns `403`, and `admin` role succeeds with CSRF header.

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/api/... ./internal/server/... -run "TestPackageDetailIncludesTemplatesAndUsage|TestDeletePackageAndOverwriteConflict|TestUploadAndDeleteArtifactStreaming|TestImportBundleHTTP|TestArtifactsRouteSplitPreservesMTLSAndEnforcesAdminAuth"`
Expected: FAIL.

- [ ] **Step 3: Implement handlers, streaming upload limits, and ServeMux split**

- In `internal/api/packages.go`:
  - Define `var maxLargeUploadBytes int64 = 10 << 30` (package var so tests can exercise limit enforcement with tiny bytes).
  - Update `getPackageHandler` to unmarshal `p.Templates` into `map[string]string` (default empty map) and include `used_by` from `st.PackageUsage`.
  - Update `writeImportError` to return `409 Conflict` when `errors.Is(err, pkgimport.ErrPackageProtected)`.
  - Implement `deletePackageHandler(st)`: lookup package (`404` if missing); reject `builtin` with `400`; check `st.PackageUsage` (`409` with descriptive error naming blockers if `usage.InUse()`); call `st.DeletePackage`.
  - Implement `uploadArtifactHandler(arts)`: use `r.MultipartReader()`, stream the `"file"` part through `io.LimitReader(part, maxLargeUploadBytes+1)` into a counting reader to detect overflow (`413`) and empty (`400` / `artifact.ErrEmpty`) before calling `arts.PutDedup`. Accept optional `"name"` form field (or `part.FileName()`).
  - Implement `deleteArtifactHandler(st, arts)`: validate `sha256` format (`404` if invalid/missing), call `st.ArtifactReferrers` (`409` listing package IDs if non-empty), call `arts.Delete`.
  - Implement `importBundleHandler(im)`: use `r.MultipartReader()`, stream `"bundle"` part to `os.CreateTemp("", "opsx-upload-bundle-*.tar")` with `defer os.Remove`, enforce `maxLargeUploadBytes` (`413` on overflow), close file, call `im.ImportBundleProduct(r.Context(), tmpPath)`, return `bundle` summary (name/version if non-nil) and `packages` summaries.
- In `internal/api/router.go` & `internal/api/middleware.go`: register `DELETE /packages/{id}`, `POST /artifacts`, `DELETE /artifacts/{sha256}`, `POST /bundles/import` under `requireAction(st, "package.upload", ...)` and add audit entries.
- In `internal/server/server.go`: capture `apiRouter := api.NewRouter(...)`; route exact `/api/v1/artifacts` directly to `apiRouter` (eliminating `ArtifactsListHandler` bypass), and wrap `/api/v1/artifacts/` so `http.MethodDelete` dispatches to `apiRouter` while `GET`/`HEAD` continue going to `s.artifacts.Handler()`.

- [ ] **Step 4: Run tests to verify pass**

Run: `go test ./internal/api/... ./internal/server/...`
Expected: PASS (update `router_test.go` if route table assertions check the new paths).

- [ ] **Step 5: Commit**

```bash
git add internal/api/packages.go internal/api/packages_test.go internal/api/router.go internal/api/middleware.go internal/api/router_test.go internal/server/server.go internal/server/packages_test.go
git commit -m "feat(api): add package delete, streaming artifact upload/delete, and bundle import"
```

---

### Task 4: Backend API — Step-Up TOTP, Managed Signing Keys & Detached Package Signing + OpenAPI

**Files:**
- Modify: `internal/api/totp.go`
- Create: `internal/api/signing_keys.go`
- Test: `internal/api/signing_keys_test.go`
- Modify: `internal/api/router.go`
- Modify: `internal/api/middleware.go`
- Modify: `internal/api/openapi.go`
- Test: `internal/api/openapi_test.go`, `internal/api/rbac_test.go`

**Interfaces:**
- Consumes: `store.Store.{PutSigningKey,GetSigningKey,ListSigningKeys,DeleteSigningKey,AddTrustedKey,GetTrustedKey,GetTotp,AdvanceTotpStep}`, `pkgsign.{GenerateKeyPair,EncodePublicPEM,ParsePrivatePEM,SealPrivateKey,OpenPrivateKey,Sign,KeyID}`, `auth.{OpenSecret,Verify}`, `seal.Key`.
- Produces:
  - Package-internal `verifyStepUpTOTP(w http.ResponseWriter, r *http.Request, st *store.Store, master seal.Key, code string) bool` (reused by Task 8 signed build).
  - `GET /api/v1/signing-keys` (`package.read`) → `200 {keys: [{key_id, name, pubkey_pem, trusted, created_at}]}`
  - `POST /api/v1/signing-keys` (`package.upload`, audit `signingkey.create`) → JSON `{name, totp_code, private_key_pem?, auto_trust?}` → `201 {key: {...}}`
  - `DELETE /api/v1/signing-keys/{key_id}` (`package.upload`, audit `signingkey.delete`) → JSON `{totp_code}` or header `X-TOTP-Code` → `204`
  - `POST /api/v1/packages/sign` (`package.upload`, audit `package.sign`) → multipart `archive` (`.opsx`, ≤ 256 MiB) + `key_id` + `totp_code` → `200` (`application/json` detached `.sig` bytes with `Content-Disposition: attachment; filename="<base>.sig"`).

- [ ] **Step 1: Write failing tests for Step-Up TOTP, signing keys, detached signing & OpenAPI**

In `internal/api/signing_keys_test.go`, add:
- `TestSigningKeysStepUpTOTPGuards`:
  - Admin without TOTP enrolled calling `POST /api/v1/signing-keys` gets `403` mentioning TOTP enrollment.
  - Admin with TOTP enrolled sending invalid code gets `401`.
  - Admin with valid 6-digit code creates key with `auto_trust: true` → `201`, response contains `pubkey_pem` and `trusted: true`, never contains private key bytes; key appears in both `GET /api/v1/signing-keys` and `GET /api/v1/trusted-keys`.
  - **Replay test (Review Focus):** Reusing the exact same 6-digit code immediately on a second call returns `401` because `AdvanceTotpStep` rejected replay.
- `TestSignPackageDetachedAndVerifyImport`:
  - Uses a managed signing key + valid TOTP code on `POST /api/v1/packages/sign` with a `.opsx` containing `scripts/post.sh`; asserts returned `.sig` verifies via `pkgsign.Verify` and succeeds when imported via `POST /api/v1/packages/import` as `trust: "signed"`.
  - Deleting the signing key via `DELETE /api/v1/signing-keys/{key_id}` with valid TOTP succeeds (`204`), while the public key remains in `trusted_keys` so already-signed packages remain verifiable.
- Update `internal/api/openapi_test.go` and `internal/api/rbac_test.go` to include all new Phase 1 endpoints.

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/api/... -run "TestSigningKeysStepUpTOTPGuards|TestSignPackageDetachedAndVerifyImport|TestOpenAPI"`
Expected: FAIL.

- [ ] **Step 3: Implement `verifyStepUpTOTP`, signing-key handlers, routing & OpenAPI**

- In `internal/api/totp.go`: add `verifyStepUpTOTP(w, r, st, master, code) bool`:
  - Check `master != (seal.Key{})` (else `500`), resolve `sessionUser`, require `sixDigitCode(code)` (`400`), fetch `st.GetTotp`; if `!rec.Enabled` write `403` `"请先在「个人安全」开启两步验证（TOTP）后再执行签名操作"`; unseal secret with `auth.OpenSecret`; verify with `auth.Verify(raw, code, time.Now(), rec.LastStep)`; call `st.AdvanceTotpStep(ctx, user.Username, step)` and reject `false` as `401` `"验证码无效或已使用，请等待下一个动态码"`.
- Create `internal/api/signing_keys.go` implementing the 4 handlers (for `POST /api/v1/signing-keys`: generate new keypair when `private_key_pem` is empty, otherwise parse via `pkgsign.ParsePrivatePEM`; seal with `pkgsign.SealPrivateKey`; if `auto_trust` is true, add to `trusted_keys` ignoring already-exists).
- Wire routes in `internal/api/router.go`, audit actions in `internal/api/middleware.go`, and document all Phase 1 routes in `internal/api/openapi.go`.

- [ ] **Step 4: Run full API test suite**

Run: `go test ./internal/api/...`
Expected: PASS (including `TestOpenAPI*`, `TestRBAC*`, `TestRouter*`).

- [ ] **Step 5: Commit**

```bash
git add internal/api/totp.go internal/api/signing_keys.go internal/api/signing_keys_test.go internal/api/router.go internal/api/middleware.go internal/api/openapi.go internal/api/openapi_test.go internal/api/rbac_test.go
git commit -m "feat(api): add TOTP-gated signing keys, detached package signing, and OpenAPI docs"
```

---

### Task 5: Frontend — API Client, Settings Toggle, Audit Labels & Products Bundle Import

**Files:**
- Modify: `web/src/api/client.ts`
- Modify: `web/src/pages/Settings.tsx`
- Modify: `web/src/pages/Audit.tsx`
- Modify: `web/src/pages/Products.tsx`

**Interfaces:**
- Consumes: Phase 1 HTTP endpoints (`/packages/{id}`, `/packages/import`, `/packages/sign`, `/artifacts`, `/artifacts/{sha256}`, `/trusted-keys`, `/signing-keys`, `/bundles/import`, `/settings`).
- Produces exported client helpers & types in `web/src/api/client.ts`:
  - `PackageUsage`, updated `PackageDetail` (`templates`, `used_by`)
  - `ArtifactView`, `TrustedKeyView`, `SigningKeyView`, `BundleImportResult`
  - `importPackage(archive: File, sig?: File | null)`
  - `deletePackage(id: string)`
  - `signPackage(archive: File, keyId: string, totpCode: string)`
  - `listArtifacts()`, `uploadArtifact(file: File, name?: string, onProgress?: (pct: number) => void)`, `deleteArtifact(sha256: string)`
  - `listTrustedKeys()`, `addTrustedKey(name: string, pubkeyPem: string)`, `removeTrustedKey(keyId: string)`
  - `listSigningKeys()`, `createSigningKey(req: { name: string; totp_code: string; private_key_pem?: string; auto_trust?: boolean })`, `deleteSigningKey(keyId: string, totpCode: string)`
  - `importBundle(file: File, onProgress?: (pct: number) => void)`

- [ ] **Step 1: Add typed API functions in `web/src/api/client.ts`**

Add all Phase 1 types and functions using top-level imports only. For `uploadArtifact` and `importBundle`, pass `timeout: 0` and `onUploadProgress` computing percentage `Math.min(100, Math.round((e.loaded * 100) / e.total))`. For `signPackage`, use `responseType: 'blob'`.

- [ ] **Step 2: Add `allow_unsigned_packages` switch in `web/src/pages/Settings.tsx`**

In the security/policy section of `Settings.tsx`, add a Switch bound to `allow_unsigned_packages` (`"true"` / `"false"`), with helper copy explaining that unsigned packages containing `scripts/` are still rejected unconditionally.

- [ ] **Step 3: Add audit action labels in `web/src/pages/Audit.tsx`**

Add filter options for `package.delete`, `package.sign`, `package.build`, `artifact.upload`, `artifact.delete`, `bundle.import`, `signingkey.create`, `signingkey.delete`.

- [ ] **Step 4: Add "导入离线包" modal in `web/src/pages/Products.tsx`**

Add a primary/default button "导入离线包" in the top toolbar opening a modal with a `.tar` file picker (`Upload.Dragger`), two-stage status feedback (`uploading` with `<Progress percent={pct} />` → `processing` with Spinner "服务端正在校验签名与入库，请勿关闭窗口"), result summary showing registered product bundle + imported package list, and auto-refresh of bundles/products on close.

- [ ] **Step 5: Verify TypeScript build**

Run: `cd web && npm run build`
Expected: PASS with zero TypeScript or Vite errors.

- [ ] **Step 6: Commit**

```bash
git add web/src/api/client.ts web/src/pages/Settings.tsx web/src/pages/Audit.tsx web/src/pages/Products.tsx
git commit -m "feat(web): add package/artifact/signing API client, unsigned toggle, and bundle import UI"
```

---

### Task 6: Frontend — 3-Tab `Packages.tsx` (Packages, Artifacts, Signing & Trusted Keys)

**Files:**
- Modify: `web/src/pages/Packages.tsx`

**Interfaces:**
- Consumes: Task 5 API helpers in `web/src/api/client.ts`, `DeployPackageModal`.
- Produces: 3-tab `Packages` page (`packages` | `artifacts` | `keys`) supporting full Phase 1 workflows without adding sidebar items.

- [ ] **Step 1: Refactor `Packages.tsx` into 3 Tabs with clean sub-modals**

Implement:
1. **安装包 Tab**:
   - Toolbar: 「导入安装包」「独立签名」「刷新」 (reserve slot for Phase 2 「制作安装包」).
   - Table columns: ID, 名称, 版本, 信任级别 (`builtin`/`signed`/`unsigned`), 签名者 Key ID, 创建时间, 操作（详情、部署、删除）.
   - **详情 Drawer**: loads `getPackage(id)`, displays `used_by` tags (部署/纳管/产品引用), and tabs for `package.yaml`, `artifacts.lock`, and each `templates/*` file.
   - **导入安装包 Modal**: fetches `allow_unsigned_packages` from `getSettings()` to show an inline banner (with link to `/settings` when disabled); accepts `.opsx` (required) + `.sig` (optional); if target package ID matches an existing unreferenced package, confirms overwrite before/on conflict; handles `409` cleanly.
   - **独立签名 Modal**: uploads `.opsx`, selects a managed signing key (shows alert + link to `/security` if current user's TOTP is disabled via `getTotpStatus()`), inputs 6-digit TOTP code, triggers browser download of `<name>.opsx.sig`.
   - **删除 Popconfirm**: disabled for `builtin` packages; on `409` surfaces exact referencing deployment/adoption/bundle message.
2. **制品库 Tab**:
   - Toolbar: 「上传制品」「刷新」.
   - Table: 名称, SHA-256 (with copy button), 大小 (human-readable), 上传时间, 删除 Popconfirm (surfaces `409` referencing package IDs).
   - **上传制品 Modal**: `Upload.Dragger` + optional custom artifact name + `<Progress />` bar; displays SHA-256 and "内容已存在，已按 SHA-256 去重复用" when `deduplicated === true`.
3. **签名与公钥 Tab**:
   - Section A (**本站托管签名密钥**): table showing 名称, Key ID, 公钥状态 (`已加入受信` tag or 「加入受信公钥」 button), 创建时间, 操作（「下载公钥 PEM」「删除」). 「新建/导入签名密钥」 Modal supports auto-generate or paste PKCS8 PEM + `auto_trust` checkbox + 6-digit TOTP code. Deletion prompts for 6-digit TOTP code.
   - Section B (**受信发布者公钥**): table showing 名称, Key ID, 创建时间, 删除 Popconfirm; 「添加受信公钥」 Modal supports pasting PEM or loading a `.pem` file.

- [ ] **Step 2: Verify TypeScript build**

Run: `cd web && npm run build`
Expected: PASS with zero errors.

- [ ] **Step 3: Commit**

```bash
git add web/src/pages/Packages.tsx
git commit -m "feat(web): rebuild Packages page with Packages, Artifacts, and Signing/Trusted Keys tabs"
```

---

## Phase 2 Tasks

### Task 7: Shared Package Builder Engine (`internal/pkgbuild`) & Rendered Template Preview

**Files:**
- Modify: `internal/render/context.go`
- Test: `internal/render/render_test.go`
- Create: `internal/pkgbuild/build.go`
- Test: `internal/pkgbuild/build_test.go`

**Interfaces:**
- Consumes: `pkgformat.{ParsePackage,ParseLock,Validate}`, `render.RenderValidateTemplates`, `store.Store.{HasArtifact,GetPackage,PackageUsage}`.
- Produces:
  - `render.RenderValidateTemplates(p *pkgformat.Package, templates map[string]string) (map[string]string, error)`
  - `pkgbuild.Input{Manifest string, Lock string, Templates map[string]string, Scripts map[string]string}`
  - `pkgbuild.ExistingStatus` (`"none" | "replaceable" | "in_use" | "builtin"`)
  - `pkgbuild.ValidationResult{Valid bool, TargetID string, Errors []string, MissingArtifacts []string, RenderedTemplates map[string]string, HasScripts bool, ExistingStatus ExistingStatus, UsedBy store.PackageUsage}`
  - `pkgbuild.ValidateAndPreview(ctx context.Context, st *store.Store, in Input) (ValidationResult, error)` (`st` may be `nil` for offline CLI validation, skipping DB checks)
  - `pkgbuild.BuildArchive(in Input) ([]byte, error)` (deterministic sorted `.opsx` tar.gz, `scripts/*` mode `0755`, ≤ 256 MiB)
  - `pkgbuild.BuildSignedZip(pkgID string, archive, sig []byte) ([]byte, error)` (packs `<pkgID>.opsx` and `<pkgID>.opsx.sig`)

- [ ] **Step 1: Write failing tests**

- In `internal/render/render_test.go`: `TestRenderValidateTemplatesReturnsOutputs` asserting rendered strings for each template and error on missing default / disallowed function.
- In `internal/pkgbuild/build_test.go`, add:
  - `TestValidateAndPreviewValidAndMissingArtifacts`: verifies valid package with one present and one missing artifact returns `TargetID`, `RenderedTemplates`, `MissingArtifacts: [missingSHA]`, `HasScripts: false`, and `ExistingStatus` across all 4 states (`none`/`replaceable`/`in_use`/`builtin`).
  - `TestBuildArchivePathTraversalRejected` **(Review Focus)**: asserts `templates/../scripts/evil.sh`, `/etc/passwd`, `scripts/../../x`, `templates/` empty key, or keys outside `templates/` & `scripts/` fail validation & `BuildArchive`.
  - `TestBuildArchiveDeterministicAndRoundTrip`: builds archive twice and asserts byte-for-byte identical output (zero modtimes, sorted tar headers, `scripts/*` mode `0755`), and that `pkgimport.Importer` accepts the produced archive.
  - `TestBuildSignedZip`: verifies zip contains `<id>.opsx` and `<id>.opsx.sig` with matching bytes.

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/render/... ./internal/pkgbuild/...`
Expected: FAIL.

- [ ] **Step 3: Implement `RenderValidateTemplates` and `internal/pkgbuild/build.go`**

- In `internal/render/context.go`: implement `RenderValidateTemplates` returning `map[string]string` of rendered outputs; have `ValidateTemplates` delegate to it.
- Create `internal/pkgbuild/build.go`:
  - Strict path sanitizer: reject empty, leading `/`, `\`, `..` segments, `path.Clean(p) != p`; templates must have prefix `"templates/"` with a non-empty relative path; scripts must have prefix `"scripts/"` with a non-empty relative path.
  - `ValidateAndPreview`: parse manifest & lock, run `pkgformat.Validate`, run `render.RenderValidateTemplates`, check artifact presence and existing package status when `st != nil`.
  - `BuildArchive`: validate paths/manifest/lock/templates, write deterministic `tar.gz` (`ModTime: time.Unix(0, 0)`, sorted keys, `0644` for regular files and `0755` for `scripts/*`), reject if resulting archive exceeds `256 MiB`.
  - `BuildSignedZip`: use `archive/zip` to store `<pkgID>.opsx` and `<pkgID>.opsx.sig`.

- [ ] **Step 4: Run tests to verify pass**

Run: `go test ./internal/render/... ./internal/pkgbuild/...`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/render/context.go internal/render/render_test.go internal/pkgbuild/build.go internal/pkgbuild/build_test.go
git commit -m "feat(pkgbuild): add shared package validation, template preview, and deterministic .opsx builder"
```

---

### Task 8: Backend API — `/api/v1/packages/validate` & `/api/v1/packages/build` (Unsigned & TOTP-Signed)

**Files:**
- Create: `internal/api/pkgbuild.go`
- Test: `internal/api/pkgbuild_test.go`
- Modify: `internal/api/router.go`
- Modify: `internal/api/middleware.go`
- Modify: `internal/api/openapi.go`
- Test: `internal/api/openapi_test.go`, `internal/api/rbac_test.go`

**Interfaces:**
- Consumes: `pkgbuild.{Input,ValidateAndPreview,BuildArchive,BuildSignedZip}`, `verifyStepUpTOTP`, `pkgsign.{OpenPrivateKey,Sign}`, `pkgimport.Importer.ImportPackage`.
- Produces:
  - `POST /api/v1/packages/validate` (`package.read`) → JSON `pkgbuild.Input` → `200 pkgbuild.ValidationResult`
  - `POST /api/v1/packages/build` (`package.upload`, audit `package.build`) → JSON `{manifest, lock, templates, scripts, mode: "download"|"import", sign?: {key_id, totp_code}}`:
    - `mode: "download"`, no `sign` → `200 application/gzip` (`<id>.opsx`)
    - `mode: "download"`, with `sign` → TOTP verified → `200 application/zip` (`<id>-signed.zip` containing `.opsx` + `.opsx.sig`)
    - `mode: "import"`, no `sign` → calls `Importer.ImportPackage(ctx, archive, nil)` → `200 {package}` (rejects `scripts/` with `400`, rejects unsigned when disabled with `400`, rejects protected target with `409`)
    - `mode: "import"`, with `sign` → TOTP verified → signs archive → calls `Importer.ImportPackage(ctx, archive, sig)` → `200 {package}` with `trust: "signed"` (works with `scripts/` and even when `allow_unsigned_packages == false`, provided key is trusted).

- [ ] **Step 1: Write failing tests**

In `internal/api/pkgbuild_test.go`, add:
- `TestValidatePackageEndpoint`: verifies rendered template preview, missing artifact report, and path-traversal rejection (`400`).
- `TestBuildPackageDownloadUnsignedAndSigned`: tests `mode: "download"` returning valid `.opsx` gzip, and with `sign` returning `.zip` containing `.opsx` + verifiable `.opsx.sig` (and `401` on invalid/replayed TOTP).
- `TestBuildPackageImportGuards` **(Review Focus)**:
  - Unsigned `mode: "import"` with `scripts/hook.sh` returns `400` even when `allow_unsigned_packages = true`.
  - Signed `mode: "import"` with `scripts/hook.sh` and trusted managed signing key + valid TOTP succeeds (`200`, `trust: "signed"`) even when `allow_unsigned_packages = false`.
  - Overwriting an in-use package returns `409`.
- Update `internal/api/openapi_test.go` and `internal/api/rbac_test.go`.

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/api/... -run "TestValidatePackageEndpoint|TestBuildPackage|TestOpenAPI"`
Expected: FAIL.

- [ ] **Step 3: Implement `/packages/validate` and `/packages/build`, wire routes & OpenAPI**

- Create `internal/api/pkgbuild.go` implementing `validatePackageHandler` and `buildPackageHandler`.
- Wire routes in `internal/api/router.go`, audit `"POST /api/v1/packages/build": "package.build"` in `internal/api/middleware.go`, and document both endpoints in `internal/api/openapi.go`.

- [ ] **Step 4: Run tests to verify pass**

Run: `go test ./internal/api/...`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/api/pkgbuild.go internal/api/pkgbuild_test.go internal/api/router.go internal/api/middleware.go internal/api/openapi.go internal/api/openapi_test.go internal/api/rbac_test.go
git commit -m "feat(api): add package validate and build endpoints with optional TOTP signing"
```

---

### Task 9: Core CLI — `opsx pkg keygen`, `opsx pkg sign`, `opsx pkg build`

**Files:**
- Modify: `internal/cli/pkg.go`
- Test: `internal/cli/pkg_test.go`

**Interfaces:**
- Consumes: `pkgsign.{GenerateKeyPair,EncodePublicPEM,EncodePrivatePEM,ParsePrivatePEM,Sign,KeyID}`, `pkgbuild.{Input,ValidateAndPreview,BuildArchive}`.
- Produces CLI subcommands under `opsx pkg`:
  - `opsx pkg keygen --out-priv <priv.pem> --out-pub <pub.pem>` (writes `0600` private key PEM, `0644` public key PEM, prints `key_id`)
  - `opsx pkg sign <file.opsx> --key <priv.pem> [--out <file.opsx.sig>]` (default `--out` is `<file.opsx>.sig`)
  - `opsx pkg build <dir> [--artifacts-dir <dir>] [--arch <arch>] [--out <file.opsx>] [--key <priv.pem>]` (reads `package.yaml`, `templates/`, optional `scripts/`; uses existing `artifacts.lock` or auto-generates `artifacts.lock` by hashing files in `--artifacts-dir`; runs `pkgbuild.ValidateAndPreview` + `BuildArchive`; writes `<id>.opsx` and, when `--key` is set, `<id>.opsx.sig`).

- [ ] **Step 1: Write failing CLI tests**

In `internal/cli/pkg_test.go`, add `TestCLIPkgKeygenBuildSignAndImportRoundTrip`:
- Runs `opsx pkg keygen` into temp dir, verifies private PEM has restrictive permissions and key ID output matches `pkgsign.KeyID`.
- Registers public key via `opsx pkg trust add`.
- Uploads a dummy binary via `opsx artifact put`.
- Prepares a source directory (`package.yaml`, `templates/app.env.tmpl`, `scripts/post.sh`) and runs `opsx pkg build <dir> --artifacts-dir <artDir> --key <priv.pem>`.
- Also verifies `opsx pkg sign` separately on an unsigned archive.
- Imports the resulting `.opsx` + `.opsx.sig` via `opsx pkg import` and asserts `trust: signed`.

- [ ] **Step 2: Run test to verify failure**

Run: `go test ./internal/cli/... -run TestCLIPkgKeygenBuildSignAndImportRoundTrip`
Expected: FAIL (unknown command).

- [ ] **Step 3: Implement `newPkgKeygenCommand`, `newPkgSignCommand`, `newPkgBuildCommand` in `internal/cli/pkg.go`**

Register all three inside `newPkgCommand()`. For `build`, walk `templates/` and `scripts/` using forward-slash relative paths; if `artifacts.lock` is absent in `<dir>` and `--artifacts-dir` is given, hash every regular file in `--artifacts-dir` (SHA-256 + byte size + `--arch`, default `"amd64"`) to marshal `pkgformat.Lock`; if `artifacts.lock` exists, use it verbatim. Refuse overwriting existing key files unless `--force` is passed.

- [ ] **Step 4: Run CLI tests to verify pass**

Run: `go test ./internal/cli/...`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/cli/pkg.go internal/cli/pkg_test.go
git commit -m "feat(cli): add opsx pkg keygen, sign, and build commands"
```

---

### Task 10: Frontend YAML Bidirectional Merge Library & Starter Presets

**Files:**
- Modify: `web/package.json` (and `web/package-lock.json`)
- Create: `web/src/lib/packageYaml.ts`

**Interfaces:**
- Produces in `web/src/lib/packageYaml.ts`:
  - `PackageFormModel` (typed form model for metadata, platforms, scope, rollback, params, runtimes `systemd` / `compose`, health.readiness, preflight, resources)
  - `LockArtifactRow` (`{ key: string; sha256: string; size: number; arch: string }`)
  - `StarterPresetId = 'blank' | 'go-systemd' | 'java-systemd' | 'docker-compose'`
  - `buildStarterPreset(preset: StarterPresetId): { manifest: string; lock: string; templates: Record<string, string>; scripts: Record<string, string> }` (using exhaustive `switch` with `never` check)
  - `parseManifestToForm(yamlText: string): { ok: true; form: PackageFormModel } | { ok: false; error: string; line?: number }`
  - `mergeFormIntoManifest(baseYamlText: string, form: PackageFormModel): string` (parses `baseYamlText` via `yaml` `parseDocument` so unmodeled advanced keys `requires`/`uses`/`gateway`/`metrics`/`jobs`/`siteKey`/`cluster`/`bind`/`hooks` and comments are preserved when updating modeled fields)
  - `parseLockYaml(lockText: string): LockArtifactRow[]` and `serializeLockYaml(rows: LockArtifactRow[]): string`
  - `bumpCloneManifest(manifestYaml: string): string` (increments `metadata.revision` by 1 in-place via `parseDocument`)

- [ ] **Step 1: Install `yaml` npm package**

Run: `cd web && npm install yaml`
Expected: `yaml` added to `web/package.json` and `web/package-lock.json`.

- [ ] **Step 2: Implement `web/src/lib/packageYaml.ts`**

Use `parseDocument` / `stringify` from `yaml` for object/AST-preserving merges:
- `mergeFormIntoManifest` modifies only modeled paths (`apiVersion`, `kind`, `metadata.{name,version,revision,title}`, `platforms`, `scope`, `upgrade.rollback`, `params.properties`, `runtimes.{systemd,compose}`, `health.readiness`, `preflight`, `resources`) and leaves all other keys intact.
- `parseManifestToForm` returns `{ ok: false, error, line }` when `doc.errors.length > 0` so the UI blocks switching from YAML back to form mode and shows the exact line error.
- `buildStarterPreset` uses an exhaustive `switch (preset)` with `const _exhaustive: never = preset`.

- [ ] **Step 3: Verify lossless round-trip & TypeScript compilation**

Run: `cd web && npx tsx -e "import { parseManifestToForm, mergeFormIntoManifest } from './src/lib/packageYaml'; const src = 'apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Package\nmetadata:\n  name: demo\n  version: 1.0.0\n  revision: 1\nplatforms: [linux/amd64]\nrequires:\n  db: { provides: postgres }\ngateway:\n  routes:\n    - path: /api/\n      port: \"8080\"\nruntimes:\n  systemd:\n    unit:\n      name: opsx-demo\n      exec: /bin/true\nhealth:\n  readiness:\n    tcp: { addr: \"127.0.0.1:8080\" }\n'; const p = parseManifestToForm(src); if (!p.ok) throw new Error(p.error); p.form.version = '1.1.0'; const out = mergeFormIntoManifest(src, p.form); if (!out.includes('requires:') || !out.includes('gateway:') || !out.includes('1.1.0')) throw new Error('lost fields: ' + out); const bad = parseManifestToForm('metadata: [unclosed'); if (bad.ok) throw new Error('expected syntax error'); console.log('OK');"`
And: `cd web && npm run build`
Expected: `OK` and clean Vite/TS build.

- [ ] **Step 4: Commit**

```bash
git add web/package.json web/package-lock.json web/src/lib/packageYaml.ts
git commit -m "feat(web): add lossless YAML form-merge helpers and starter package presets"
```

---

### Task 11: Frontend Visual Package Builder Modal & Wiring in `Packages.tsx`

**Files:**
- Modify: `web/src/api/client.ts`
- Create: `web/src/components/PackageBuilderModal.tsx`
- Modify: `web/src/pages/Packages.tsx`

**Interfaces:**
- Consumes: `web/src/lib/packageYaml.ts`, `validatePackage` & `buildPackage` API helpers, `listArtifacts`, `uploadArtifact`, `listSigningKeys`, `getPackage`, `getSettings`, `getTotpStatus`.
- Produces:
  - `validatePackage(input: PackageBuildInput)` and `buildPackage(req: PackageBuildRequest)` in `web/src/api/client.ts`
  - `PackageBuilderModal({ open, cloneFromId, onClose, onImportedAndDeploy })`

- [ ] **Step 1: Add `validatePackage` & `buildPackage` helpers to `web/src/api/client.ts`**

Support both JSON response (`mode: 'import'`) and Blob download (`mode: 'download'`, `.opsx` or `-signed.zip`).

- [ ] **Step 2: Build `web/src/components/PackageBuilderModal.tsx`**

Implement a wide Ant Design `Drawer` / `Modal` (`width={980}`):
- **Header controls**:
  - Starter selector (when creating new): `空白` / `Go 单二进制 (systemd)` / `Java JAR (systemd)` / `Docker Compose` / or preloaded via `cloneFromId` (`getPackage(cloneFromId)` + `bumpCloneManifest`).
  - Mode segmented toggle: `表单模式` ↔ `YAML 源码`. Switching YAML → Form parses via `parseManifestToForm` and blocks with inline line-number alert on syntax error; switching Form → YAML merges via `mergeFormIntoManifest` preserving advanced fields.
- **Form sections (when in Form mode)**:
  1. 基本信息 (`name`, `version`, `revision`, 中文标题, `platforms`, `scope`, `upgrade.rollback`)
  2. 制品与 `artifacts.lock`（勾选已有制品 + 内嵌「上传新制品」小弹窗直接入库并回填，编辑包内 `src` 键名与 `arch`）
  3. 运行方式（Checkbox 勾选 `systemd` / `compose`；配置制品落盘/解压、启动命令、用户、`env_file`、资源限额、compose 镜像列表与模板）
  4. 参数与健康检查（动态增删 `params.properties` + `health.readiness` HTTP/TCP/Exec + `preflight` 端口/磁盘）
- **YAML editor (when in YAML mode)**: monospace `<Input.TextArea>` for `package.yaml` and `artifacts.lock` side-by-side/tabbed.
- **Files section (shared across both modes)**:
  - `templates/*` tab: add/rename/delete/edit template files with a collapsible quick-reference panel listing `.Params.*`, `.Version`, `.Arch`, `.Instance.*`, and the 21 whitelisted functions.
  - `scripts/*` tab: add/rename/delete/edit hook scripts with a prominent warning banner when non-empty explaining unsigned direct import is forbidden and signing (with TOTP) or external signing is required.
- **Validation & Output footer**:
  - 「校验并预览渲染」 button calling `validatePackage`, showing errors, missing artifacts, target ID status (`none`/`replaceable`/`in_use`/`builtin`), and rendered template previews in a collapsible panel.
  - Optional Switch 「使用本站签名密钥签名」: shows managed signing key Select (highlighting whether key is already trusted) + 6-digit TOTP input (or prompt to bind TOTP if unenrolled).
  - 「导出安装包」 (`mode: 'download'`, downloads `.opsx` or `<id>-signed.zip`).
  - 「直接导入当前站点」 (`mode: 'import'`, dynamically enabled/disabled with clear Tooltip reason covering: unsigned setting off, `scripts/` without signing, `in_use`/`builtin` conflict, missing TOTP; confirms overwrite when `replaceable`; offers one-click 「立即部署」 on success).

- [ ] **Step 3: Wire `PackageBuilderModal` into `web/src/pages/Packages.tsx`**

Add top button 「制作安装包」 (opens modal with `cloneFromId={null}`) and per-row action 「克隆制作」 (opens modal with `cloneFromId={p.id}`); on successful import, refresh packages list and optionally open `DeployPackageModal` for the new package ID.

- [ ] **Step 4: Verify TypeScript build**

Run: `cd web && npm run build`
Expected: PASS with zero errors.

- [ ] **Step 5: Commit**

```bash
git add web/src/api/client.ts web/src/components/PackageBuilderModal.tsx web/src/pages/Packages.tsx
git commit -m "feat(web): add visual PackageBuilderModal with form/YAML dual mode and TOTP signing"
```

---

### Task 12: Rebuild Embedded UI & Full-Repository Verification

**Files:**
- Modify: `internal/ui/dist/**` (built from `web/`)

**Interfaces:**
- Consumes: All Phase 1 & Phase 2 backend, CLI, and frontend changes.

- [ ] **Step 1: Build production frontend bundle into `internal/ui/dist`**

Run: `cd web && npm run build`
Expected: Vite outputs updated assets directly into `internal/ui/dist/` with zero warnings/errors.

- [ ] **Step 2: Run full Go test suite and vet**

Run: `go vet ./... && go test ./...`
Expected: ALL packages PASS (including `internal/ui/embed_test.go`, `internal/api/openapi_test.go`, `internal/store/...`, `internal/pkgimport/...`, `internal/pkgbuild/...`, `internal/cli/...`, `internal/server/...`).

- [ ] **Step 3: Commit embedded UI build**

```bash
git add internal/ui/dist
git commit -m "build(ui): embed updated web assets for package lifecycle and builder"
```
