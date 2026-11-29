# Architectural Decisions & Rulings

This document records binding engineering decisions for CyberScout AI v2. Where a ruling here differs from [ARCHITECTURE.md](ARCHITECTURE.md), this file overrides it.

## ADR-001: Explicit `published` Flag on `opportunities` (Ruling Q)

- **Context:** Baseline `firestore.rules` checks `resource.data.published == true`, while Section 5.1 omitted `published`.
- **Decision:** Add an explicit `published: boolean` field to `opportunity.schema.json`.
  - Security Rules check `resource.data.published == true`, never `lifecycle` or `qualityStatus`.
  - Only the Publish pipeline stage sets `published = true`.
  - Auto-demotion, admin hide, and expiry set `published = false`.
  - Clients browse via `feed_snapshots`; direct `opportunities/{oppId}` reads are for the detail page only.

## ADR-002: Emulator-Only P0 & Root Firebase Config (Ruling 1)

- **Context:** Section 13/15 mention cloud projects (`cyberscout-dev`, `cyberscout-prod`) and Appendix B places `firebase.json` under `/firebase`.
- **Decision:**
  - Cloud Firebase projects are NOT part of P0. P0 runs strictly on the Firebase Emulator Suite using project ID `demo-cyberscout`.
  - `cyberscout-dev` and `cyberscout-prod` are created manually before P1 deploys.
  - Use a single `firebase.json` and `.firebaserc` (`demo-cyberscout` only) at the repository root, with `firestore.rules` and `firestore.indexes.json` paths pointing into `firebase/`. No `firebase/firebase.json`.

## ADR-003: Tightened User & Notification Security Rules (Ruling 3)

- **Context:** Baseline rules needed explicit field creation, lock, and notification update constraints.
- **Decision:**
  - `users/{uid}` `create`: `keys().hasOnly(allowed)` (`email`, `displayName`, `role`, `status`, `consent`, `prefs`, `createdAt`, `schemaVersion`); `role == 'viewer'`; `status == 'active'`; `email == request.auth.token.email`; `createdAt == request.time`; `schemaVersion == 1`; `consent` keys and types validated (`announcements: bool`, `digest: bool`, `at: timestamp`).
  - `users/{uid}` `update`: deny modifications to `role`, `status`, `email`, `createdAt`, `schemaVersion`.
  - `users/{uid}/notifications/{nid}` `update`: `affectedKeys().hasOnly(['read'])` and `request.resource.data.read is bool`.
  - Every denied path has a corresponding emulator Security Rules test.

## ADR-004: Shared Audit Library & Transactional Chain Head (Ruling 4)

- **Context:** Both the privileged API and background workers record or verify security-relevant events, while `audit_logs` must remain strictly hash-chained and server-written.
- **Decision:**
  - `audit_logs` and `audit_head` are writable only by server-side code (Firebase Admin SDK), never by clients.
  - `workers/shared/audit` is the single shared writer and verifier library imported by both `apps/api` and `workers`.
  - Chain sequencing (`seq`, `hash`) is serialized inside a Firestore transaction against `audit_head/current` (modeled by `audit_head.schema.json`).
  - Concurrent writers must keep the chain strictly monotonic and valid; tampering must be detected by `verify_chain`.

## ADR-005: Separate Private Repositories for Data vs. Backups (Ruling 5)

- **Context:** Raw payloads / daily audit anchors and nightly encrypted exports have separate retention and access scopes.
- **Decision:** Maintain two separate private repositories with separate fine-grained tokens (`contents:write` scoped to each repo only):
  - `cyberscout-data`: raw gzipped collector payloads and daily audit head anchors (`DATA_REPO`, `DATA_REPO_TOKEN`).
  - `cyberscout-backups`: encrypted nightly exports (`BACKUPS_REPO`, `BACKUPS_REPO_TOKEN`).

## ADR-006: Runtime Version Pins (P0)

- **Decision:** Pin Node.js `20` (`.nvmrc`) and Python `3.12` (`.python-version`) locally and in GitHub Actions CI.

## ADR-007: Accepted Dev-Only `npm audit` Advisories (P0 Ruling 2)

- **Context:** Root `npm audit` flags 20 transitive advisories (15 moderate, 5 high: `@grpc/grpc-js <=1.13.5` inside `firebase@13.4.0` / `@firebase/rules-unit-testing`, plus `re2`, `glob`, `minimatch`, `uuid`, `@opentelemetry/core` inside `firebase-tools@15.37.0`).
- **Decision:** Accept these dev-only advisories temporarily without risky lockfile overrides; keep `npm audit --omit=dev --audit-level=moderate` and `npm audit --workspace=apps/web --audit-level=moderate` blocking in CI, and upload the full root `npm audit` report via a non-blocking CI step.
- **Rationale:** Neither `firebase` emulator tooling nor `firebase-tools` ships in the `apps/web` static bundle or `apps/api` runtime.
- **Review Date:** `2026-12-29` (30 days from `2026-11-29`), alongside Dependabot alerts.

## ADR-008: Render Hosting & API Deployment Topology (P0.5)

- **Context:** Consolidate web static hosting and privileged API hosting on Render while restricting Firebase to backend Auth, Firestore, App Check, and FCM.
- **Decision:** Supersedes Firebase Hosting in [ARCHITECTURE.md](ARCHITECTURE.md):
  - `apps/web` deploys as a **Render Static Site** (`cyberscout-web`) with SPA fallback rewrite (`/* -> /index.html`), strict no-nonce CSP + security headers, and immutable asset / `no-cache` HTML/SW caching headers. Firebase Hosting config is removed.
  - `apps/api` deploys as a **Render Web Service** (`cyberscout-api`, Free plan, `singapore` region, Python `3.12.10`, `gunicorn --workers 1 --threads 4 --timeout 60`), behind `ProxyFix` (1 hop), CORS locked to `ALLOWED_ORIGIN`, structured stdout JSON logging with secret redaction, and fail-closed startup secret checks.
  - Both Render services deploy via root [render.yaml](../render.yaml) with `autoDeployTrigger: checksPass`.
  - Background workers remain exclusively on GitHub Actions (no Render cron/workers).
  - Firebase ships **only** Firestore rules and indexes via `firebase deploy --only firestore` in `.github/workflows/deploy-firebase.yml`.
  - Outbound email uses HTTPS provider APIs (Brevo, Mailjet, Resend) only; no SMTP fallback is supported.

## ADR-010: Dependabot Grouping and Major-Upgrade Pinning

- **Context:** Unconstrained weekly Dependabot PRs create excessive churn across tooling and workflow dependencies, and unreviewed semver-major jumps in build/lint/runtime tooling can silently break CI or Render builds.
- **Decision:**
  - Cap open Dependabot version-update PRs at `open-pull-requests-limit: 3` per ecosystem (`npm`, `pip`, `github-actions`).
  - Group all `minor` and `patch` updates into a single grouped PR per ecosystem (`npm-minor-and-patch`, `pip-minor-and-patch`, `actions-minor-and-patch`).
  - Ignore `version-update:semver-major` for `typescript`, `vite`, `eslint`, `@eslint/js`, `mypy`, `gunicorn`, and the pinned GitHub Actions (`actions/checkout`, `actions/setup-node`, `actions/setup-python`, `actions/setup-java`, `actions/upload-artifact`) until upgraded deliberately.
- **Review Date:** `2027-02-28` (90 days from `2026-11-29`).

