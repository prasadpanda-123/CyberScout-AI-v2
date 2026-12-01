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
- **Decision:** Override `@grpc/grpc-js` to fixed `^1.14.7` (eliminating all 4 high advisories across `apps/web` and `tests/rules`), and accept remaining dev-only moderate `firebase-tools` advisories temporarily without risky overrides; keep `npm audit --omit=dev --audit-level=moderate` and `npm audit --workspace=apps/web --audit-level=moderate` blocking in CI, and upload the full root `npm audit` report via a non-blocking CI step.
- **Rationale:** Neither `firebase` emulator tooling nor `firebase-tools` ships in the `apps/web` static bundle or `apps/api` runtime.
- **Review Date:** `2026-12-29` (30 days from `2026-11-29`), alongside Dependabot alerts.

## ADR-008: Render API Hosting & Firebase Separation (P0.5; partially superseded by ADR-009)

- **Context:** Consolidate Flask privileged API hosting on Render while keeping workers on GitHub Actions and restricting Firebase to backend services.
- **Decision:**
  - `apps/api` deploys as a **Render Web Service** (`cyberscout-api`, Free plan, `singapore` region, Python `3.12.10`, `gunicorn --workers 1 --threads 4 --timeout 60`), behind `ProxyFix` (1 hop), CORS locked to `ALLOWED_ORIGIN`, structured stdout JSON logging with secret redaction, and fail-closed startup secret checks.
  - Background workers remain exclusively on GitHub Actions (no Render cron/workers).
  - Outbound email uses HTTPS provider APIs (Brevo, Mailjet, Resend) only; no SMTP fallback is supported.
  - *(Static SPA hosting on Render from initial P0.5 was superseded by ADR-009.)*

## ADR-009: Move Static SPA to Firebase Hosting (P0.6; partially supersedes ADR-008)

- **Context:** Render's Hobby workspace pools **5 GB/month** outbound bandwidth across all services and suspends free services on exhaustion when no payment method is attached. Static-site asset traffic must not be able to take down `cyberscout-api`.
- **Decision:**
  - Move `apps/web` back to **Firebase Hosting (Spark, free)** (~360 MB/day transfer, 10 GB storage) configured in root [firebase.json](../firebase.json) with SPA fallback rewrite (`** -> /index.html`), strict no-nonce CSP + security headers, immutable `/assets/**` cache headers, and `no-cache` for `/` / `/index.html` / `/firebase-messaging-sw.js`.
  - Remove the static site service from [render.yaml](../render.yaml); Render hosts **only** `cyberscout-api`.
  - Derive both `VITE_API_BASE_URL` and `firebase.json` CSP `connect-src` from a single canonical source ([deployment.config.json](../deployment.config.json) / `API_ORIGIN` via `scripts/sync_api_origin.py`).
  - Enforce an initial JS gzipped bundle budget of `<= 250 KB` in CI (`scripts/check_bundle_budget.py`).
  - Set `ALLOWED_ORIGIN` on `cyberscout-api` to an explicit comma-separated allowlist (`https://<project>.web.app` and, if used, `https://<project>.firebaseapp.com`; never `*`).
  - Replace always-on 24/7 UptimeRobot keep-warm pings at launch with on-demand / active-campaign warm pings (`mail-dispatch.yml` curls `/health/live` before sending and every 10 min while a campaign is active), and ensure `/u/<token>` and `/webhooks/<provider>` are fast, idempotent, and cold-start tolerant.

## ADR-010: Dependabot Grouping and Major-Upgrade Pinning

- **Context:** Unconstrained weekly Dependabot PRs create excessive churn across tooling and workflow dependencies, and unreviewed semver-major jumps in build/lint/runtime tooling can silently break CI or Render builds.
- **Decision:**
  - Cap open Dependabot version-update PRs at `open-pull-requests-limit: 3` per ecosystem (`npm`, `pip`, `github-actions`).
  - Group all `minor` and `patch` updates into a single grouped PR per ecosystem (`npm-minor-and-patch`, `pip-minor-and-patch`, `actions-minor-and-patch`).
  - Ignore `version-update:semver-major` for `typescript`, `vite`, `eslint`, `@eslint/js`, `mypy`, `gunicorn`, and the pinned GitHub Actions (`actions/checkout`, `actions/setup-node`, `actions/setup-python`, `actions/setup-java`, `actions/upload-artifact`) until upgraded deliberately.
- **Review Date:** `2027-02-28` (90 days from `2026-11-29`).

## ADR-011: Deploy Gates, Dev-Only Auto-Deploy, and Protected Prod Environment

- **Context:** Automatic `workflow_run` deploys must never fail before environment secrets exist or accidentally target production without explicit approval.
- **Decision:**
  - Gate automatic post-CI `workflow_run` deploys in `.github/workflows/deploy-firebase.yml` behind `vars.FIREBASE_DEPLOY_ENABLED == 'true'`, targeting `cyberscout-dev` / `dev` only.
  - Remove any `cyberscout-prod` fallback default for `FIREBASE_PROJECT_ID`; fail closed if unset.
  - Restrict `deploy-prod` strictly to manual `workflow_dispatch` with `target == 'prod'`, `confirm == 'prod'`, and the protected `production` GitHub Environment requiring manual approval.
  - Grant the deploy service account least-privilege single-project roles only (`Firebase Rules Admin`, `Cloud Datastore Index Admin`, and `Firebase Hosting Admin`; never Owner or Editor).

## ADR-012: Strict No-Nonce CSP Allowances for App Check & Firebase Auth (P1)

- **Context:** Firebase App Check (`ReCaptchaV3Provider` in `@firebase/app-check`) dynamically loads `https://www.google.com/recaptcha/api.js` and `https://www.gstatic.com/recaptcha/` scripts, and Firebase Auth popup/redirect OAuth (`signInWithPopup` / `signInWithRedirect` in `@firebase/auth`) dynamically loads Google's GAPI loader `https://apis.google.com/js/api.js` (plus `gapi.iframes` chunks under `https://apis.google.com`). A `script-src 'self'` policy blocks both flows and raises `auth/internal-error`.
- **Decision:**
  - Keep the strict no-nonce, no-`unsafe-inline`, no-`unsafe-eval` CSP generated from `deployment.config.json` into `firebase.json` by `scripts/sync_api_origin.py`:
    - `script-src`: `'self' https://apis.google.com https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/`
    - `frame-src`: `'self' https://accounts.google.com https://<target-project>.firebaseapp.com https://www.google.com https://recaptcha.google.com` (generated per environment by `scripts/sync_api_origin.py`, so `cyberscout-dev` includes only `cyberscout-dev.firebaseapp.com` and `cyberscout-prod` is injected only in prod builds; `'self'` also supports same-origin `/__/auth/iframe`)
    - `connect-src`: `'self' {api_origin} https://*.googleapis.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://firestore.googleapis.com` (`*.googleapis.com` covers `identitytoolkit`, `securetoken`, `firestore`, `content.googleapis.com`, `www.googleapis.com`, and `content-firebaseappcheck.googleapis.com`)
    - `img-src`: `'self' data:` (no third-party user avatar `<img>` is rendered in UI; add `https://*.googleusercontent.com` only if user avatar rendering is introduced later)
  - Note: post-account-selection OAuth callback completion in a signed-in Google session remains unverified automatically (`scripts/check_live_csp.py` stops at the Google account chooser).
  - Also block enabling `users/{uid}.consent.announcements` or `.digest` until `request.auth.token.email_verified == true`.



