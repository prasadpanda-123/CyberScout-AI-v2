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
