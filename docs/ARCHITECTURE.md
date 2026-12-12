# CyberScout AI v2 — Firebase Architecture & Product Blueprint

Prepared 29 Nov 2026 · Version 1.0 · Status: ready for product development

Scope: full redesign of CyberScout AI (v1 = Flask + PostgreSQL + React) onto Firebase, with a bulk email system for all registered users and administrators, flaw fixes from the v1 assessment, and new features. Free-tier numbers are from my last knowledge: re-check each provider's pricing page before committing.

## 1. Executive Summary

The v2 design keeps what was excellent in v1 (zero-trust verification, identity separation, audit trail, tests) and replaces the weak parts: in-process threads, the keep-alive hack, the 600-line pipeline function, the dual frontend, and single-recipient email.

| # | Decision | Why |
| --- | --- | --- |
| D1 | Firestore + Firebase Auth on the free Spark plan | Meets the zero-budget constraint. Cloud Functions and default Cloud Storage need the paid Blaze plan, so v2 uses neither. |
| D2 | Pipeline and email dispatch run as GitHub Actions workers (Python), not inside the web server | Removes threads/OOM risk (v1 Finding 1) and the Google Apps Script keep-alive (Finding 4). Free for public repos. |
| D3 | Users talk to Firestore directly through Security Rules; Flask shrinks to a small privileged API (admin, webhooks, unsubscribe, account export/delete) | Most traffic never touches the sleeping Render container. Replaces PostgreSQL RLS. |
| D4 | One React SPA on Firebase Hosting (Spark); Jinja2 legacy UI deleted | Fixes Finding 2 and isolates static asset bandwidth from Render's 5 GB/month pooled workspace limit (ADR-009). |
| D5 | Admin sessions are short-lived bearer tokens held in memory, with TOTP step-up | Firebase Hosting and Render are different origins, so cookies would be cross-site. Bearer tokens also remove CSRF as a class. |
| D6 | Email is a queue-based system: campaigns, sharded recipients, quota-aware multi-provider dispatcher, suppression list, one-click unsubscribe | Delivers to all users and admins within free-tier sending caps, safely and resumably. |
| D7 | Free-only verification becomes evidence-based 'Verified Free' with date and quote, re-checked every 14 days | A literal 100% guarantee is not achievable; evidence plus freshness is honest and defensible. |
| D8 | Firebase Emulator Suite for dev and CI | Free, fast tests of rules and workers with no cloud cost. |

## 2. Constraints (Zero-Budget Reality)

| Resource (free) | Limit to design around | Consequence |
| --- | --- | --- |
| Firestore reads/writes/deletes | about 50k / 20k / 20k per day, 1 GiB storage | Snapshot shards, client caching, sharded recipient lists (sections 5, 8, 11) |
| Cloud Functions, default Storage bucket | Blaze only | Workers on GitHub Actions; raw payloads kept compressed in a private data repo |
| GitHub Actions | Unlimited on public repos; about 2,000 min/month if private. Scheduled runs pause after 60 days of repo inactivity | Keep the repo public (open source anyway) and add a monthly heartbeat commit |
| Render free web service | Sleeps after 15 min idle (~1 min cold start), 512 MB RAM, 750 free instance hours/workspace/month, **5 GB/month pooled outbound bandwidth across all Render services** (suspends free services on exhaustion with no card) | Hosts `cyberscout-api` only; SPA moved to Firebase Hosting so static traffic cannot take down the API; no 24/7 uptime ping at launch; Render `healthCheckPath` uses `/health/live` (0 Firestore reads) |
| Firebase Hosting (Spark) | Free, ~360 MB/day transfer (~10 GB/month), 10 GB storage | Immutable asset cache headers, `<= 250 KB` gzipped initial JS bundle budget, compact snapshots, client IndexedDB caching |
| Email providers | Brevo about 300/day, Resend about 100/day, Mailjet about 200/day (verify) | Roughly 400 to 600 emails/day total: drives the digest frequency policy in section 8 |
| Firebase Auth | Email/password and Google sign-in free; email verification and reset mails sent by Firebase free | No SMS, no Identity Platform MFA (paid) |

Growth triggers (move to Blaze with a hard budget alert): more than 2k daily active users, Firestore storage over 800 MB, or mail demand above 600/day.

## 3. v1 Flaws Found and How v2 Fixes Them

| ID | Flaw in v1 | Sev | v2 fix |
| --- | --- | --- | --- |
| F1 | Background jobs as daemon threads in Gunicorn; lost on restart, split across workers | High | Job documents plus GitHub Actions runners; every stage idempotent and resumable |
| F2 | Two frontends (React and Jinja2) | Med | Single React SPA; legacy deleted |
| F3 | `run_pipeline_once` is 600+ lines, 14 stages inline | Med | Stage registry with a per-candidate state machine (section 7) |
| F4 | Daily scan depends on a Google Apps Script keep-alive; public trigger endpoint with shared secret | Med | Actions cron; no public trigger endpoint; Flask only receives authenticated admin calls |
| F5 | 1,280-line migration file with embedded SQL | Low | Firestore has no DDL; `schemaVersion` field per doc plus versioned migration scripts in `/migrations` |
| N1 | Fee regex treats `$` and `INR` as a fee signal, so prize money ('win $5,000') causes false rejects and contradiction quarantines | High | Context-aware rules that separate prize/stipend from fee context (section 7.3) |
| N2 | Scraped pages go into an LLM with no prompt-injection defence | High | Untrusted-data prompting, schema-validated output, LLM never decides approval |
| N3 | SSRF guard checks the URL only; DNS rebinding and redirects not covered | Med | Resolve, pin IP, re-validate every redirect hop |
| N4 | CSP allows `style-src 'unsafe-inline'`; SameSite=Lax cookies are the only CSRF defence | Med | Hashed/nonced styles; bearer tokens, so no ambient credentials |
| N5 | One recipient for email, no unsubscribe, no bounce handling, no consent record | High | Full email system (section 8) |
| N6 | One-time free verification; fees change after publish | Med | Re-verification every 14 days; auto-demote on change |
| N7 | No backups or disaster recovery plan, no alerting | High | Nightly encrypted export, restore drill, alert emails (section 12) |
| N8 | Audit log is append-only only because of DB grants; a compromised backend could rewrite via superuser | Med | Hash-chained audit entries plus periodic anchor outside the database |
| N9 | No account export/delete, no consent log | Med | `/me/export`, `/me/delete`, consent timestamps (DPDP Act 2023 / GDPR style rights) |
| N10 | Full-text search not defined for a NoSQL store | Med | Client-side index over compact snapshots (section 5.2) |
| N11 | Public `/setup` bootstrap endpoint | Med | Admin bootstrap by local CLI script only |
| N12 | Email OTP is the only admin second factor, so email outage means lockout | Med | TOTP authenticator plus recovery codes; email OTP as fallback |

## 4. Target Architecture

```
 Browser (React SPA, Firebase Hosting)
   |-- Firebase Auth (users)                       Rules-protected direct access
   |-- Firestore client SDK ---------------------> users/{uid}, saved, prefs, notifications,
   |                                               feed_snapshots (public read)
   |-- HTTPS bearer token ----> Flask API (Render free, Singapore)  [admin, webhooks, unsubscribe, /me/export, /me/delete]
                                  |-- Firebase Admin SDK --> Firestore (full access, server-side)
                                  |-- workflow_dispatch ---> GitHub Actions

 GitHub Actions workers (Python, Firebase Admin SDK)
   |-- pipeline.yml     cron + manual: discover, extract, classify, verify, collect, enrich, publish
   |-- mail-dispatch.yml cron: drains campaigns and digests within provider quotas
   |-- reverify.yml     cron: re-checks fees and link liveness
   |-- backup.yml       nightly encrypted export

 External: Tavily, Firecrawl, Groq, Gemini, Brevo / Resend / Mailjet, FCM (push), UptimeRobot
```

| Tier | Runs on | Owns |
| --- | --- | --- |
| Web | Firebase Hosting (Spark) | UI, client caching, search, preference center |
| Identity | Firebase Auth | Passwords (scrypt), Google sign-in, email verification, reset |
| Data | Firestore | All state; Security Rules for client access |
| Privileged API | Flask on Render | Admin actions, TOTP, audit logging (server-side only via the shared audit library), webhooks, unsubscribe |
| Workers | GitHub Actions | Pipeline, email dispatch, re-verification, backup |

## 5. Firestore Data Model

Collections are top-level unless noted. 'Client' means access through Security Rules; everything else is server-only (rules deny all client access).

### 5.1 Collections

| Collection / doc ID | Key fields | Client access |
| --- | --- | --- |
| `users/{uid}` | email, displayName, role (viewer), status, consent{announcements, digest, at}, prefs{categories, keywords, digestFreq, push}, createdAt, schemaVersion | Own doc read; limited field update (never role/status) |
| `users/{uid}/saved/{oppId}` | savedAt, note, applicationStatus | Own read/write |
| `users/{uid}/notifications/{id}` | title, oppId, read, createdAt | Own read; mark-read |
| `admins/{uid}` | email, role (admin or editor), totp (encrypted), recoveryHashes, status | None |
| `opportunities/{oppId}` | oppId = sha256(canonical URL), title, category, provider, deadline, lifecycle, verifiedFree{state, evidence, checkedAt}, score, scoreBreakdown, qualityStatus, linkHealth, rawRef | Public read of published only (via snapshot, direct doc read for detail) |
| `feed_snapshots/{n}` and `meta/feed_version` | Compact opportunity arrays (about 200 per doc, under 1 MB), version counter | Public read |
| `candidates/{id}` | url, state (DISCOVERED, EXTRACTED, CLASSIFIED, APPROVED, REJECTED, QUARANTINED, PROMOTED, FAILED), markdownHash, classification, verification{rule, evidence}, retries, lease | None |
| `sources/{id}` and `sources/{id}/health/{day}` | type, enabled, robotsOk, successRate, lastError | None |
| `runs/{id}` | trigger, startedAt, stages{name: counts, errors, ms}, status | None |
| `jobs/{id}` | type, params, status, requestedBy, lease\_until | None |
| `campaigns/{id}` | class, subject, bodyRef, segment, status (draft, approved, scheduled, sending, paused\_quota, done, cancelled), counts, approvals | None |
| `campaigns/{id}/shards/{n}` | up to 500 recipients: uid, email, state, attempts, providerMsgId; cursor | None |
| `mail_suppressions/{emailHash}` | reason (hard\_bounce, complaint, unsub\_all), at | None |
| `mail_quota/{provider_date}` | sent, limit, resetAt | None |
| `audit_logs/{seq}` | ts, actor, action, target, outcome, prevHash, hash | None (server-side only via the shared audit library; admin API read) |
| `audit_head/{id}` | seq, hash, updatedAt | None (server-side only via the shared audit library) |
| `admin_sessions/{jti}` | uid, issuedAt, mfaAt, revoked | None |
| `login_attempts/{key}` | count, firstAt, lockedUntil | None (admin login only; Firebase Auth throttles users) |
| `deletion_requests/{uid}` | requestedAt, status | Create own |

### 5.2 Query and Search Design

- Document IDs are deterministic (`sha256(canonical_url)`), so inserts are idempotent and dedupe is automatic.
- The app loads 5 snapshot shards (5 reads) instead of thousands of documents, checks `meta/feed_version` (1 read) before refetching, and caches in IndexedDB.
- Search is client-side with MiniSearch over the compact snapshot. This is free, instant, and avoids Algolia.
- Composite indexes are declared in `firestore.indexes.json` and deployed from CI.
- Raw collector payloads are preserved gzipped in the private `cyberscout-data` repo (`P3`); Firestore holds only `rawRef` (path plus SHA-256) and never raw payloads (1 GiB cap). In `P2`, only summarized fields and content hashes (`markdownHash`/`pageHash`) are written.

## 6. Security Architecture

### 6.1 Identity and Roles

- Users sign in with Firebase Auth (email/password, Google). Email verification is required before any email is sent to the address, which stops sign-ups used to spam third parties.
- Admins are separate Auth accounts, with `admins/{uid}` as the source of truth. Claims are advisory only; every admin API call re-checks the document and the session record.
- Roles: `admin` (everything) and `editor` (quarantine review and moderation only). Least privilege by endpoint.
- First admin is created by a local script using a service account. There is no public setup endpoint.

### 6.2 Admin Login Flow

1. Client signs in with Firebase Auth and obtains an ID token.
2. `POST /auth/admin/login` with the ID token and a TOTP code. The server verifies the token, `admins/{uid}`, the TOTP (secret encrypted with Fernet), and lockout state.
3. Server issues an access token: 15 min, signed, with `jti`, `uid`, `role`, `mfaAt`. It lives in memory only (never localStorage) and is renewable for up to 8 hours without re-entering TOTP.
4. Destructive actions (delete user, broadcast to everyone, role change) require TOTP step-up within the last 5 minutes.
5. Logout or 'kill all sessions' sets `revoked` on `admin_sessions`.

Ten one-time recovery codes are stored hashed. Email OTP is a fallback only.

### 6.3 Security Rules (baseline)

```
rules_version = '2';
service cloud.firestore {
  match /databases/{db}/documents {
    function signedIn() { return request.auth != null; }
    function own(uid) { return signedIn() && request.auth.uid == uid; }
    function locked() { return ['role','status','email','createdAt'];}

    match /feed_snapshots/{d} { allow read: if true; allow write: if false; }
    match /meta/{d}           { allow read: if true; allow write: if false; }
    match /opportunities/{id} { allow read: if resource.data.published == true; allow write: if false; }

    match /users/{uid} {
      allow read: if own(uid);
      allow create: if own(uid) && request.resource.data.role == 'viewer';
      allow update: if own(uid) &&
        !request.resource.data.diff(resource.data).affectedKeys().hasAny(locked());
      match /saved/{oid}         { allow read, write: if own(uid); }
      match /notifications/{nid} { allow read: if own(uid); allow update: if own(uid); }
    }
    match /deletion_requests/{uid} { allow create: if own(uid); }
    match /{path=**} { allow read, write: if false; }
  }
}
```

Every rule has a unit test in the emulator (read other user's doc, escalate role, write to opportunities, and so on).

### 6.4 Other Controls

- **App Check** (reCAPTCHA v3, free) on Firestore and Auth to stop abuse of the public Firebase API key.
- **CSP**: strict no-nonce policy (`default-src 'self'`, `script-src 'self' https://apis.google.com https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/`, `style-src 'self'`, no `unsafe-inline`, `connect-src` derived from the single API origin source + Google/Firebase endpoints, `frame-src` allowing `'self'`, Google sign-in, `<project>.firebaseapp.com`, and reCAPTCHA, `frame-ancestors 'none'`); Firebase Hosting (`firebase.json`) serves CSP, HSTS, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, and cache headers. CORS on Flask allows only an explicit comma-separated `ALLOWED_ORIGIN` list (`https://<project>.web.app` and optional `https://<project>.firebaseapp.com`; never `*`).
- **Audit chain**: `hash = SHA256(prevHash + canonical_json(entry))`. Written server-side only via the shared audit library (`workers/shared/audit`), serialized by a Firestore transaction on `audit_head`, and verified by an admin button and a nightly job. The head hash is committed to `cyberscout-data` daily as an external anchor (`P6`).
- **Secrets**: GitHub Actions secrets and Render env vars / Secret Files (`/etc/secrets/...`) only. Separate service accounts for API and workers, rotated every 90 days. API fails closed on missing/weak secrets at boot. Never in logs (JSON logger redaction filter).
- **Email safety**: HTTPS provider APIs only (Brevo, Mailjet, Resend; no SMTP fallback). Templates rendered in a sandboxed Jinja2 environment, admin HTML sanitized with an allowlist, CR/LF stripped from subjects and headers, unsubscribe links HMAC-signed with no open redirects.
- **Enumeration**: password reset and login return generic errors; Firebase handles user throttling.
- **Outbound fetch guard** (shared library): http/https only, DNS resolve then block private, link-local and metadata ranges (169.254.0.0/16, RFC 1918, loopback), pin the resolved IP, re-validate each redirect (max 3), cap size and time, no cookies.

## 7. Discovery Pipeline v2

### 7.1 Execution Model

- Trigger: Actions cron (00:00 IST = 18:30 UTC) or admin 'Run now', which makes the API create a `jobs` doc and call GitHub `workflow_dispatch` (fine-grained token, actions:write on this repo only).
- Each stage is a class with `select()`, `process(item)`, `commit()`; it reads candidates in a given state, advances them, and never touches unrelated stages. Stages are listed in a registry, so adding or reordering is configuration.
- Items carry `state`, `retries`, `lease`. A crash resumes from Firestore state. After 3 failures an item goes to `FAILED` (dead letter, visible in admin).
- Per-stage metrics are written to `runs/{id}`; per-source budgets (Tavily, Firecrawl, LLM calls) are enforced centrally.

### 7.2 Stages

| # | Stage | Input state | Output state | Notes |
| --- | --- | --- | --- | --- |
| 1 | Discover (Tavily) | none | DISCOVERED | Deterministic ID, idempotent insert, `TAVILY_MAX_QUERIES_PER_RUN=3` / `TAVILY_MAX_CREDITS_PER_RUN=5`, every URL treated untrusted (`safe_fetch` / `validate_public_url`) |
| 2 | Extract (own fetcher default; Firecrawl disabled via `FIRECRAWL_ENABLED=false`) | DISCOVERED | EXTRACTED | `robots.txt` respected, 2 MB cap, SSRF guard, hidden HTML & comment stripping; Firestore stores hash/size + pricing excerpts (`<= 2 KB` total) only (never full page text) |
| 3 | Classify (Groq primary, Gemini fallback) | EXTRACTED | CLASSIFIED | Section 7.4 (`AI_MAX_CLASSIFICATIONS_PER_RUN=25`, metadata JSON only) |
| 4 | Direct collectors | none | CLASSIFIED | Priority: GitHub Search API (3 split non-OR queries: `topic:bug-bounty archived:false`, `topic:ctf archived:false`, `topic:cybersecurity archived:false`; unauthenticated limit `10 req/min`, authenticated `GITHUB_TOKEN` `30 req/min`), CTFtime API, RSS first; LinkedIn stays excluded (`BLOCKED_DOMAINS`) |
| 5 | Normalize and dedupe | CLASSIFIED | CLASSIFIED / APPROVED / REJECTED / QUARANTINED | Canonical URL, fuzzy dedupe; direct collectors stay `unverified` (`direct_structured_source`) while extracted pages pass to `VerifyStage` |
| 6 | Verify free (rule engine) | CLASSIFIED | APPROVED / REJECTED / QUARANTINED | Section 7.3 (`p3_rule_engine_v1`) |
| 7 | Enrich & Promote | APPROVED | PROMOTED | Upsert `opportunities/{oppId}`, quality score + breakdown, lifecycle, link health, source health `sources/{id}/health/{day}`, update `lastSeenAt` |
| 8 | Raw archive (`cyberscout-data`) | transient | rawRef | Push gzipped JSONL (`<= 1 MB`) via GitHub Contents API (`DATA_REPO_TOKEN`), attach `rawRef` (`path` + `sha256`); failure recorded cleanly without aborting run |
| 9 | Publish | promoted | snapshots | Rebuild `feed_snapshots`, assert zero `verified_free`/unevidenced `verified`, bump `feed_version` |
| 10 | Notify | new or reopened | outbox | Section 8 (`P4`) |

### 7.3 Verified Free: Improved Rules

The label shown to users is 'Verified Free' with the evidence quote, source URL and last-checked date, not a bare 100% claim.

- Evidence object per claim: quote, character offset, hash of the page version. The quote must exist in the stored markdown.
- Fee detection needs context: currency or fee words (fee, cost, price, tuition, registration, payment, enroll) within a window of an apply/join/participate term. Prize context (prize, bounty, stipend, grant, reward, payout, 'up to', 'earn') cancels the match. Include ₹ and common currency codes.
- Negation handling: 'no registration fee', 'free of charge', 'no cost' count as affirmative free evidence.
- 'Free trial', 'freemium', 'free tier then paid' map to QUARANTINED with reason `conditional_free`, never APPROVED.
- Precedence stays: mandatory fee leads to REJECTED, contradictory leads to QUARANTINED, affirmative evidence leads to APPROVED. Missing or short content leads to QUARANTINED. No `'verified'` state survives without matching quote/offset/pageHash evidence.
- Re-verify active items every 14 days (`reverify.yml`). If the fee state changes, auto-demote (`published=false`, `qualityStatus=demoted`, reason recorded) and rebuild snapshots.
- Quality gate in CI (`python -m workers.pipeline.golden_gate`): golden set of `>= 200` short excerpts (`<= 500` chars) + `>= 30` prompt-injection corpus. Gate: false-approve under 1% and false-reject under 10%. The build fails if it regresses.
- Admin/editor Quarantine Review API (`GET /admin/api/candidates/quarantine`, `GET .../quarantine/{id}`, `POST .../quarantine/{id}/decision`, `/approve`, `/reject`) enforces mandatory reason on overrides, preserves honesty on overridden items lacking affirmative quotes, and writes every action to the audit chain (`<= 2,500` writes and `<= 6,000` reads per run).

### 7.4 Classification Safety

- Page content is untrusted data: stripped of hidden text and HTML comments, wrapped in delimiters, length-capped, with an injection-pattern screen.
- The model returns schema-constrained JSON validated with Pydantic. It has no tools and does not follow URLs.
- The LLM fills metadata only. Approval is decided by the deterministic rule engine, never by the model.
- Provider failover on 429, 5xx or timeout; per-run caps of 25 classifications to protect free quotas.

### 7.5 Scoring

Additive and transparent, with the breakdown stored on every opportunity: topic match 30, provider reputation 25, deadline urgency 20, quality 15, evidence confidence 10. Priority labels (Critical, High, Medium, Low) derive from the total.

### 7.6 Lifecycle and Link Health

Link check uses HEAD, falling back to ranged GET (many sites reject HEAD). Three consecutive failures across different days mark the link broken. Lifecycle: active, closing\_soon (7 days), expired, archived (90 days after expiry).

## 8. Email and Notification System

This is the main new capability: email to **all registered users and all administrators**, safely and within free-tier limits.

### 8.1 Message Classes

| Class | Examples | Recipients | Opt-out | Priority |
| --- | --- | --- | --- | --- |
| Security (P0) | Admin OTP, new admin login, password changed | Affected person | No | Reserved quota |
| Service (P1) | Policy changes, maintenance, account deletion confirmation | All verified users and admins | No (rare, low volume) | High |
| Ops alert (P1) | Pipeline failure, quota above 80%, bounce spike, audit-chain break | Admins only | Per admin | High |
| Announcement (P2) | New features, admin broadcast | Users and/or admins who consented | Yes | Normal |
| Digest (P3) | Daily or weekly personalized opportunities, deadline reminders | Subscribed users | Yes | Low |

Firebase Auth sends verification and password-reset emails itself, free, so they cost no provider quota.

### 8.2 Broadcast Flow (Admin to Everyone)

1. **Compose**: admin writes Markdown, which the server renders into the branded HTML and plain-text templates.
2. **Segment**: all users, all admins, everyone (deduplicated by email), by category subscribers, or a custom UID list. Filters applied automatically: verified email, account active, not suppressed, and class-appropriate consent.
3. **Preview and test**: render preview, test-send to the admin's own address.
4. **Approve**: 'everyone' broadcasts need TOTP step-up, and a second admin's approval when 2 or more admins exist (four-eyes rule).
5. **Materialize**: the API snapshots recipients into `campaigns/{id}/shards/{n}` (500 per doc), so later user changes never alter an in-flight send. Cost: one read per recipient, one write per 500.
6. **Dispatch**: `mail-dispatch.yml` takes a lease on the campaign, walks shards, and sends through the provider chain, writing progress to the shard once per batch of 25 sends (not per email).
7. **Report**: campaign page shows queued, sent, failed, bounced, unsubscribed, and estimated completion date.

### 8.3 Dispatcher Behaviour

- **Transport**: HTTPS provider APIs only (Brevo, Mailjet, Resend); no SMTP fallback.
- **API warm policy (Render free tier)**: `mail-dispatch.yml` must `curl` `/health/live` before sending and every 10 minutes while a campaign is active. `/u/<token>` unsubscribe and `/webhooks/<provider>` endpoints must be fast, idempotent, and cold-start tolerant.
- **Provider chain**: Brevo, then Mailjet, then Resend (configurable). Each has a daily counter in `mail_quota` and a reserve (P0 keeps 20% of the daily total).
- **Priority and fairness**: P0 first, then P1, P2, P3; inside a class, oldest campaign first.
- **Quota exhausted**: campaign becomes `paused_quota` and resumes automatically at the next reset. The admin UI shows 'about N days to complete', computed as recipients divided by daily capacity.
- **Idempotency**: key `campaignId:uid`; the dispatcher checks shard state before sending and records the provider message ID, so a crash cannot double-send within a batch.
- **Retries**: transient errors back off (1, 5, 30 min, up to 5 attempts); hard failures go to dead letter with the reason.
- **Schedule**: every 15 min on public repos; hourly if the repo is private (to stay inside 2,000 Actions minutes).
- **Kill switch**: admin pause or cancel is checked between batches; a global `mail_enabled` flag stops everything.

### 8.4 Compliance and Reputation

- Every non-security email carries `List-Unsubscribe` and `List-Unsubscribe-Post` (one-click) headers and a visible footer link to a signed `/u/<token>` endpoint, plus a preference center in the app.
- Consent is stored with a timestamp and source at sign-up, with separate toggles for announcements and digests.
- Bounce and complaint webhooks (Brevo, Resend, Mailjet) hit `/webhooks/<provider>` with signature or token verification and add the address to `mail_suppressions`. A hard bounce is suppressed immediately; three soft bounces suppress.
- Domain setup: SPF, DKIM, DMARC (start with p=none, move to quarantine) on the sender domain. A real, verified sending domain matters more than anything else for deliverability.
- This is engineering guidance, not legal advice. Check India's DPDP Act 2023 and any GDPR or CAN-SPAM exposure for the regions you serve.

### 8.5 Digest Capacity Policy

Free sending caps (about 400 to 600 per day) cannot serve a large user base with daily email. Policy:

- Default digest frequency is weekly; daily is opt-in. Deadline reminders only for saved items.
- Digests are built once per category-set (not per user), then personalized with name and tokens at render time.
- Zero-cost channels carry most notifications: in-app notification feed, FCM web push (free, unlimited), and a public RSS/Atom feed.
- Admin dashboard shows the capacity planner (users divided by daily capacity) so you know when to upgrade.

### 8.6 Admin Email Features

Campaign list and detail, templates, segment builder, test send, suppression list viewer with manual removal (audited), provider health and quota meters, per-campaign export of delivery results.

## 9. API Surface

Users need no Flask for normal use; they read and write Firestore directly under the rules.

| Method | Endpoint | Auth | Purpose |
| --- | --- | --- | --- |
| GET | `/`, `/health/live`, `/health/ready` | Public | Root service identifier (`{"service": "cyberscout-api"}`), dependency-free liveness (`/health/live`, Render `healthCheckPath` + warm ping; 0 Firestore calls), and 60s-cached Firestore readiness (`/health/ready`) |
| POST | `/auth/admin/login`, `/auth/admin/refresh`, `/auth/admin/logout` | ID token + TOTP | Admin session lifecycle |
| GET/POST | `/u/<token>` | Signed token | One-click unsubscribe and preferences |
| POST | `/webhooks/<provider>` | Provider signature | Bounce, complaint, unsubscribe events |
| GET | `/me/export` | User ID token | Download own data (JSON) `(P5)` |
| POST | `/me/delete` | User ID token | Delete Auth user and all owned data `(P5)` |
| GET/POST | `/admin/api/runs`, `/runs/{id}`, `/runs/trigger` | Admin | Pipeline control and telemetry |
| CRUD | `/admin/api/sources`, `/opportunities`, `/candidates/quarantine` | Admin or Editor | Source health, moderation, quarantine decisions |
| CRUD | `/admin/api/users`, `/admins` | Admin | List, disable, delete users; invite or revoke admins |
| CRUD | `/admin/api/campaigns` + `/preview /test /approve /send /pause /cancel /report` | Admin | Email system |
| GET | `/admin/api/mail/quota`, `/suppressions`, `/audit`, `/audit/verify` | Admin | Operations views |
| POST | `/admin/api/backup/run`, `/settings` | Admin | Backups and feature flags |

All admin endpoints validate input with schemas, enforce role, write an audit entry, and return typed errors.

## 10. Frontend Changes

- Vite + React 19 + TypeScript stay; routing, TanStack Query, Tailwind, Radix, Zod and react-hook-form stay.
- `auth-context` uses Firebase `onAuthStateChanged` instead of `/api/me`; `lib/api.ts` is split into `firestore.ts` (user data) and `adminApi.ts` (bearer client with in-memory token).
- TanStack Query persisted to IndexedDB. Snapshot version check before refetch.
- New pages: Preference Center, Saved with application tracker, Notification Center, Account (export/delete), Admin Campaigns, Admin Quota and Mail Health, Admin Audit Verify, Admin Quarantine Review with evidence diff.
- PWA with offline feed, installable; FCM web push opt-in.
- Accessibility (WCAG AA) and Lighthouse budget enforced in CI.

## 11. Free-Tier Budget (Worked Example)

| Item | Estimate | Result |
| --- | --- | --- |
| Visit (feed 5 + version 1 + prefs 1 + saved about 10 + notifications about 10) | about 27 reads uncached, about 12 cached | 50k reads/day supports about 1.8k to 4k visits/day |
| Pipeline run (300 candidates, about 5 writes each, plus snapshots) | about 1.6k writes | Under 10% of daily writes |
| Broadcast to 1,000 users | 1,000 reads + 2 shard writes + about 40 progress writes | Negligible |
| Digest weekly to 1,000 users | 1,000 emails over 2 to 3 days | Fits the provider chain; daily would not |
| Storage | about 3 KB per opportunity, 20k items = 60 MB | Well under 1 GiB |

## 12. Operations

- **Observability**: JSON logs with run and correlation IDs; `runs` documents hold stage metrics; admin health tiles show last run, quota burn, quarantine backlog, dead-letter count, bounce rate.
- **Alerts** (email to admins plus push): pipeline failure, any stage error rate above 20%, Firestore reads above 80%, mail quota above 80%, bounce rate above 5%, five failed admin logins in 10 minutes, audit chain break, source failing 3 days in a row.
- **Backups**: nightly Admin SDK export to gzipped JSONL, encrypted with `age`, pushed to the private `cyberscout-backups` repo. Retention: 30 daily and 12 weekly. Monthly restore drill into the emulator. Managed Firestore exports and PITR need Blaze, so this replaces them.
- **Uptime & Health Check Split**: no 24/7 external uptime ping at launch (conserves Render's 750 free instance hours/month; users read Firestore directly). Render probes `healthCheckPath` roughly every ~5s while awake, so `render.yaml` points exclusively at `/health/live` (dependency-free, 0 Firestore reads; also used by `mail-dispatch.yml` every 10 min during active campaigns). `/health/ready` verifies Firestore connectivity via the cheapest missing-doc sentinel (`_health/ping`, noting every Firestore `.get()` costs 1 read even when missing) and caches its result in-process for 60s for explicit readiness checks.
- **Runbooks** in `/docs/runbooks`: key rotation, provider outage, quota breach, suspected admin compromise (revoke sessions, rotate service accounts, verify audit chain), restore from backup.

## 13. Testing, CI/CD, Environments

- Projects: `cyberscout-dev` and `cyberscout-prod` (both Spark; Auth, Firestore, Hosting, App Check, FCM). Local development on the Firebase Emulator Suite (Auth, Firestore, Hosting).
- CI (GitHub Actions): lint, type-check, unit tests, **Security Rules tests**, worker tests against the emulator, `gunicorn` boot + health smoke test, API origin sync check, `<= 250 KB` gzipped initial JS bundle budget, Firebase Hosting header + headless Chrome CSP check, Render Blueprint validation, golden-set verification gate, frontend build and a11y check, dependency audit (`pip-audit`, `npm audit` on prod + `apps/web` plus non-blocking root audit report), secret scan.
- CD: merge to `main` passes CI (`autoDeployTrigger: checksPass` ships `cyberscout-api` to Render); `.github/workflows/deploy-firebase.yml` gates automatic `dev` deploys behind `vars.FIREBASE_DEPLOY_ENABLED == 'true'` (`firebase deploy --only hosting,firestore`, failing closed if `FIREBASE_PROJECT_ID` or secret is unset), while prod deploys require manual `workflow_dispatch` (`confirm=prod`) and a protected `production` GitHub Environment approval gate.
- Security test checklist (run as part of Phase 6): IDOR on every collection, role escalation through user doc update, admin token replay after logout, TOTP brute force and lockout, template and header injection in campaigns, unsubscribe token forgery and open redirect, SSRF through collectors, prompt injection corpus against the classifier, webhook spoofing, CORS misconfiguration.
- Test target: at least the v1 suite coverage (75+ files) rebuilt around the emulator.

## 14. Feature Backlog

| Priority | Feature |
| --- | --- |
| MVP | Auth (email, Google), verified email, feed with client search and filters, save/bookmark, in-app notifications, admin dashboard, run control, quarantine review, audit chain, broadcast email with unsubscribe and suppression |
| V1 | Preference center, weekly/daily digest, deadline reminders, FCM push, application tracker, ICS export, RSS/Atom output, source health dashboard, editor role, 4-eyes approval, report-a-broken-link, account export and delete |
| V2 | Per-opportunity static pages for SEO, keyword alerts, public read-only JSON API, multi-language digest, opportunity recommendations from saved items, admin analytics (click-through via redirect-free tracking) |

Note: SPA Hosting stays within Firebase Spark (~360 MB/day transfer, 10 GB storage) via the `<= 250 KB` gzipped initial JS bundle budget; any V2 static SEO pages must stay within Hosting transfer/storage quotas.

Things that were missing from the brief and are now included: unsubscribe and consent, bounce handling, backups and DR, alerting, App Check, account deletion, quota budgeting, search strategy, emulator testing, schema versioning, robots.txt and ToS compliance for sources, admin role separation (admin and editor), and a prompt-injection defence.

## 15. Delivery Roadmap

Sizing: S about 1 week, M about 2 to 3 weeks, L about 4 weeks of part-time effort.

| Phase | Size | Deliverables | Acceptance criteria |
| --- | --- | --- | --- |
| P0 Foundations | S | Monorepo, Firebase projects, emulator config, shared schemas (JSON Schema to TS and Pydantic types), CI skeleton, baseline rules | `pytest` and rules tests green in CI against the emulator |
| P1 Identity and security | M | User auth and profile, admin bootstrap CLI, TOTP login, admin tokens, audit chain, App Check, CSP | Every rule tested; privilege-escalation tests fail as expected; chain verify passes |
| P2 Pipeline core | M | Job runner, stage registry, GitHub/CTFtime/RSS collectors, normalize, dedupe, scoring, snapshots, link health | Full run end-to-end in under 15 min; crash mid-run resumes without duplicates |
| P3 AI discovery and verification | M | Tavily, Firecrawl, classifier with failover, injection defences, rule engine, golden set, quarantine UI, re-verification, gzipped raw payload archiving to `cyberscout-data` (`rawRef` path + SHA-256 in Firestore) | Golden set gate met (under 1% false approve); injection corpus passes |
| P4 Email system | L | Providers, quota ledger, campaigns, shards, dispatcher, unsubscribe, webhooks, digests | Broadcast to 500 test recipients completes across a simulated quota pause with zero duplicates; unsubscribe and bounce suppress correctly |
| P5 Frontend | L | User portal, admin portal, `/me/export` & `/me/delete`, PWA, push, preference center | Lighthouse and a11y budgets met; all journeys work with a cold Render container |
| P6 Hardening and launch | M | Backups and restore drill, daily `audit_head` external anchor in `cyberscout-data`, alerts, runbooks, security checklist, load check on quotas, soft launch | Restore drill passes; checklist signed off; quota alarms fire in a test |

Build order matters: P1 before anything user-facing, and P2 before P3, so the pipeline is validated on high-signal API sources before tackling fragile HTML ones.

## 16. Risks and Open Decisions

| Risk or decision | Mitigation or recommendation |
| --- | --- |
| Free-tier limits change | Quota module reads limits from config; capacity planner in admin; migration path to Blaze documented |
| Render cold start delays admin actions by about 30–60 s | UI shows a 'waking server' state with timeout/retry; users unaffected; `mail-dispatch.yml` warms `/health/live` while campaigns run |
| Provider free plans may restrict bulk or marketing mail | Verify terms; keep the provider adapter interface so a swap is a config change |
| Firestore admin SDK bypasses rules | Dedicated least-privilege service accounts; code review on any write path; audit chain |
| Fee verification is heuristic | Evidence display, 14-day re-check, user 'report' button, admin override with audit |
| Public repo exposes code | Intended (open source); no secrets in repo; secret scanning on |
| Open decision: sender domain | Needs a domain (or a free-tier subdomain) with SPF, DKIM, DMARC before P4 launch |
| Open decision: second admin for four-eyes | Recommend inviting at least one trusted second admin before the first broadcast |

## Appendix A: Environment Variables

| Variable | Used by | Purpose |
| --- | --- | --- |
| `FIREBASE_SERVICE_ACCOUNT_API`, `FIREBASE_SERVICE_ACCOUNT_FILE`, `FIREBASE_SERVICE_ACCOUNT_WORKER`, `FIREBASE_SERVICE_ACCOUNT_DEPLOY` | API, workers, CI | Separate least-privilege credentials (JSON, base64, or Render Secret File `/etc/secrets/...`) |
| `ADMIN_TOKEN_SIGNING_KEY`, `TOTP_ENCRYPTION_KEY`, `UNSUB_HMAC_KEY` | API | Token signing, TOTP at rest, unsubscribe links (fail-closed if missing/weak in prod) |
| `ALLOWED_ORIGIN` | API | Explicit comma-separated CORS allowlist (`https://<project>.web.app` and optional `https://<project>.firebaseapp.com`; no wildcard) |
| `PYTHON_VERSION`, `NODE_VERSION` | Render, CI | Runtime pins (`3.12.10` in `render.yaml`, `20` in `.nvmrc`) |
| `API_ORIGIN` | Web build & Hosting CSP | Single canonical API origin (`deployment.config.json` / env) driving `VITE_API_BASE_URL` and `firebase.json` `connect-src` |
| `VITE_FIREBASE_*`, `VITE_API_BASE_URL`, `VITE_USE_EMULATORS`, `VITE_APPCHECK_DEBUG_TOKEN` | Web build | Public Firebase web SDK config, API origin (derived from `API_ORIGIN`), and optional emulator/App Check debug flags |
| `GITHUB_DISPATCH_TOKEN`, `GITHUB_REPO` | API | Manual pipeline and dispatch runs |
| `TAVILY_API_KEY`, `FIRECRAWL_API_KEY`, `GROQ_API_KEY`, `GEMINI_API_KEY` | Workers | Discovery and classification |
| `BREVO_API_KEY`, `MAILJET_KEY`/`MAILJET_SECRET`, `RESEND_API_KEY`, `MAIL_FROM` | Workers, API | Email providers |
| `WEBHOOK_SECRET_<PROVIDER>` | API | Webhook verification |
| `BACKUP_AGE_PUBLIC_KEY`, `BACKUPS_REPO`, `BACKUPS_REPO_TOKEN` | Backup workflow | Encrypted export to `cyberscout-backups` |
| `DATA_REPO`, `DATA_REPO_TOKEN` | Workers | Gzipped raw payloads & daily audit head anchors in `cyberscout-data` |
| `MAIL_ENABLED`, `MAIL_P0_RESERVE_PCT`, `FIRECRAWL_ENABLED`, `AI_MAX_CLASSIFICATIONS_PER_RUN` | All | Feature flags and budgets |

## Appendix B: Repository Layout

```
/apps/web          React SPA (Firebase Hosting)
/apps/api          Flask privileged API (Render Web Service, gunicorn)
/workers           pipeline/, mail/, reverify/, backup/, shared/ (ssrf guard, quota, audit)
/packages/schemas  JSON Schema source of truth
/firebase          firestore.rules, firestore.indexes.json
/migrations        versioned data migrations (schemaVersion bumps)
/tests             rules/, workers/, api/, e2e/, golden_set/
/.github/workflows ci.yml, deploy-firebase.yml, pipeline.yml, mail-dispatch.yml, reverify.yml, backup.yml
/docs              architecture, decisions, deployment, runbooks, threat model
/render.yaml       Render Blueprint (cyberscout-api only)
/firebase.json     Firebase Hosting, Firestore rules/indexes, and local emulator config
/deployment.config.json Single canonical API origin source
```
