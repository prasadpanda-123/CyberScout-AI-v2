# CyberScout AI v2 — Threat Model (Baseline)

Living threat model updated alongside every phase. Controls marked `(P0)` are active now; later phases carry their target phase tag.

## 1. Trust Boundaries

| Boundary | Untrusted Input | Primary Control |
| --- | --- | --- |
| Browser -> Firebase Hosting | Static SPA assets, headers, CSP | Strict no-nonce CSP (`script-src 'self'`, `style-src 'self'`, `connect-src` synced from single `API_ORIGIN`, `frame-ancestors 'none'`), HSTS, `nosniff`, `Referrer-Policy`, `Permissions-Policy` in `firebase.json` `(P0.6)` |
| Browser -> Firestore | User profile/saved/notification writes | Firestore Security Rules (`firebase/firestore.rules`) `(P0)`; App Check `(P1)` |
| Browser -> Privileged Flask API | Admin auth, destructive actions, `/me/*` | Firebase ID token + TOTP + 15-min in-memory bearer token + `ProxyFix` (1 hop) + explicit multi-origin `ALLOWED_ORIGIN` CORS `(P0.5/P0.6/P1)` |
| Render API Boot -> Runtime Config | Env vars, Secret Files | Fail-closed boot check rejecting missing, short (<32 chars), or default secrets and wildcard CORS `(P0.5)` |
| Webhooks / Unsubscribe -> API | Provider callbacks, `/u/<token>` | Provider HMAC/signature verification `(P4)`, signed HMAC unsubscribe token `(P4)` |
| Workers -> External Web / APIs | Scraped HTML/markdown, redirects, DNS | Single SSRF guard (DNS resolve, private/metadata IP block, IP pin, max 3 redirects) `(P2)` |
| Scraped Content -> LLM Classifier | Prompt injections, hidden HTML | Strip hidden/comments, delimit untrusted text, Pydantic schema validation, deterministic rule engine `(P3)` |
| Server -> `audit_logs` | Concurrent API/worker writes, tampering | Server-side only via `workers/shared/audit` transaction on `audit_head/current` `(P0)` + daily external anchor in `cyberscout-data` `(P6)` |

## 2. Mitigated Threat Scenarios

- **Privilege escalation via `users/{uid}`:** Rules enforce `role == 'viewer'`, `status == 'active'`, `email == auth.token.email`, `createdAt == request.time`, `schemaVersion == 1`, strict key allowlists on create, and deny updates to locked fields `(P0)`.
- **Unverified / hidden opportunity leak:** `opportunities/{oppId}` rules permit read iff `resource.data.published == true`; clients never write `opportunities` or `feed_snapshots` `(P0)`.
- **Audit log tampering or fork:** Clients have zero access to `audit_logs` and `audit_head`; concurrent server writers serialize on `audit_head/current`; `verify_audit_chain` detects gaps, mutated entries, and head mismatches `(P0)`.
- **CORS & Proxy Spoofing:** `ProxyFix` trusts exactly 1 Render proxy hop (`x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=1`). CORS allows exact `ALLOWED_ORIGIN` entries only (wildcard `*` rejected at boot; unknown preflights return `403`) `(P0.5)`.
- **Fail-closed Boot & Log Redaction:** Production boot fails closed on missing, weak (<32 chars), or default secrets and invalid service accounts; stdout JSON logger redacts bearer tokens, private keys, and runtime secrets `(P0.5)`.
- **Secret exposure:** No secrets committed to repo or client bundle; Gitleaks pre-commit hook and CI secret scan active `(P0/P0.5)`. Separate fine-grained tokens for `cyberscout-data` (`DATA_REPO_TOKEN`) and `cyberscout-backups` (`BACKUPS_REPO_TOKEN`) `(P2/P6)`.
