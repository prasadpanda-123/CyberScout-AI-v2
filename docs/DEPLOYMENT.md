# Deployment Guide (Firebase Hosting + Render API)

Architecture overview (ADR-009):
- **Firebase Hosting (Spark, free):** Serves `apps/web/dist` with SPA rewrite (`** -> /index.html`), strict no-nonce CSP, security headers, and cache rules configured in [firebase.json](../firebase.json). Isolates static-site traffic from Render's pooled workspace bandwidth limit.
- **`cyberscout-api` (Render Web Service, Free, Singapore):** Runs `gunicorn apps.api.wsgi:app --workers 1 --threads 4 --timeout 60 --bind 0.0.0.0:$PORT` with `PYTHON_VERSION=3.12.10` and `healthCheckPath: /health/live` from [render.yaml](../render.yaml).
- **Firebase Backend (`cyberscout-dev` / `cyberscout-prod`):** Used for Auth, Firestore, Hosting, App Check, and FCM. Deployed via `firebase deploy --only hosting,firestore` (`dev` alias until P6).
- **GitHub Actions:** Runs CI gates (`<= 250 KB` gzipped initial JS budget, CSP/header check, origin sync check, emulator tests), deploys Hosting + Firestore, and runs scheduled/manual workers.

---

## 1. First-Time Setup Checklist

1. **Create Firebase Projects (Manual, before P1 deploys)**
   - Create `cyberscout-dev` (already aliased as `dev` in [.firebaserc](../.firebaserc)) and `cyberscout-prod` on the **Spark (free)** plan.
   - Enable **Firestore Database**, **Firebase Hosting**, and **Firebase Auth** (Email/Password + Google).
   - Enable **App Check** (reCAPTCHA v3) and obtain the web SDK public config (`VITE_FIREBASE_*`).
   - Create separate least-privilege service accounts (`cyberscout-api`, `cyberscout-worker`, and a per-project deploy service account `FIREBASE_SERVICE_ACCOUNT_DEPLOY`):
     - `cyberscout-deploy`: **Firebase Rules Admin** (`roles/firebaserules.admin`), **Cloud Datastore Index Admin** (`roles/datastore.indexAdmin`), and **Firebase Hosting Admin** (`roles/firebasehosting.admin`) on that one project only.
     - `cyberscout-api`: **Firebase Authentication Admin** (`roles/firebaseauth.admin`) + **Cloud Datastore User** (`roles/datastore.user`) on that one project only.
     - `cyberscout-worker` (P2+): **Cloud Datastore User** (`roles/datastore.user`) on that one project only (never Owner/Editor, zero Auth or Hosting deploy access). Note: Firestore IAM is project-wide (Rules apply only to client SDKs), so `roles/datastore.user` technically permits reads/writes across `admins`, `admin_sessions`, `users`, and mail collections beyond the pipeline collections; defense relies on excluding `TOTP_ENCRYPTION_KEY`, `ADMIN_TOKEN_SIGNING_KEY`, `UNSUB_HMAC_KEY`, and `roles/firebaseauth.admin` from worker environments plus `--require-hashes` dependency locking in `requirements-worker.lock`.

2. **Create Render API Service from Blueprint**
   - In Render Dashboard, select **New -> Blueprint** and connect this repository (`branch: main`, [render.yaml](../render.yaml) deploys `cyberscout-api` only).
   - Note the assigned Render URL (which may carry a random suffix if the base service name is taken) and sync [deployment.config.json](../deployment.config.json) + [firebase.json](../firebase.json) via `python scripts/sync_api_origin.py --origin <RENDER_URL> --write-config`.
   - Set all `sync: false` variables prompted for `cyberscout-api`:
     - `FIREBASE_SERVICE_ACCOUNT_API` (raw JSON or base64-encoded JSON) *or* mount a Render Secret File at `/etc/secrets/firebase-service-account-api.json` and set `FIREBASE_SERVICE_ACCOUNT_FILE=/etc/secrets/firebase-service-account-api.json`.
     - `ADMIN_TOKEN_SIGNING_KEY` (>= 32 random chars)
     - `TOTP_ENCRYPTION_KEY` (valid Fernet key, >= 32 chars)
     - `UNSUB_HMAC_KEY` (>= 32 random chars)
     - `ALLOWED_ORIGIN`: comma-separated Hosting origins, e.g. `https://cyberscout-dev.web.app,https://cyberscout-dev.firebaseapp.com` (**never** `*`).

3. **Configure Single API Origin, GitHub Environments & Deploy Gates**
   - Repository Variable `FIREBASE_PROJECT_ID` (for `dev`): set to `cyberscout-dev` (**no default** in workflow; deploy fails closed if unset, and auto-deploy rejects non-dev targets).
   - Repository Variable `FIREBASE_DEPLOY_ENABLED`: set to `'true'` only when you want automatic post-CI `workflow_run` deploys to `dev` enabled (default disabled/unset so CI stays green before provisioning).
   - GitHub Environment `pipeline-dev` (P2+): configure **Deployment branches and tags -> Selected branches and tags -> `main`** so only `main` runs can read worker secrets, and store `FIREBASE_SERVICE_ACCOUNT_WORKER` (`cyberscout-worker` JSON key for `cyberscout-dev`) inside `pipeline-dev` Environment secrets (bound solely to the single pipeline execution step).
   - GitHub Environment `production`: configure **Required reviewers** (your approval) and set environment-scoped `FIREBASE_SERVICE_ACCOUNT_DEPLOY`, `FIREBASE_PROJECT_ID=cyberscout-prod`, `API_ORIGIN`, and `VITE_FIREBASE_*`. Production deploys only run via manual `workflow_dispatch` with `target=prod` and `confirm=prod`.
   - Repository Variable `API_ORIGIN` (defaults to `apiOrigin` in [deployment.config.json](../deployment.config.json)): set to the exact deployed `cyberscout-api` URL from step 2. Both `apps/web/vite.config.ts` (`VITE_API_BASE_URL`) and `scripts/sync_api_origin.py` (`firebase.json` CSP `connect-src`) derive from this single canonical source without hardcoding it elsewhere.
   - Repository Variables for web build: `VITE_FIREBASE_API_KEY`, `VITE_FIREBASE_AUTH_DOMAIN`, `VITE_FIREBASE_PROJECT_ID`, `VITE_FIREBASE_APP_ID`, `VITE_FIREBASE_MESSAGING_SENDER_ID`, `VITE_FIREBASE_APPCHECK_SITE_KEY`.
   - Repository Secret `FIREBASE_SERVICE_ACCOUNT_DEPLOY` (`dev` project): JSON key for deploying Hosting + Firestore to `dev`.
   - **API tokens:** [pipeline.yml](../.github/workflows/pipeline.yml) passes GitHub's built-in `secrets.GITHUB_TOKEN` (`30 req/min` GitHub Search API rate limit; unauthenticated fallback is `10 req/min`). Default GitHub seed queries avoid mixing `OR` across `topic:` qualifiers (`topic:bug-bounty archived:false`, `topic:ctf archived:false`, `topic:cybersecurity archived:false` = 3 requests/run, well within both limits). CTFtime and RSS need no token.
   - Repository Variable `PIPELINE_ENABLED`: set to `'true'` when ready to enable the daily `18:30 UTC` `pipeline.yml` schedule and monthly push to the dedicated `heartbeat` branch (never `main`). **50-day check reminder:** GitHub docs tie the 60-day schedule auto-disable window to default-branch activity and do not confirm orphan-branch commits reset it (`UNVERIFIED`), so set a calendar reminder every **50 days** to check the **Actions** tab and confirm scheduled workflows remain enabled.
   - Declarative RSS config ([feeds.seed.json](../feeds.seed.json)): add RSS feeds following [feed_seed.schema.json](../packages/schemas/feed_seed.schema.json) without Python changes; synced feeds still pass ToS exclusions, SSRF validation, and `robots.txt` checks.
   - Optional Variables `RENDER_API_URL` and `FIREBASE_WEB_URL`: enables post-deploy smoke checks in `.github/workflows/deploy-firebase.yml`.

4. **Authorize Hosting Domains in Firebase**
   - In **Firebase Console -> Authentication -> Settings -> Authorized domains**, verify `<project>.web.app` and `<project>.firebaseapp.com` (and any custom domain) are listed.
   - In **Google reCAPTCHA admin (App Check)**, add `<project>.web.app` and `<project>.firebaseapp.com`.

5. **API Warm Policy & Health Check Split (No 24/7 Uptime Ping at Launch)**
   - **Do NOT configure a 24/7 uptime ping** at launch; keeping the free web service continuously warm consumes ~744 of the 750 free instance hours/workspace/month (plus keeps Render probing `healthCheckPath` ~every 5s nonstop).
   - **Health check split:** [render.yaml](../render.yaml) sets `healthCheckPath: /health/live` (dependency-free, **0 Firestore reads**). `/health/ready` is reserved for manual/deploy readiness verification: it executes a single sentinel read (`_health/ping`) and caches the result **60s in-process** (every Firestore `.get()` costs 1 read even for a missing doc). `GET /` returns `{"service": "cyberscout-api"}` (`200`) to prevent 404 probe noise without exposing versions or internals.
   - Users browse Firestore directly and do not wake the API. Admin UI requests use timeout + backoff retries and display a `"waking server"` banner.
   - In P4, `mail-dispatch.yml` curls `/health/live` before sending and every 10 minutes while a campaign is active; `/u/<token>` and `/webhooks/<provider>` must remain fast, idempotent, and cold-start tolerant.

6. **Bootstrap First Admin Locally (P1, No Public Setup Endpoint)**
   - First create or sign in once with the admin email in Firebase Auth (`Authentication -> Users -> Add user`, verified email) or let `bootstrap_admin.py` provision the Auth user + `admins/{uid}` document.
   - Using a **local gitignored** `cyberscout-api` service account file and the same `TOTP_ENCRYPTION_KEY` configured on Render:
     - `FIREBASE_SERVICE_ACCOUNT_FILE=/path/to/local-gitignored-sa.json TOTP_ENCRYPTION_KEY=... python -m scripts.bootstrap_admin --email <admin-email> --role admin --prompt-password`
   - Scan the printed `otpauth://` provisioning URI in your authenticator app and store the 10 single-use recovery codes offline (shown once).

---

## 2. Rollback Procedure

1. **API Rollback (Render):**
   - In Render Dashboard, open `cyberscout-api` -> **Events / Deploys** -> select the previous healthy deploy -> **Rollback to this deploy**, or `git revert <commit>` on `main` and wait for CI + `autoDeployTrigger: checksPass`.
2. **Hosting & Firestore Rollback (Firebase):**
   - For static assets, use **Firebase Console -> Hosting -> Release history -> Rollback** for instant CDN revert, or `git revert <commit>` on `main` and let `.github/workflows/deploy-firebase.yml` re-deploy `hosting,firestore` to `dev`.

---

## 3. Verified Free-Tier Limits & Mitigation

| Resource | Free / Spark / Hobby Limit | Impact & Mitigation |
| --- | --- | --- |
| Render Hobby outbound bandwidth | **5 GB/month pooled across ALL Render services**; suspends free services on exhaustion (no payment method) | SPA moved to Firebase Hosting so static traffic cannot consume Render bandwidth or take down `cyberscout-api`. |
| Render Free Web Service | **512 MB RAM**; sleeps after **15 min** idle (~1 min cold start); **750 free instance hours/workspace/month** | `gunicorn --workers 1 --threads 4 --timeout 60` keeps memory low; `healthCheckPath: /health/live` makes 0 Firestore calls during ~5s Render probes while `/health/ready` caches its `_health/ping` read for 60s; no 24/7 keep-warm ping at launch; `mail-dispatch.yml` warms `/health/live` only during active campaigns; client retries + `"waking server"` UI. |
| Firebase Hosting (Spark) | **~360 MB/day** (~10 GB/month) transfer; **10 GB** storage; temporarily disables on quota breach | Enforced `<= 250 KB` gzipped initial JS bundle budget in CI, `immutable` cache on `/assets/**`, compact `feed_snapshots`, and IndexedDB caching. |
