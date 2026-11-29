# Deployment Guide (Render + Firebase)

Architecture overview:
- **`cyberscout-web` (Render Static Site):** Serves `apps/web/dist` over Render's global CDN with SPA rewrite, strict no-nonce CSP, security headers, and cache rules from [render.yaml](../render.yaml).
- **`cyberscout-api` (Render Web Service, Free, Singapore):** Runs `gunicorn apps.api.wsgi:app --workers 1 --threads 4 --timeout 60 --bind 0.0.0.0:$PORT` with `PYTHON_VERSION=3.12.10`.
- **Firebase (`cyberscout-dev` / `cyberscout-prod`):** Used **only** for Firebase Auth, Firestore, App Check, and FCM. Only Firestore rules and indexes are deployed (`firebase deploy --only firestore`).
- **GitHub Actions:** Runs CI gates, deploys Firestore rules/indexes, and runs all scheduled/manual background workers.

---

## 1. First-Time Setup Checklist

1. **Create Firebase Projects (Manual, before P1 deploys)**
   - Create `cyberscout-dev` and `cyberscout-prod` on the **Spark (free)** plan.
   - Enable **Firestore Database** and **Firebase Auth** (Email/Password + Google).
   - Enable **App Check** (reCAPTCHA v3) and obtain the web SDK public config (`VITE_FIREBASE_*`).
   - Create two least-privilege service accounts (`api` and `worker`) plus a deploy service account (`FIREBASE_SERVICE_ACCOUNT_DEPLOY`) for Firestore rules/indexes CI deploys.

2. **Create Render Services from Blueprint**
   - In Render Dashboard, select **New -> Blueprint** and connect this GitHub repository (`branch: main`, `render.yaml` at root).
   - Set all `sync: false` variables prompted during Blueprint creation:
     - **`cyberscout-api`:**
       - `FIREBASE_SERVICE_ACCOUNT_API` (raw JSON or base64-encoded JSON) *or* mount a Render Secret File at `/etc/secrets/firebase-service-account-api.json` and set `FIREBASE_SERVICE_ACCOUNT_FILE=/etc/secrets/firebase-service-account-api.json`.
       - `ADMIN_TOKEN_SIGNING_KEY` (>= 32 random chars)
       - `TOTP_ENCRYPTION_KEY` (valid Fernet key, >= 32 chars)
       - `UNSUB_HMAC_KEY` (>= 32 random chars)
       - `ALLOWED_ORIGIN` (exact `https://<your-static-site>.onrender.com`, comma-separated if adding a custom domain; **never** `*`)
     - **`cyberscout-web`:**
       - `VITE_API_BASE_URL` (`https://<your-api-service>.onrender.com`)
       - `VITE_FIREBASE_API_KEY`, `VITE_FIREBASE_AUTH_DOMAIN`, `VITE_FIREBASE_PROJECT_ID`, `VITE_FIREBASE_APP_ID`, `VITE_FIREBASE_MESSAGING_SENDER_ID`, `VITE_FIREBASE_APPCHECK_SITE_KEY`
   - If using a custom API domain or non-default `cyberscout-api.onrender.com` hostname, update `connect-src` in [render.yaml](../render.yaml) to match `VITE_API_BASE_URL`.

3. **Authorize Render Domains in Firebase**
   - In **Firebase Console -> Authentication -> Settings -> Authorized domains**, add:
     - `<your-static-site>.onrender.com` (and any custom web domain)
   - In **Firebase Console -> App Check -> Apps -> Web -> reCAPTCHA v3**, add the Render static domain(s) to the allowed domains in Google reCAPTCHA admin.

4. **Configure GitHub Repository Secrets & Variables**
   - Secret `FIREBASE_SERVICE_ACCOUNT_DEPLOY`: JSON key for deploying Firestore rules/indexes.
   - Variable `FIREBASE_PROJECT_ID`: `cyberscout-prod` (or `cyberscout-dev`).
   - Optional Variables `RENDER_API_URL` and `RENDER_WEB_URL`: enables automatic post-deploy smoke checks in `.github/workflows/deploy-firebase.yml`.

5. **Configure UptimeRobot Monitor**
   - Create an HTTP(S) monitor in UptimeRobot pointing to `https://<your-api-service>.onrender.com/health/live` every **5 minutes**.
   - Use `/health/live` (instant, zero dependencies) for UptimeRobot pings and reserve `/health/ready` (Firestore ping) for Render's deploy health check (`healthCheckPath: /health/ready`).

---

## 2. Rollback Procedure

1. **Application Rollback (Render):**
   - In Render Dashboard, open `cyberscout-api` or `cyberscout-web` -> **Events / Deploys** -> select the last known good deploy -> **Rollback to this deploy** (instant image/asset re-activate), or `git revert <commit>` on `main` and wait for CI + `autoDeployTrigger: checksPass`.
2. **Firestore Rules / Indexes Rollback:**
   - Revert [firestore.rules](../firebase/firestore.rules) or [firestore.indexes.json](../firebase/firestore.indexes.json) via `git revert <commit>` and let `.github/workflows/deploy-firebase.yml` re-deploy, or run `firebase deploy --only firestore --project cyberscout-prod` from the reverted commit.

---

## 3. Verified Render Free-Tier Limits & Mitigation

| Resource | Render Free / Hobby Limit | Impact & Mitigation |
| --- | --- | --- |
| Free Web Service RAM / idle sleep | **512 MB RAM**; spins down after **15 min** inactivity (~1 min cold start) | `gunicorn --workers 1 --threads 4 --timeout 60` keeps RSS low; `apps/web` client uses request timeouts, retries, idempotency keys, and a `"waking server"` UI banner. Users hit Firestore directly, so feed browsing never wakes the API. |
| Free instance hours | **750 free instance hours/workspace/month** | One service running 24/7 uses ~744 hours/month. Never run a second always-warm free web service in the same workspace; if hours run low or multiple services share the pool, remove UptimeRobot keep-warm so the admin API only wakes on demand. |
| Hobby outbound bandwidth | **5 GB/month** pooled per Hobby workspace (Static Sites + Web Services) | `Cache-Control: public, max-age=31536000, immutable` on `/assets/*`, compact `feed_snapshots`, and IndexedDB client caching minimize repeat transfers. If 5 GB is approached without a payment method, Render may suspend traffic until reset; upgrade workspace or move static assets to Cloudflare Pages if needed. |
| Static Sites | Free to host on Render global CDN; do not consume instance hours or spin down | Static CDN serves SPA rewrites and security headers with zero cold start. |
