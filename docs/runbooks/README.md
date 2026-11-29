# Operational Runbooks

Runbooks live here and are expanded as their corresponding systems land:

- `key-rotation.md` (P1/P6): 90-day rotation of `FIREBASE_SERVICE_ACCOUNT_API`, `FIREBASE_SERVICE_ACCOUNT_WORKER`, signing keys, `DATA_REPO_TOKEN`, and `BACKUPS_REPO_TOKEN`.
- `admin-compromise.md` (P1/P6): Revoking all `admin_sessions`, verifying `audit_logs` integrity, rotating service accounts and TOTP secrets.
- `provider-outage.md` (P4): Handling Brevo / Mailjet / Resend downtime or quota exhaustion.
- `quota-breach.md` (P4/P6): Mitigating Firestore read/write spikes or daily mail quota >80%.
- `backup-restore.md` (P6): Decrypting `age` archives from `cyberscout-backups` and running an emulator restore drill.
