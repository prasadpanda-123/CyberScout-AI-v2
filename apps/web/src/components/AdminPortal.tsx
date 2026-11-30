import { useState, type FormEvent } from 'react';
import type { AuditLogEntry } from '@schemas';
import { useAuth } from '../lib/authStore';
import {
  AdminApiError,
  adminLogin,
  adminLogout,
  adminRefresh,
  adminStepUp,
  fetchAuditLogs,
  listAdminsApi,
  revokeAllSessionsApi,
  updateAdminRoleApi,
  verifyAuditChainApi,
  type AdminRole,
  type AdminSessionState,
  type AdminSummary,
  type AuditVerifyResult,
} from '../lib/adminApi';

export default function AdminPortal() {
  const { user, configured } = useAuth();

  // Strictly in-memory session state: never stored in localStorage, sessionStorage, or cookies.
  const [session, setSession] = useState<AdminSessionState | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');
  const [useRecovery, setUseRecovery] = useState(false);
  const [stepUpCode, setStepUpCode] = useState('');

  const [busy, setBusy] = useState(false);
  const [waking, setWaking] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [auditEntries, setAuditEntries] = useState<AuditLogEntry[]>([]);
  const [auditVerify, setAuditVerify] = useState<AuditVerifyResult | null>(null);
  const [adminsList, setAdminsList] = useState<AdminSummary[]>([]);

  function formatApiError(err: unknown): string {
    if (err instanceof AdminApiError) {
      if (err.errorCode === 'too_many_attempts') {
        return 'Too many failed MFA attempts. Account or IP locked for 15 minutes.';
      }
      if (err.errorCode === 'step_up_required') {
        return 'Recent 5-minute MFA step-up required. Enter a fresh TOTP code below.';
      }
      if (err.errorCode === 'session_expired') {
        setSession(null);
        return 'Admin session expired or exceeded the 8-hour cap. Sign in again.';
      }
      return `Request rejected (${err.errorCode}).`;
    }
    return err instanceof Error ? err.message : 'Admin API request failed.';
  }

  async function handleAdminLogin(evt: FormEvent) {
    evt.preventDefault();
    if (!user) return;
    setBusy(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const idToken = await user.getIdToken();
      const next = await adminLogin(
        idToken,
        useRecovery ? { recoveryCode } : { totpCode },
        setWaking
      );
      setSession(next);
      setTotpCode('');
      setRecoveryCode('');
      setStatusMsg(`Elevated as ${next.role}. Token held strictly in memory.`);
    } catch (err) {
      setErrorMsg(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRefresh() {
    if (!session) return;
    setBusy(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const next = await adminRefresh(session.accessToken, setWaking);
      setSession(next);
      setStatusMsg('15-minute access token rotated.');
    } catch (err) {
      setErrorMsg(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleStepUp(evt: FormEvent) {
    evt.preventDefault();
    if (!session) return;
    setBusy(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const next = await adminStepUp(session.accessToken, stepUpCode, setWaking);
      setSession(next);
      setStepUpCode('');
      setStatusMsg('5-minute destructive step-up window refreshed.');
    } catch (err) {
      setErrorMsg(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    if (!session) return;
    setBusy(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      await adminLogout(session.accessToken, setWaking);
      setSession(null);
      setAuditEntries([]);
      setAuditVerify(null);
      setAdminsList([]);
      setStatusMsg('Admin session revoked server-side and cleared from memory.');
    } catch (err) {
      setErrorMsg(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyAudit() {
    if (!session) return;
    setBusy(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const [verifyRes, logs] = await Promise.all([
        verifyAuditChainApi(session.accessToken, setWaking),
        fetchAuditLogs(session.accessToken, 15, setWaking),
      ]);
      setAuditVerify(verifyRes);
      setAuditEntries(logs);
    } catch (err) {
      setErrorMsg(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleLoadAdmins() {
    if (!session) return;
    setBusy(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const items = await listAdminsApi(session.accessToken, setWaking);
      setAdminsList(items);
    } catch (err) {
      setErrorMsg(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRoleChange(targetUid: string, nextRole: AdminRole) {
    if (!session) return;
    setBusy(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      await updateAdminRoleApi(session.accessToken, targetUid, nextRole, setWaking);
      const refreshed = await listAdminsApi(session.accessToken, setWaking);
      setAdminsList(refreshed);
      setStatusMsg(`Updated ${targetUid} to ${nextRole}.`);
    } catch (err) {
      setErrorMsg(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeAll() {
    if (!session) return;
    setBusy(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const res = await revokeAllSessionsApi(session.accessToken, setWaking);
      setSession(null);
      setStatusMsg(`Revoked ${res.revokedCount} active admin session(s).`);
    } catch (err) {
      setErrorMsg(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="flex flex-col gap-5 rounded-lg border border-slate-700 bg-slate-900/70 p-6">
      <div className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold text-white">Privileged Admin Console</h2>
        <p className="text-xs text-slate-400">
          Server-verified RBAC with TOTP MFA. Bearer tokens stay in React memory only (never web
          storage).
        </p>
      </div>

      {waking ? (
        <p role="status" className="rounded border border-amber-500/40 bg-amber-950/40 px-3 py-2 text-xs text-amber-200">
          Waking privileged API server (Render cold start)...
        </p>
      ) : null}
      {statusMsg ? (
        <p role="status" className="rounded border border-emerald-500/40 bg-emerald-950/40 px-3 py-2 text-xs text-emerald-200">
          {statusMsg}
        </p>
      ) : null}
      {errorMsg ? (
        <p role="alert" className="rounded border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-xs text-rose-200">
          {errorMsg}
        </p>
      ) : null}

      {!configured || !user ? (
        <p className="text-sm text-slate-300">
          Sign in with Firebase Auth in the Account & Preferences tab first to obtain an ID token.
        </p>
      ) : !session ? (
        <form onSubmit={(e) => void handleAdminLogin(e)} className="flex flex-col gap-3">
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => setUseRecovery(false)}
              className={`rounded px-3 py-1 text-xs font-medium ${
                !useRecovery ? 'bg-emerald-600 text-white' : 'bg-slate-800 text-slate-300'
              }`}
            >
              6-Digit TOTP
            </button>
            <button
              type="button"
              onClick={() => setUseRecovery(true)}
              className={`rounded px-3 py-1 text-xs font-medium ${
                useRecovery ? 'bg-emerald-600 text-white' : 'bg-slate-800 text-slate-300'
              }`}
            >
              Recovery Code
            </button>
          </div>

          {!useRecovery ? (
            <label className="flex flex-col gap-1 text-xs text-slate-300">
              Authenticator TOTP Code
              <input
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="123456"
                className="max-w-xs rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </label>
          ) : (
            <label className="flex flex-col gap-1 text-xs text-slate-300">
              Single-Use Recovery Code
              <input
                type="text"
                autoComplete="off"
                required
                value={recoveryCode}
                onChange={(e) => setRecoveryCode(e.target.value)}
                placeholder="XXXX-XXXX-XXXX"
                className="max-w-xs rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </label>
          )}

          <button
            type="submit"
            disabled={busy}
            className="w-fit rounded bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
          >
            Exchange for In-Memory Admin Session
          </button>
        </form>
      ) : (
        <div className="flex flex-col gap-5">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-slate-800 bg-slate-950/60 p-4 text-xs text-slate-300">
            <div>
              <p className="font-semibold text-white">
                Role: <span className="text-emerald-300">{session.role}</span> ({session.uid})
              </p>
              <p className="mt-1">
                Token expires: {new Date(session.expiresAtMs).toLocaleTimeString()} | 8h cap:{' '}
                {new Date(session.sessionExpiresAtMs).toLocaleTimeString()}
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleRefresh()}
                className="rounded border border-slate-600 bg-slate-800 px-3 py-1.5 font-medium text-white hover:bg-slate-700"
              >
                Refresh Token
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleLogout()}
                className="rounded border border-rose-500/40 bg-rose-950/50 px-3 py-1.5 font-medium text-rose-200 hover:bg-rose-900/50"
              >
                Logout & Revoke
              </button>
            </div>
          </div>

          <form
            onSubmit={(e) => void handleStepUp(e)}
            className="flex flex-wrap items-end gap-3 rounded border border-slate-800 bg-slate-950/40 p-4"
          >
            <label className="flex flex-col gap-1 text-xs text-slate-300">
              5-Minute Destructive Step-Up (TOTP)
              <input
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                value={stepUpCode}
                onChange={(e) => setStepUpCode(e.target.value)}
                placeholder="123456"
                className="rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
              />
            </label>
            <button
              type="submit"
              disabled={busy}
              className="rounded bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-amber-500"
            >
              Verify Step-Up
            </button>
          </form>

          {session.role === 'admin' ? (
            <div className="flex flex-col gap-4">
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleVerifyAudit()}
                  className="rounded bg-slate-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-700"
                >
                  Verify Audit Chain
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleLoadAdmins()}
                  className="rounded bg-slate-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-700"
                >
                  Manage Admins
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleRevokeAll()}
                  className="rounded border border-rose-500/50 bg-rose-950/40 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-900/40"
                >
                  Revoke All Sessions (Step-Up)
                </button>
              </div>

              {auditVerify ? (
                <div className="rounded border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-300">
                  Chain integrity:{' '}
                  <strong className={auditVerify.valid ? 'text-emerald-300' : 'text-rose-300'}>
                    {auditVerify.valid ? 'VALID' : `BROKEN at seq ${auditVerify.brokenSeq}`}
                  </strong>{' '}
                  | Entries: {auditVerify.count} | Head seq: {auditVerify.headSeq}
                </div>
              ) : null}

              {auditEntries.length > 0 ? (
                <ul className="flex max-h-48 flex-col gap-1 overflow-y-auto rounded border border-slate-800 bg-slate-950/50 p-3 text-xs text-slate-300">
                  {auditEntries.map((entry) => (
                    <li key={entry.seq}>
                      #{entry.seq} [{entry.outcome}] {entry.actor} -&gt; {entry.action} ({entry.target})
                    </li>
                  ))}
                </ul>
              ) : null}

              {adminsList.length > 0 ? (
                <ul className="flex flex-col gap-2 rounded border border-slate-800 bg-slate-950/50 p-3 text-xs text-slate-200">
                  {adminsList.map((item) => (
                    <li key={item.uid} className="flex flex-wrap items-center justify-between gap-2">
                      <span>
                        {item.email || item.uid} - <strong>{item.role}</strong> ({item.status})
                      </span>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          void handleRoleChange(
                            item.uid,
                            item.role === 'admin' ? 'editor' : 'admin'
                          )
                        }
                        className="rounded bg-slate-800 px-2.5 py-1 text-xs hover:bg-slate-700"
                      >
                        Switch to {item.role === 'admin' ? 'editor' : 'admin'} (Step-Up)
                      </button>
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>
          ) : (
            <p className="text-xs text-slate-400">
              Editor role active. Privileged audit verification and role management require admin
              RBAC.
            </p>
          )}
        </div>
      )}
    </section>
  );
}
