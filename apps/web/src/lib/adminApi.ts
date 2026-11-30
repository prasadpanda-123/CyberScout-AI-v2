import type { AuditLogEntry } from '@schemas';
import { apiFetch } from './apiClient';

export type AdminRole = 'admin' | 'editor';

export interface AdminSessionState {
  accessToken: string;
  role: AdminRole;
  uid: string;
  expiresAtMs: number;
  mfaAtMs: number;
  sessionExpiresAtMs: number;
}

export interface AdminSummary {
  uid: string;
  email: string;
  role: AdminRole;
  status: string;
  createdAt: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  count: number;
  headSeq: number;
  headHash: string;
  error: string | null;
  brokenSeq: number | null;
}

export class AdminApiError extends Error {
  readonly status: number;
  readonly errorCode: string;

  constructor(status: number, errorCode: string, message?: string) {
    super(message ?? errorCode);
    this.status = status;
    this.errorCode = errorCode;
  }
}

interface RawTokenResponse {
  accessToken: string;
  expiresIn: number;
  mfaAt: number;
  sessionExpiresAt: number;
  role: AdminRole;
  uid: string;
}

function toSessionState(raw: RawTokenResponse): AdminSessionState {
  const now = Date.now();
  return {
    accessToken: raw.accessToken,
    role: raw.role,
    uid: raw.uid,
    expiresAtMs: now + raw.expiresIn * 1000,
    mfaAtMs: raw.mfaAt * 1000,
    sessionExpiresAtMs: raw.sessionExpiresAt * 1000,
  };
}

async function requestJson<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
    token?: string;
    body?: unknown;
    onWakingChange?: (waking: boolean) => void;
  } = {}
): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const resp = await apiFetch(path, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    onWakingChange: options.onWakingChange,
  });

  const payload = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
  if (!resp.ok) {
    const errorCode =
      typeof payload.error === 'string' ? payload.error : `http_${resp.status}`;
    throw new AdminApiError(resp.status, errorCode);
  }
  return payload as T;
}

export async function adminLogin(
  idToken: string,
  creds: { totpCode?: string; recoveryCode?: string },
  onWakingChange?: (waking: boolean) => void
): Promise<AdminSessionState> {
  const raw = await requestJson<RawTokenResponse>('/auth/admin/login', {
    method: 'POST',
    body: {
      idToken,
      ...(creds.totpCode ? { totpCode: creds.totpCode } : {}),
      ...(creds.recoveryCode ? { recoveryCode: creds.recoveryCode } : {}),
    },
    onWakingChange,
  });
  return toSessionState(raw);
}

export async function adminRefresh(
  token: string,
  onWakingChange?: (waking: boolean) => void
): Promise<AdminSessionState> {
  const raw = await requestJson<RawTokenResponse>('/auth/admin/refresh', {
    method: 'POST',
    token,
    onWakingChange,
  });
  return toSessionState(raw);
}

export async function adminStepUp(
  token: string,
  totpCode: string,
  onWakingChange?: (waking: boolean) => void
): Promise<AdminSessionState> {
  const raw = await requestJson<RawTokenResponse>('/auth/admin/step-up', {
    method: 'POST',
    token,
    body: { totpCode },
    onWakingChange,
  });
  return toSessionState(raw);
}

export async function adminLogout(
  token: string,
  onWakingChange?: (waking: boolean) => void
): Promise<void> {
  await requestJson<{ status: string }>('/auth/admin/logout', {
    method: 'POST',
    token,
    onWakingChange,
  });
}

export async function fetchAdminMe(
  token: string,
  onWakingChange?: (waking: boolean) => void
): Promise<{
  uid: string;
  email: string;
  role: AdminRole;
  mfaAt: number;
  sessionExpiresAt: number;
}> {
  return requestJson('/admin/api/me', { token, onWakingChange });
}

export async function fetchAuditLogs(
  token: string,
  limit = 25,
  onWakingChange?: (waking: boolean) => void
): Promise<AuditLogEntry[]> {
  const res = await requestJson<{ entries: AuditLogEntry[] }>(
    `/admin/api/audit?limit=${limit}`,
    { token, onWakingChange }
  );
  return res.entries;
}

export async function verifyAuditChainApi(
  token: string,
  onWakingChange?: (waking: boolean) => void
): Promise<AuditVerifyResult> {
  return requestJson<AuditVerifyResult>('/admin/api/audit/verify', {
    method: 'POST',
    token,
    onWakingChange,
  });
}

export async function listAdminsApi(
  token: string,
  onWakingChange?: (waking: boolean) => void
): Promise<AdminSummary[]> {
  const res = await requestJson<{ admins: AdminSummary[] }>('/admin/api/admins', {
    token,
    onWakingChange,
  });
  return res.admins;
}

export async function updateAdminRoleApi(
  token: string,
  targetUid: string,
  role: AdminRole,
  onWakingChange?: (waking: boolean) => void
): Promise<{ uid: string; role: AdminRole }> {
  return requestJson<{ uid: string; role: AdminRole }>(
    `/admin/api/admins/${encodeURIComponent(targetUid)}/role`,
    {
      method: 'PATCH',
      token,
      body: { role },
      onWakingChange,
    }
  );
}

export async function revokeAllSessionsApi(
  token: string,
  onWakingChange?: (waking: boolean) => void
): Promise<{ revokedCount: number }> {
  return requestJson<{ revokedCount: number }>('/admin/api/sessions/revoke-all', {
    method: 'POST',
    token,
    onWakingChange,
  });
}
