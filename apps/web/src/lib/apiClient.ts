const RETRYABLE_STATUSES = new Set([502, 503, 504]);
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export interface ApiClientOptions extends Omit<RequestInit, 'signal'> {
  timeoutMs?: number;
  maxRetries?: number;
  baseBackoffMs?: number;
  idempotencyKey?: string;
  onWakingChange?: (waking: boolean) => void;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function resolveUrl(path: string): string {
  const base = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/+$/, '');
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return base ? `${base}${normalizedPath}` : normalizedPath;
}

/**
 * Fetch wrapper tailored for Render free-tier cold starts:
 * enforces bounded per-attempt timeouts, retries transient 502/503/504 and
 * timeout failures with backoff, toggles waking-server state, and attaches a
 * stable Idempotency-Key header for mutating methods.
 */
export async function apiFetch(path: string, options: ApiClientOptions = {}): Promise<Response> {
  const {
    timeoutMs = 15_000,
    maxRetries = 3,
    baseBackoffMs = 1_000,
    idempotencyKey,
    onWakingChange,
    headers: rawHeaders,
    method = 'GET',
    ...rest
  } = options;

  const upperMethod = method.toUpperCase();
  const headers = new Headers(rawHeaders);
  if (MUTATING_METHODS.has(upperMethod) && !headers.has('Idempotency-Key')) {
    headers.set('Idempotency-Key', idempotencyKey ?? crypto.randomUUID());
  }

  const url = resolveUrl(path);
  let markedWaking = false;
  const wakingTimer = setTimeout(() => {
    markedWaking = true;
    onWakingChange?.(true);
  }, 2_500);

  try {
    let lastError: unknown;
    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
      const controller = new AbortController();
      const attemptTimer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const resp = await fetch(url, {
          ...rest,
          method: upperMethod,
          headers,
          signal: controller.signal,
        });
        clearTimeout(attemptTimer);
        if (RETRYABLE_STATUSES.has(resp.status) && attempt < maxRetries) {
          if (!markedWaking) {
            markedWaking = true;
            onWakingChange?.(true);
          }
          await sleep(baseBackoffMs * 2 ** attempt);
          continue;
        }
        return resp;
      } catch (err) {
        clearTimeout(attemptTimer);
        lastError = err;
        if (attempt < maxRetries) {
          if (!markedWaking) {
            markedWaking = true;
            onWakingChange?.(true);
          }
          await sleep(baseBackoffMs * 2 ** attempt);
          continue;
        }
        throw err;
      }
    }
    throw lastError;
  } finally {
    clearTimeout(wakingTimer);
    if (markedWaking) {
      onWakingChange?.(false);
    }
  }
}
