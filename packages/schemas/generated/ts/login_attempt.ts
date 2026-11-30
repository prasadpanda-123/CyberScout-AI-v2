/* eslint-disable */
/**
 * AUTO-GENERATED from packages/schemas/*.schema.json.
 * Do not edit manually. Run `npm run schemas:ts` to regenerate.
 */

/**
 * Admin login rate-limit and lockout tracker stored at login_attempts/{key}.
 */
export interface LoginAttempt {
  key: string;
  count: number;
  firstAt: number;
  lockedUntil?: number | null;
  schemaVersion: number;
}
