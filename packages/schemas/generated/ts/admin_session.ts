/* eslint-disable */
/**
 * AUTO-GENERATED from packages/schemas/*.schema.json.
 * Do not edit manually. Run `npm run schemas:ts` to regenerate.
 */

/**
 * Server-side admin session record stored at admin_sessions/{jti}.
 */
export interface AdminSession {
  jti: string;
  uid: string;
  role: 'admin' | 'editor';
  issuedAt: number;
  mfaAt: number;
  expiresAt: number;
  maxSessionUntil: number;
  revoked: boolean;
  schemaVersion: number;
}
