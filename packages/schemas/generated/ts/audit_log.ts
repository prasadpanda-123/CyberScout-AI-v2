/* eslint-disable */
/**
 * AUTO-GENERATED from packages/schemas/*.schema.json.
 * Do not edit manually. Run `npm run schemas:ts` to regenerate.
 */

/**
 * Immutable hash-chained audit entry stored at audit_logs/{seq}.
 */
export interface AuditLogEntry {
  seq: number;
  ts: string;
  actor: string;
  action: string;
  target: string;
  outcome: 'success' | 'failure' | 'denied';
  prevHash: string;
  hash: string;
  metadata?: {
    [k: string]: unknown;
  };
  schemaVersion: number;
}
