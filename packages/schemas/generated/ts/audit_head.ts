/* eslint-disable */
/**
 * AUTO-GENERATED from packages/schemas/*.schema.json.
 * Do not edit manually. Run `npm run schemas:ts` to regenerate.
 */

/**
 * Transactional chain-head document stored at audit_head/current.
 */
export interface AuditHead {
  seq: number;
  hash: string;
  updatedAt: string;
  schemaVersion: number;
}
