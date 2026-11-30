/* eslint-disable */
/**
 * AUTO-GENERATED from packages/schemas/*.schema.json.
 * Do not edit manually. Run `npm run schemas:ts` to regenerate.
 */

/**
 * Privileged admin/editor account document stored at admins/{uid}.
 */
export interface AdminAccount {
  uid: string;
  email: string;
  role: 'admin' | 'editor';
  status: 'active' | 'disabled';
  totp: {
    encryptedSecret: string;
    lastUsedStep?: number | null;
  };
  recoveryHashes: string[];
  createdAt: string;
  schemaVersion: number;
}
