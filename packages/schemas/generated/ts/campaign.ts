/* eslint-disable */
/**
 * AUTO-GENERATED from packages/schemas/*.schema.json.
 * Do not edit manually. Run `npm run schemas:ts` to regenerate.
 */

/**
 * Email campaign document stored at campaigns/{id}.
 */
export interface Campaign {
  id: string;
  messageClass: 'P0' | 'P1' | 'P2' | 'P3';
  subject: string;
  bodyRef: string;
  segment: {
    kind: 'all_users' | 'all_admins' | 'everyone' | 'category' | 'custom';
    categories?: string[];
    uids?: string[];
  };
  status: 'draft' | 'approved' | 'scheduled' | 'sending' | 'paused_quota' | 'done' | 'cancelled';
  counts: {
    queued: number;
    sent: number;
    failed: number;
    bounced: number;
    unsubscribed: number;
  };
  approvals: {
    uid: string;
    at: string;
  }[];
  createdAt?: string;
  schemaVersion: number;
}
