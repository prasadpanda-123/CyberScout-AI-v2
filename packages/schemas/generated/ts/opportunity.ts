/* eslint-disable */
/**
 * AUTO-GENERATED from packages/schemas/*.schema.json.
 * Do not edit manually. Run `npm run schemas:ts` to regenerate.
 */

/**
 * Published or promoted cybersecurity opportunity stored in opportunities/{oppId}.
 */
export interface Opportunity {
  /**
   * Deterministic SHA-256 hex digest of canonical URL.
   */
  oppId: string;
  title: string;
  summary?: string;
  category: 'ctf' | 'bounty' | 'internship' | 'cert' | 'training' | 'grant' | 'conference' | 'resource';
  opportunityKind: 'event' | 'opportunity' | 'resource';
  provider: string;
  url: string;
  tags?: string[];
  deadline?: string | null;
  lifecycle: 'active' | 'closing_soon' | 'expired' | 'archived';
  /**
   * Explicit visibility flag controlled only by Publish/demotion/hide/expiry.
   */
  published: boolean;
  verifiedFree: VerifiedFreeRecord;
  score: number;
  scoreBreakdown: ScoreBreakdown;
  priorityLabel: 'Critical' | 'High' | 'Medium' | 'Low';
  qualityStatus: 'approved' | 'quarantined' | 'demoted' | 'hidden';
  linkHealth: LinkHealth;
  sourceId?: string | null;
  lastReverifiedAt?: string | null;
  demotionReason?: string | null;
  reviewOverride?: {
    decision: 'approved' | 'rejected';
    reason: string;
    byUid: string;
    byRole: 'admin' | 'editor';
    at: string;
  } | null;
  rawRef?: {
    path: string;
    sha256: string;
  } | null;
  createdAt?: string;
  lastSeenAt: string;
  schemaVersion: number;
}
export interface VerifiedFreeRecord {
  state: 'verified' | 'unverified' | 'conditional_free' | 'paid';
  evidence: EvidenceItem[];
  checkedAt: string;
  reason?: string;
}
export interface EvidenceItem {
  quote: string;
  offset: number;
  pageHash: string;
}
export interface ScoreBreakdown {
  topicMatch: number;
  providerReputation: number;
  deadlineUrgency: number;
  quality: number;
  evidenceConfidence: number;
}
export interface LinkHealth {
  status: 'ok' | 'degraded' | 'broken';
  consecutiveFailures: number;
  httpStatus?: number | null;
  checkedAt: string;
}
