/* eslint-disable */
/**
 * AUTO-GENERATED from packages/schemas/*.schema.json.
 * Do not edit manually. Run `npm run schemas:ts` to regenerate.
 */

/**
 * Pipeline candidate document stored at candidates/{id}.
 */
export interface Candidate {
  id: string;
  url: string;
  sourceId: string;
  state: 'DISCOVERED' | 'EXTRACTED' | 'CLASSIFIED' | 'APPROVED' | 'REJECTED' | 'QUARANTINED' | 'PROMOTED' | 'FAILED';
  markdownHash?: string | null;
  classification?: {
    title: string;
    category: 'ctf' | 'bounty' | 'internship' | 'cert' | 'training' | 'grant' | 'conference' | 'resource';
    opportunityKind?: 'event' | 'opportunity' | 'resource' | null;
    provider: string;
    deadline?: string | null;
    summary?: string;
    tags?: string[];
  } | null;
  verification?: {
    rule: string;
    reason?: string | null;
    evidence: {
      quote: string;
      offset: number;
      pageHash: string;
    }[];
  } | null;
  retries: number;
  lastError?: string | null;
  promotedOppId?: string | null;
  sourceScoreHint?: number | null;
  lease?: {
    holder: string;
    expiresAt: string;
  } | null;
  schemaVersion: number;
}
