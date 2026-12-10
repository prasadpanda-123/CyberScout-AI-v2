export interface VerifiedFreeStatus {
  state: 'verified' | 'unverified' | 'conditional_free' | 'paid';
  evidence?: Array<{ quote: string; offset: number; pageHash: string }>;
}

const VERIFIED_FREE_CLAIM = 'Verified Free';

export function canShowVerifiedFree(vf: VerifiedFreeStatus | null | undefined): boolean {
  if (!vf || vf.state !== 'verified' || !Array.isArray(vf.evidence)) {
    return false;
  }
  return vf.evidence.some(
    (item) =>
      Boolean(item) &&
      typeof item.quote === 'string' &&
      item.quote.trim().length > 0 &&
      typeof item.pageHash === 'string' &&
      item.pageHash.trim().length > 0
  );
}

/**
 * Return an honest badge label. Never returns 'Verified Free' or '100% free' unless
 * verifiedFree.state === 'verified' with non-empty evidence.
 */
export function getVerificationBadgeText(vf: VerifiedFreeStatus | null | undefined): string {
  if (canShowVerifiedFree(vf)) {
    return VERIFIED_FREE_CLAIM;
  }
  if (vf?.state === 'conditional_free') {
    return 'Conditional / freemium';
  }
  if (vf?.state === 'paid') {
    return 'Fee required';
  }
  return 'Fee status unverified';
}
