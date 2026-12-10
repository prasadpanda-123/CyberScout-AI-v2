/* eslint-disable */
/**
 * AUTO-GENERATED from packages/schemas/*.schema.json.
 * Do not edit manually. Run `npm run schemas:ts` to regenerate.
 */

/**
 * User profile document stored at users/{uid}.
 */
export interface UserProfile {
  email: string;
  displayName?: string;
  role: 'viewer';
  status: 'active' | 'disabled';
  consent: UserConsent;
  prefs?: UserPreferences;
  createdAt: string;
  schemaVersion: number;
}
export interface UserConsent {
  announcements: boolean;
  digest: boolean;
  at: string;
}
export interface UserPreferences {
  categories?: ('ctf' | 'bounty' | 'internship' | 'cert' | 'training' | 'grant' | 'conference' | 'resource')[];
  keywords?: string[];
  digestFreq?: 'weekly' | 'daily' | 'none';
  push?: boolean;
}
