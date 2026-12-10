/* eslint-disable */
/**
 * AUTO-GENERATED from packages/schemas/*.schema.json.
 * Do not edit manually. Run `npm run schemas:ts` to regenerate.
 */

/**
 * Declarative RSS/Atom feed seed configuration loaded from feeds.seed.json without code changes.
 */
export interface FeedSeedConfig {
  $schema?: string;
  schemaVersion: number;
  notes?: string;
  feeds: SeedFeedEntry[];
}
export interface SeedFeedEntry {
  id: string;
  type: 'rss';
  feedUrl: string;
  enabled: boolean;
  description?: string;
}
