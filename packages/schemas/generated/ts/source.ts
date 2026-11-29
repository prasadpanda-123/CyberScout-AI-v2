/* eslint-disable */
/**
 * AUTO-GENERATED from packages/schemas/*.schema.json.
 * Do not edit manually. Run `npm run schemas:ts` to regenerate.
 */

/**
 * Discovery source configuration and health summary at sources/{id}.
 */
export interface SourceConfig {
  id: string;
  type: 'github' | 'ctftime' | 'rss' | 'gsoc' | 'devpost' | 'mslearn' | 'outreachy' | 'youtube' | 'tavily';
  enabled: boolean;
  robotsOk: boolean;
  successRate: number;
  consecutiveFailureDays?: number;
  lastError?: string | null;
  schemaVersion: number;
}
