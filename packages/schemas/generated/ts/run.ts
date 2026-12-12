/* eslint-disable */
/**
 * AUTO-GENERATED from packages/schemas/*.schema.json.
 * Do not edit manually. Run `npm run schemas:ts` to regenerate.
 */

/**
 * Pipeline execution telemetry document stored at runs/{id}.
 */
export interface PipelineRun {
  id: string;
  trigger: 'cron' | 'manual' | 'reverify';
  startedAt: string;
  finishedAt?: string | null;
  stages: {
    [k: string]: {
      processed: number;
      succeeded: number;
      skipped?: number;
      failed: number;
      durationMs: number;
      reasonCodes?: {
        [k: string]: number;
      };
      errors?: string[];
    };
  };
  status: 'running' | 'completed' | 'completed_with_errors' | 'completed_with_provider_errors' | 'failed';
  quota?: {
    reads: number;
    writes: number;
    batchedCommits?: number;
    maxReads: number;
    maxWrites: number;
  } | null;
  rawArchive?: {
    status: 'archived' | 'skipped' | 'failed';
    path?: string | null;
    sha256?: string | null;
    compressedBytes: number;
    errorCode?: string | null;
  } | null;
  aiBudgets?: {
    tavilyQueries?: number;
    tavilyCredits?: number;
    aiClassifications?: number;
    aiFallbacks?: number;
    firecrawlPages?: number;
  } | null;
  aiProviders?: {
    [k: string]: {
      calls: number;
      succeeded: number;
      retries: number;
      estimatedPromptTokens: number;
      estimatedCompletionTokens: number;
      observedTokens: number;
      rateLimitHits: number;
      configErrors: number;
    };
  } | null;
  discoveryDomains?: string[];
  carryOver?: {
    carriedOverFromEarlierRuns: number;
    deferredThisRun: number;
    candidateStates: {
      [k: string]: number;
    };
  } | null;
  discoveryFunnel?: {
    urlsReturned: number;
    urlsAccepted: number;
    urlsUntrustedRejected: number;
    extractSkipped: number;
    extractFailed: number;
    extracted: number;
    classified: number;
    verified: number;
    approved: number;
    rejected: number;
    quarantined: number;
    deferred: number;
  } | null;
  schemaVersion: number;
}
