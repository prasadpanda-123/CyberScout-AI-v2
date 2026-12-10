import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const here = dirname(fileURLToPath(import.meta.url));

function loadTsModule(relPath) {
  const fullPath = resolve(here, relPath);
  const transformed = esbuild.transformSync(readFileSync(fullPath, 'utf8'), {
    loader: 'ts',
    format: 'esm',
  });
  return import(`data:text/javascript;base64,${Buffer.from(transformed.code).toString('base64')}`);
}

const { canShowVerifiedFree, getVerificationBadgeText } = await loadTsModule(
  '../src/lib/verificationClaim.ts'
);
const { filterFeedItems, DEFAULT_FEED_FILTER } = await loadTsModule('../src/lib/feedFilter.ts');

test('honesty rule: never shows Verified Free or 100% free unless state=verified with evidence', () => {
  const unverifiedCases = [
    null,
    undefined,
    { state: 'unverified', evidence: [] },
    { state: 'conditional_free', evidence: [{ quote: 'free tier', offset: 0, pageHash: 'a'.repeat(64) }] },
    { state: 'paid', evidence: [] },
    // verified without evidence must ALSO be rejected
    { state: 'verified', evidence: [] },
  ];

  for (const vf of unverifiedCases) {
    assert.equal(canShowVerifiedFree(vf), false);
    const label = getVerificationBadgeText(vf);
    assert.ok(!/verified\s*free/i.test(label), `Unexpected claim in: ${label}`);
    assert.ok(!/100%\s*free/i.test(label), `Prohibited 100% free claim in: ${label}`);
  }

  const verifiedWithEvidence = {
    state: 'verified',
    evidence: [{ quote: 'No registration fee required', offset: 12, pageHash: 'b'.repeat(64) }],
  };
  assert.equal(canShowVerifiedFree(verifiedWithEvidence), true);
  assert.equal(getVerificationBadgeText(verifiedWithEvidence), 'Verified Free');
});

test('feed filter keeps resources out of default opportunity feed and makes them filterable', () => {
  assert.equal(DEFAULT_FEED_FILTER.includeResources, false);
  const items = [
    { oppId: '1', title: 'CTF Cup', category: 'ctf', opportunityKind: 'event' },
    { oppId: '2', title: 'Awesome CTF List', category: 'resource', opportunityKind: 'resource' },
    { oppId: '3', title: 'OpenVRP Bounty', category: 'bounty', opportunityKind: 'opportunity' },
  ];

  const defaultFeed = filterFeedItems(items);
  assert.deepEqual(
    defaultFeed.map((i) => i.oppId),
    ['1', '3']
  );

  const onlyResources = filterFeedItems(items, { kinds: ['resource'] });
  assert.deepEqual(
    onlyResources.map((i) => i.oppId),
    ['2']
  );

  const allItems = filterFeedItems(items, { includeResources: true });
  assert.equal(allItems.length, 3);
});
