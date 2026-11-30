import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { after, before, beforeEach, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  assertFails,
  assertSucceeds,
  initializeTestEnvironment,
} from '@firebase/rules-unit-testing';
import {
  Timestamp,
  deleteDoc,
  doc,
  getDoc,
  serverTimestamp,
  setDoc,
  updateDoc,
} from 'firebase/firestore';

const __dirname = dirname(fileURLToPath(import.meta.url));
const RULES_PATH = resolve(__dirname, '../../firebase/firestore.rules');
const PROJECT_ID = 'demo-cyberscout';

function parseEmulatorHost() {
  const raw = process.env.FIRESTORE_EMULATOR_HOST || '127.0.0.1:8080';
  const [host, portStr] = raw.split(':');
  return { host, port: Number(portStr || '8080') };
}

let testEnv;

function validUserPayload(overrides = {}) {
  return {
    email: 'alice@example.com',
    displayName: 'Alice',
    role: 'viewer',
    status: 'active',
    consent: {
      announcements: false,
      digest: true,
      at: serverTimestamp(),
    },
    prefs: {
      categories: ['ctf', 'bounty'],
      keywords: ['cloud'],
      digestFreq: 'weekly',
      push: false,
    },
    createdAt: serverTimestamp(),
    schemaVersion: 1,
    ...overrides,
  };
}

describe('Firestore Security Rules', () => {
  before(async () => {
    const { host, port } = parseEmulatorHost();
    testEnv = await initializeTestEnvironment({
      projectId: PROJECT_ID,
      firestore: {
        rules: readFileSync(RULES_PATH, 'utf8'),
        host,
        port,
      },
    });
  });

  beforeEach(async () => {
    await testEnv.clearFirestore();
  });

  after(async () => {
    if (testEnv) {
      await testEnv.cleanup();
    }
  });

  describe('public feed and meta collections', () => {
    it('allows public reads and denies all client writes on feed_snapshots and meta', async () => {
      await testEnv.withSecurityRulesDisabled(async (ctx) => {
        const db = ctx.firestore();
        await setDoc(doc(db, 'feed_snapshots/0'), { version: 1, items: [] });
        await setDoc(doc(db, 'meta/feed_version'), { version: 1 });
      });

      const anon = testEnv.unauthenticatedContext().firestore();
      const alice = testEnv.authenticatedContext('alice', { email: 'alice@example.com' }).firestore();

      await assertSucceeds(getDoc(doc(anon, 'feed_snapshots/0')));
      await assertSucceeds(getDoc(doc(anon, 'meta/feed_version')));
      await assertFails(setDoc(doc(alice, 'feed_snapshots/0'), { version: 2, items: [] }));
      await assertFails(setDoc(doc(alice, 'meta/feed_version'), { version: 2 }));
    });
  });

  describe('opportunities/{id}', () => {
    it('allows read only when published == true and denies client writes', async () => {
      await testEnv.withSecurityRulesDisabled(async (ctx) => {
        const db = ctx.firestore();
        await setDoc(doc(db, 'opportunities/pub1'), {
          title: 'Public CTF',
          published: true,
          lifecycle: 'active',
          qualityStatus: 'approved',
        });
        await setDoc(doc(db, 'opportunities/priv1'), {
          title: 'Hidden CTF',
          published: false,
          lifecycle: 'active',
          qualityStatus: 'approved',
        });
        await setDoc(doc(db, 'opportunities/missing_pub'), {
          title: 'Missing Published Flag',
          lifecycle: 'active',
          qualityStatus: 'approved',
        });
      });

      const anon = testEnv.unauthenticatedContext().firestore();
      const alice = testEnv.authenticatedContext('alice', { email: 'alice@example.com' }).firestore();

      await assertSucceeds(getDoc(doc(anon, 'opportunities/pub1')));
      await assertFails(getDoc(doc(anon, 'opportunities/priv1')));
      await assertFails(getDoc(doc(anon, 'opportunities/missing_pub')));
      await assertFails(setDoc(doc(alice, 'opportunities/new1'), { title: 'Spoof', published: true }));
      await assertFails(updateDoc(doc(alice, 'opportunities/pub1'), { title: 'Tampered' }));
      await assertFails(deleteDoc(doc(alice, 'opportunities/pub1')));
    });
  });

  describe('users/{uid}', () => {
    it('allows valid own profile creation and rejects forged or non-conforming fields', async () => {
      const anon = testEnv.unauthenticatedContext().firestore();
      const alice = testEnv
        .authenticatedContext('alice', { email: 'alice@example.com', email_verified: true })
        .firestore();
      const unverified = testEnv
        .authenticatedContext('unverified', { email: 'unverified@example.com', email_verified: false })
        .firestore();
      const bob = testEnv
        .authenticatedContext('bob', { email: 'bob@example.com', email_verified: true })
        .firestore();

      await assertFails(setDoc(doc(anon, 'users/alice'), validUserPayload()));
      await assertFails(setDoc(doc(bob, 'users/alice'), validUserPayload()));
      await assertFails(
        setDoc(
          doc(unverified, 'users/unverified'),
          validUserPayload({
            email: 'unverified@example.com',
            consent: { announcements: false, digest: true, at: serverTimestamp() },
          })
        )
      );
      await assertFails(
        setDoc(
          doc(unverified, 'users/unverified'),
          validUserPayload({
            email: 'unverified@example.com',
            consent: { announcements: true, digest: false, at: serverTimestamp() },
          })
        )
      );
      await assertSucceeds(
        setDoc(
          doc(unverified, 'users/unverified'),
          validUserPayload({
            email: 'unverified@example.com',
            consent: { announcements: false, digest: false, at: serverTimestamp() },
          })
        )
      );
      await assertFails(
        updateDoc(doc(unverified, 'users/unverified'), {
          consent: { announcements: false, digest: true, at: serverTimestamp() },
        })
      );
      await assertFails(setDoc(doc(alice, 'users/alice'), validUserPayload({ isAdmin: true })));
      await assertFails(setDoc(doc(alice, 'users/alice'), validUserPayload({ role: 'admin' })));
      await assertFails(setDoc(doc(alice, 'users/alice'), validUserPayload({ role: 'editor' })));
      await assertFails(setDoc(doc(alice, 'users/alice'), validUserPayload({ status: 'disabled' })));
      await assertFails(setDoc(doc(alice, 'users/alice'), validUserPayload({ email: 'other@example.com' })));
      await assertFails(
        setDoc(doc(alice, 'users/alice'), validUserPayload({ createdAt: Timestamp.fromMillis(1000) }))
      );
      await assertFails(setDoc(doc(alice, 'users/alice'), validUserPayload({ schemaVersion: 2 })));
      await assertFails(
        setDoc(
          doc(alice, 'users/alice'),
          validUserPayload({ consent: { announcements: 'yes', digest: true, at: serverTimestamp() } })
        )
      );
      await assertFails(
        setDoc(
          doc(alice, 'users/alice'),
          validUserPayload({ consent: { announcements: true, digest: true, at: serverTimestamp(), extra: 1 } })
        )
      );
      await assertFails(
        setDoc(
          doc(alice, 'users/alice'),
          validUserPayload({ consent: { announcements: true, at: serverTimestamp() } })
        )
      );

      await assertSucceeds(setDoc(doc(alice, 'users/alice'), validUserPayload()));
    });

    it('allows own read and safe updates while denying locked field mutations and cross-user access', async () => {
      await testEnv.withSecurityRulesDisabled(async (ctx) => {
        const db = ctx.firestore();
        await setDoc(doc(db, 'users/alice'), {
          email: 'alice@example.com',
          displayName: 'Alice',
          role: 'viewer',
          status: 'active',
          consent: { announcements: false, digest: true, at: Timestamp.now() },
          prefs: { categories: ['ctf'], keywords: [], digestFreq: 'weekly', push: false },
          createdAt: Timestamp.now(),
          schemaVersion: 1,
        });
      });

      const anon = testEnv.unauthenticatedContext().firestore();
      const alice = testEnv
        .authenticatedContext('alice', { email: 'alice@example.com', email_verified: true })
        .firestore();
      const bob = testEnv
        .authenticatedContext('bob', { email: 'bob@example.com', email_verified: true })
        .firestore();

      await assertSucceeds(getDoc(doc(alice, 'users/alice')));
      await assertFails(getDoc(doc(anon, 'users/alice')));
      await assertFails(getDoc(doc(bob, 'users/alice')));

      await assertSucceeds(
        updateDoc(doc(alice, 'users/alice'), {
          displayName: 'Alice Updated',
          'prefs.digestFreq': 'daily',
        })
      );

      await assertFails(updateDoc(doc(bob, 'users/alice'), { displayName: 'Bob Hack' }));
      await assertFails(updateDoc(doc(alice, 'users/alice'), { role: 'admin' }));
      await assertFails(updateDoc(doc(alice, 'users/alice'), { status: 'suspended' }));
      await assertFails(updateDoc(doc(alice, 'users/alice'), { email: 'spoof@example.com' }));
      await assertFails(updateDoc(doc(alice, 'users/alice'), { createdAt: Timestamp.fromMillis(1) }));
      await assertFails(updateDoc(doc(alice, 'users/alice'), { schemaVersion: 99 }));
      await assertFails(updateDoc(doc(alice, 'users/alice'), { extraField: 'nope' }));
      await assertFails(
        updateDoc(doc(alice, 'users/alice'), {
          consent: { announcements: 'invalid', digest: false, at: Timestamp.now() },
        })
      );
      await assertFails(deleteDoc(doc(alice, 'users/alice')));
    });
  });

  describe('users/{uid}/saved/{oid}', () => {
    it('allows own read/write and denies other users', async () => {
      const alice = testEnv.authenticatedContext('alice', { email: 'alice@example.com' }).firestore();
      const bob = testEnv.authenticatedContext('bob', { email: 'bob@example.com' }).firestore();

      await assertSucceeds(
        setDoc(doc(alice, 'users/alice/saved/opp1'), {
          savedAt: serverTimestamp(),
          note: 'Apply soon',
          applicationStatus: 'saved',
        })
      );
      await assertSucceeds(getDoc(doc(alice, 'users/alice/saved/opp1')));
      await assertFails(getDoc(doc(bob, 'users/alice/saved/opp1')));
      await assertFails(setDoc(doc(bob, 'users/alice/saved/opp2'), { note: 'Intrude' }));
    });
  });

  describe('users/{uid}/notifications/{nid}', () => {
    it('allows own read and read-boolean-only update; denies everything else', async () => {
      await testEnv.withSecurityRulesDisabled(async (ctx) => {
        const db = ctx.firestore();
        await setDoc(doc(db, 'users/alice/notifications/n1'), {
          title: 'New CTF',
          oppId: 'opp1',
          read: false,
          createdAt: Timestamp.now(),
        });
      });

      const alice = testEnv.authenticatedContext('alice', { email: 'alice@example.com' }).firestore();
      const bob = testEnv.authenticatedContext('bob', { email: 'bob@example.com' }).firestore();

      await assertSucceeds(getDoc(doc(alice, 'users/alice/notifications/n1')));
      await assertFails(getDoc(doc(bob, 'users/alice/notifications/n1')));

      await assertSucceeds(updateDoc(doc(alice, 'users/alice/notifications/n1'), { read: true }));
      await assertFails(updateDoc(doc(alice, 'users/alice/notifications/n1'), { read: 'true' }));
      await assertFails(
        updateDoc(doc(alice, 'users/alice/notifications/n1'), { read: false, title: 'Tampered' })
      );
      await assertFails(updateDoc(doc(alice, 'users/alice/notifications/n1'), { title: 'Tampered' }));
      await assertFails(updateDoc(doc(bob, 'users/alice/notifications/n1'), { read: true }));
      await assertFails(setDoc(doc(alice, 'users/alice/notifications/n2'), { title: 'Fake', read: false }));
      await assertFails(deleteDoc(doc(alice, 'users/alice/notifications/n1')));
    });
  });

  describe('deletion_requests/{uid}', () => {
    it('allows only own create and denies reads, updates, deletes, or cross-user creates', async () => {
      const alice = testEnv.authenticatedContext('alice', { email: 'alice@example.com' }).firestore();
      const bob = testEnv.authenticatedContext('bob', { email: 'bob@example.com' }).firestore();

      await assertSucceeds(
        setDoc(doc(alice, 'deletion_requests/alice'), {
          requestedAt: serverTimestamp(),
          status: 'pending',
        })
      );
      await assertFails(setDoc(doc(bob, 'deletion_requests/alice'), { status: 'pending' }));
      await assertFails(getDoc(doc(alice, 'deletion_requests/alice')));
      await assertFails(updateDoc(doc(alice, 'deletion_requests/alice'), { status: 'done' }));
      await assertFails(deleteDoc(doc(alice, 'deletion_requests/alice')));
    });
  });

  describe('server-only collections', () => {
    const serverOnlyPaths = [
      'admins/a1',
      'candidates/c1',
      'sources/s1',
      'runs/r1',
      'jobs/j1',
      'campaigns/cmp1',
      'campaigns/cmp1/shards/0',
      'mail_suppressions/h1',
      'mail_quota/brevo_2026-11-29',
      'audit_logs/1',
      'audit_head/current',
      'admin_sessions/jti1',
      'login_attempts/k1',
    ];

    it('denies client reads and writes across all privileged collections', async () => {
      await testEnv.withSecurityRulesDisabled(async (ctx) => {
        const db = ctx.firestore();
        for (const path of serverOnlyPaths) {
          await setDoc(doc(db, path), { seeded: true });
        }
      });

      const alice = testEnv.authenticatedContext('alice', { email: 'alice@example.com' }).firestore();

      for (const path of serverOnlyPaths) {
        await assertFails(getDoc(doc(alice, path)));
        await assertFails(setDoc(doc(alice, path), { seeded: false }));
      }
    });
  });
});
