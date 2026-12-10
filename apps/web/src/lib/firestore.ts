import {
  doc,
  getDoc,
  serverTimestamp,
  setDoc,
  updateDoc,
  type Firestore,
} from 'firebase/firestore';
import type { User } from 'firebase/auth';
import type { UserPreferences, UserProfile } from '@schemas';

export type OpportunityCategory = NonNullable<UserPreferences['categories']>[number];

export const ALL_CATEGORIES: readonly OpportunityCategory[] = [
  'ctf',
  'bounty',
  'internship',
  'cert',
  'training',
  'grant',
  'conference',
  'resource',
];

function timestampToIso(value: unknown): string {
  if (
    typeof value === 'object' &&
    value !== null &&
    'toDate' in value &&
    typeof (value as { toDate?: unknown }).toDate === 'function'
  ) {
    return (value as { toDate: () => Date }).toDate().toISOString();
  }
  if (typeof value === 'string') {
    return value;
  }
  return new Date().toISOString();
}

function normalizeUserDoc(raw: Record<string, unknown>, fallbackEmail: string): UserProfile {
  const rawConsent = (raw.consent ?? {}) as Record<string, unknown>;
  const rawPrefs = (raw.prefs ?? {}) as Record<string, unknown>;
  const categories = Array.isArray(rawPrefs.categories)
    ? (rawPrefs.categories.filter((c): c is OpportunityCategory =>
        typeof c === 'string' && (ALL_CATEGORIES as readonly string[]).includes(c)
      ))
    : [];
  const keywords = Array.isArray(rawPrefs.keywords)
    ? rawPrefs.keywords.filter((k): k is string => typeof k === 'string')
    : [];
  const digestFreq =
    rawPrefs.digestFreq === 'daily' || rawPrefs.digestFreq === 'weekly' || rawPrefs.digestFreq === 'none'
      ? rawPrefs.digestFreq
      : 'none';

  return {
    email: typeof raw.email === 'string' ? raw.email : fallbackEmail,
    ...(typeof raw.displayName === 'string' ? { displayName: raw.displayName } : {}),
    role: 'viewer',
    status: raw.status === 'disabled' ? 'disabled' : 'active',
    consent: {
      announcements: Boolean(rawConsent.announcements),
      digest: Boolean(rawConsent.digest),
      at: timestampToIso(rawConsent.at),
    },
    prefs: {
      categories,
      keywords,
      digestFreq,
      push: Boolean(rawPrefs.push),
    },
    createdAt: timestampToIso(raw.createdAt),
    schemaVersion: typeof raw.schemaVersion === 'number' ? raw.schemaVersion : 1,
  };
}

/**
 * Load an existing users/{uid} profile or return null if onboarding has not run yet.
 */
export async function loadUserProfile(
  db: Firestore,
  uid: string,
  fallbackEmail = ''
): Promise<UserProfile | null> {
  const snap = await getDoc(doc(db, 'users', uid));
  if (!snap.exists()) {
    return null;
  }
  return normalizeUserDoc(snap.data() as Record<string, unknown>, fallbackEmail);
}

/**
 * Idempotently create the user's own users/{uid} document matching Security Rules.
 */
export async function ensureUserProfile(db: Firestore, user: User): Promise<UserProfile> {
  const existing = await loadUserProfile(db, user.uid, user.email ?? '');
  if (existing) {
    return existing;
  }

  if (!user.email) {
    throw new Error('Signed-in account does not include an email address.');
  }

  const trimmedName = user.displayName?.trim();
  await setDoc(doc(db, 'users', user.uid), {
    email: user.email,
    ...(trimmedName ? { displayName: trimmedName } : {}),
    role: 'viewer',
    status: 'active',
    consent: {
      announcements: false,
      digest: false,
      at: serverTimestamp(),
    },
    prefs: {
      categories: [],
      keywords: [],
      digestFreq: 'none',
      push: false,
    },
    createdAt: serverTimestamp(),
    schemaVersion: 1,
  });

  const created = await loadUserProfile(db, user.uid, user.email);
  if (!created) {
    throw new Error('Failed to load newly created user profile.');
  }
  return created;
}

/**
 * Persist consent toggles. Unverified accounts may not enable email consent (enforced here and in Rules).
 */
export async function updateUserConsent(
  db: Firestore,
  user: User,
  consent: { announcements: boolean; digest: boolean }
): Promise<void> {
  if ((consent.announcements || consent.digest) && !user.emailVerified) {
    throw new Error('Verify your email address before enabling announcements or email digests.');
  }
  await updateDoc(doc(db, 'users', user.uid), {
    consent: {
      announcements: consent.announcements,
      digest: consent.digest,
      at: serverTimestamp(),
    },
  });
}

/**
 * Persist profile display name and opportunity alert preferences.
 */
export async function updateUserPreferences(
  db: Firestore,
  uid: string,
  prefs: UserPreferences,
  displayName?: string
): Promise<void> {
  const payload: Record<string, unknown> = {
    prefs: {
      categories: prefs.categories ?? [],
      keywords: prefs.keywords ?? [],
      digestFreq: prefs.digestFreq ?? 'none',
      push: Boolean(prefs.push),
    },
  };
  if (displayName !== undefined) {
    const trimmed = displayName.trim();
    if (trimmed) {
      payload.displayName = trimmed;
    }
  }
  await updateDoc(doc(db, 'users', uid), payload);
}
