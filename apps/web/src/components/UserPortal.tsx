import { useEffect, useState, type FormEvent } from 'react';
import type { UserProfile } from '@schemas';
import { useAuth } from '../lib/authStore';
import { getFirestoreDb } from '../lib/firebase';
import {
  ALL_CATEGORIES,
  ensureUserProfile,
  updateUserConsent,
  updateUserPreferences,
  type OpportunityCategory,
} from '../lib/firestore';

type AuthMode = 'signin' | 'signup' | 'reset';

export default function UserPortal() {
  const {
    user,
    emailVerified,
    loading,
    configured,
    emulated,
    signInWithEmail,
    signUpWithEmail,
    signInWithGoogle,
    sendPasswordReset,
    resendVerification,
    refreshUser,
    signOutUser,
  } = useAuth();

  const [mode, setMode] = useState<AuthMode>('signin');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [profileLoading, setProfileLoading] = useState(false);
  const [prefName, setPrefName] = useState('');
  const [categories, setCategories] = useState<OpportunityCategory[]>([]);
  const [keywordsText, setKeywordsText] = useState('');
  const [digestFreq, setDigestFreq] = useState<'none' | 'weekly' | 'daily'>('none');
  const [announcementsConsent, setAnnouncementsConsent] = useState(false);
  const [digestConsent, setDigestConsent] = useState(false);

  useEffect(() => {
    let active = true;
    async function syncProfile() {
      if (!user) {
        setProfile(null);
        return;
      }
      setProfileLoading(true);
      setErrorMsg(null);
      try {
        const db = await getFirestoreDb();
        if (!db || !active) {
          return;
        }
        const loaded = await ensureUserProfile(db, user);
        if (!active) {
          return;
        }
        setProfile(loaded);
        setPrefName(loaded.displayName ?? user.displayName ?? '');
        setCategories(loaded.prefs?.categories ?? []);
        setKeywordsText((loaded.prefs?.keywords ?? []).join(', '));
        setDigestFreq(loaded.prefs?.digestFreq ?? 'none');
        setAnnouncementsConsent(loaded.consent.announcements);
        setDigestConsent(loaded.consent.digest);
      } catch (err) {
        if (active) {
          setErrorMsg(err instanceof Error ? err.message : 'Unable to load profile.');
        }
      } finally {
        if (active) {
          setProfileLoading(false);
        }
      }
    }
    void syncProfile();
    return () => {
      active = false;
    };
  }, [user]);

  async function handleAuthSubmit(evt: FormEvent) {
    evt.preventDefault();
    setBusy(true);
    setFeedback(null);
    setErrorMsg(null);
    try {
      if (mode === 'signin') {
        await signInWithEmail(email, password);
        setFeedback('Signed in.');
      } else if (mode === 'signup') {
        await signUpWithEmail(email, password, displayName);
        setFeedback('Account created. Verification email sent.');
      } else {
        const msg = await sendPasswordReset(email);
        setFeedback(msg);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleGoogleSignIn() {
    setBusy(true);
    setFeedback(null);
    setErrorMsg(null);
    try {
      await signInWithGoogle();
      setFeedback('Signed in with Google.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Google sign-in failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRefreshVerification() {
    setBusy(true);
    setFeedback(null);
    setErrorMsg(null);
    try {
      const verified = await refreshUser();
      setFeedback(
        verified
          ? 'Email verified. Consent controls unlocked.'
          : 'Email is still unverified. Check your inbox and click the link first.'
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to refresh verification status.');
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveConsent() {
    if (!user) return;
    setBusy(true);
    setFeedback(null);
    setErrorMsg(null);
    try {
      const db = await getFirestoreDb();
      if (!db) throw new Error('Firestore is unavailable.');
      await updateUserConsent(db, user, {
        announcements: announcementsConsent,
        digest: digestConsent,
      });
      setFeedback('Email consent preferences saved.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save consent.');
    } finally {
      setBusy(false);
    }
  }

  async function handleSavePreferences() {
    if (!user) return;
    setBusy(true);
    setFeedback(null);
    setErrorMsg(null);
    try {
      const db = await getFirestoreDb();
      if (!db) throw new Error('Firestore is unavailable.');
      const keywords = keywordsText
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean);
      await updateUserPreferences(
        db,
        user.uid,
        {
          categories,
          keywords,
          digestFreq,
          push: profile?.prefs?.push ?? false,
        },
        prefName
      );
      setFeedback('Alert preferences saved.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save preferences.');
    } finally {
      setBusy(false);
    }
  }

  function toggleCategory(cat: OpportunityCategory) {
    setCategories((prev) =>
      prev.includes(cat) ? prev.filter((item) => item !== cat) : [...prev, cat]
    );
  }

  if (!configured) {
    return (
      <section className="rounded-lg border border-slate-700 bg-slate-900/70 p-6">
        <h2 className="text-lg font-semibold text-white">Account & Preferences</h2>
        <p className="mt-2 text-sm text-slate-300">
          Firebase public configuration is not present in this build. Set{' '}
          <code className="text-emerald-300">VITE_FIREBASE_*</code> for cloud projects or{' '}
          <code className="text-emerald-300">VITE_USE_EMULATORS=true</code> for local Auth +
          Firestore emulators.
        </p>
      </section>
    );
  }

  if (loading) {
    return (
      <section className="rounded-lg border border-slate-700 bg-slate-900/70 p-6 text-sm text-slate-300">
        Checking authentication state...
      </section>
    );
  }

  return (
    <section className="flex flex-col gap-5 rounded-lg border border-slate-700 bg-slate-900/70 p-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-lg font-semibold text-white">Account & Preferences</h2>
        {emulated ? (
          <span className="rounded bg-amber-950 px-2.5 py-0.5 text-xs font-medium text-amber-200">
            Emulator Mode
          </span>
        ) : null}
      </div>

      {feedback ? (
        <p role="status" className="rounded border border-emerald-500/40 bg-emerald-950/40 px-3 py-2 text-xs text-emerald-200">
          {feedback}
        </p>
      ) : null}
      {errorMsg ? (
        <p role="alert" className="rounded border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-xs text-rose-200">
          {errorMsg}
        </p>
      ) : null}

      {!user ? (
        <div className="flex flex-col gap-4">
          <div className="flex gap-2">
            {(['signin', 'signup', 'reset'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => {
                  setMode(tab);
                  setErrorMsg(null);
                  setFeedback(null);
                }}
                className={`rounded px-3 py-1.5 text-xs font-medium ${
                  mode === tab
                    ? 'bg-emerald-600 text-white'
                    : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                }`}
              >
                {tab === 'signin' ? 'Sign In' : tab === 'signup' ? 'Create Account' : 'Reset Password'}
              </button>
            ))}
          </div>

          <form onSubmit={(e) => void handleAuthSubmit(e)} className="flex flex-col gap-3">
            {mode === 'signup' ? (
              <label className="flex flex-col gap-1 text-xs text-slate-300">
                Display Name
                <input
                  type="text"
                  autoComplete="name"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  placeholder="Optional handle or name"
                />
              </label>
            ) : null}

            <label className="flex flex-col gap-1 text-xs text-slate-300">
              Email
              <input
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                placeholder="you@example.com"
              />
            </label>

            {mode !== 'reset' ? (
              <label className="flex flex-col gap-1 text-xs text-slate-300">
                Password
                <input
                  type="password"
                  autoComplete={mode === 'signup' ? 'new-password' : 'current-password'}
                  required
                  minLength={6}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </label>
            ) : null}

            <div className="flex flex-wrap gap-3 pt-1">
              <button
                type="submit"
                disabled={busy}
                className="rounded bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
              >
                {mode === 'signin'
                  ? 'Sign In'
                  : mode === 'signup'
                    ? 'Create Account'
                    : 'Send Reset Link'}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleGoogleSignIn()}
                className="rounded border border-slate-600 bg-slate-800 px-4 py-2 text-xs font-semibold text-slate-100 hover:bg-slate-700 disabled:opacity-50"
              >
                Continue with Google
              </button>
            </div>
          </form>
        </div>
      ) : (
        <div className="flex flex-col gap-5">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-slate-800 bg-slate-950/60 p-4">
            <div className="flex flex-col gap-1">
              <p className="text-sm font-medium text-white">{user.email}</p>
              <p className="text-xs text-slate-400">UID: {user.uid}</p>
              <span
                className={`mt-1 inline-flex w-fit rounded px-2 py-0.5 text-xs font-medium ${
                  emailVerified
                    ? 'bg-emerald-950 text-emerald-300'
                    : 'bg-amber-950 text-amber-200'
                }`}
              >
                {emailVerified ? 'Email Verified' : 'Email Verification Pending'}
              </span>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void signOutUser()}
              className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              Sign Out
            </button>
          </div>

          {!emailVerified ? (
            <div className="flex flex-col gap-3 rounded border border-amber-500/40 bg-amber-950/30 p-4">
              <p className="text-xs text-amber-100">
                Consent-gated announcements and digest emails remain blocked until you verify your
                email address.
              </p>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    void resendVerification()
                      .then(() => setFeedback('Verification email re-sent.'))
                      .catch((err) =>
                        setErrorMsg(
                          err instanceof Error ? err.message : 'Unable to send verification email.'
                        )
                      )
                  }
                  className="rounded bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-amber-500"
                >
                  Resend Verification Email
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleRefreshVerification()}
                  className="rounded border border-amber-500/50 px-3 py-1.5 text-xs font-semibold text-amber-100 hover:bg-amber-900/40"
                >
                  I Verified - Refresh Status
                </button>
              </div>
            </div>
          ) : null}

          {profileLoading ? (
            <p className="text-xs text-slate-400">Loading Firestore profile...</p>
          ) : profile ? (
            <div className="grid gap-5 md:grid-cols-2">
              <div className="flex flex-col gap-3 rounded border border-slate-800 bg-slate-950/50 p-4">
                <h3 className="text-sm font-semibold text-white">Email Consent (P2 / P3)</h3>
                <label className="flex items-center gap-2 text-xs text-slate-200">
                  <input
                    type="checkbox"
                    disabled={!emailVerified || busy}
                    checked={announcementsConsent}
                    onChange={(e) => setAnnouncementsConsent(e.target.checked)}
                  />
                  Platform Announcements (explicit opt-in)
                </label>
                <label className="flex items-center gap-2 text-xs text-slate-200">
                  <input
                    type="checkbox"
                    disabled={!emailVerified || busy}
                    checked={digestConsent}
                    onChange={(e) => setDigestConsent(e.target.checked)}
                  />
                  Opportunity Digest Emails
                </label>
                <button
                  type="button"
                  disabled={!emailVerified || busy}
                  onClick={() => void handleSaveConsent()}
                  className="mt-1 w-fit rounded bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-40"
                >
                  Save Consent
                </button>
              </div>

              <div className="flex flex-col gap-3 rounded border border-slate-800 bg-slate-950/50 p-4">
                <h3 className="text-sm font-semibold text-white">Opportunity Preferences</h3>
                <label className="flex flex-col gap-1 text-xs text-slate-300">
                  Display Name
                  <input
                    type="text"
                    value={prefName}
                    onChange={(e) => setPrefName(e.target.value)}
                    className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                  />
                </label>

                <div className="flex flex-wrap gap-1.5">
                  {ALL_CATEGORIES.map((cat) => {
                    const active = categories.includes(cat);
                    return (
                      <button
                        key={cat}
                        type="button"
                        onClick={() => toggleCategory(cat)}
                        className={`rounded px-2.5 py-1 text-xs font-medium ${
                          active
                            ? 'bg-emerald-600 text-white'
                            : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                        }`}
                      >
                        {cat}
                      </button>
                    );
                  })}
                </div>

                <label className="flex flex-col gap-1 text-xs text-slate-300">
                  Keywords (comma-separated)
                  <input
                    type="text"
                    value={keywordsText}
                    onChange={(e) => setKeywordsText(e.target.value)}
                    placeholder="websec, bug bounty, pwn"
                    className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                  />
                </label>

                <label className="flex flex-col gap-1 text-xs text-slate-300">
                  Digest Cadence
                  <select
                    value={digestFreq}
                    onChange={(e) =>
                      setDigestFreq(e.target.value as 'none' | 'weekly' | 'daily')
                    }
                    className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                  >
                    <option value="none">None</option>
                    <option value="weekly">Weekly</option>
                    <option value="daily">Daily</option>
                  </select>
                </label>

                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleSavePreferences()}
                  className="mt-1 w-fit rounded bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-40"
                >
                  Save Preferences
                </button>
              </div>
            </div>
          ) : null}
        </div>
      )}
    </section>
  );
}
