import { lazy, Suspense, useState } from 'react';
import type { Opportunity } from '@schemas';
import { apiFetch } from './lib/apiClient';
import { useAuth } from './lib/authStore';

const UserPortal = lazy(() => import('./components/UserPortal'));
const AdminPortal = lazy(() => import('./components/AdminPortal'));

const SAMPLE_PREVIEW: Pick<Opportunity, 'category' | 'published'> = {
  category: 'ctf',
  published: false,
};

type ActiveTab = 'overview' | 'account' | 'admin';

export function App() {
  const { user, emailVerified, emulated } = useAuth();
  const [activeTab, setActiveTab] = useState<ActiveTab>('overview');
  const [wakingServer, setWakingServer] = useState(false);
  const [apiStatus, setApiStatus] = useState<string | null>(null);

  async function checkApiHealth() {
    setApiStatus(null);
    try {
      const resp = await apiFetch('/health/ready', {
        onWakingChange: setWakingServer,
      });
      setApiStatus(resp.ok ? 'API ready' : `API unavailable (${resp.status})`);
    } catch {
      setApiStatus('API unreachable');
    }
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-4xl flex-col gap-6 px-6 py-10">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <p className="text-xs font-semibold uppercase tracking-widest text-emerald-400">
            Zero-Budget Security Opportunity Intelligence
          </p>
          <h1 className="mt-1 text-3xl font-bold tracking-tight text-white">CyberScout AI v2</h1>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {emulated ? (
            <span className="rounded bg-amber-950 px-2.5 py-1 text-amber-200">Emulators</span>
          ) : null}
          {user ? (
            <span className="rounded bg-slate-800 px-2.5 py-1 text-slate-200">
              {user.email} ({emailVerified ? 'verified' : 'unverified'})
            </span>
          ) : (
            <span className="rounded bg-slate-800 px-2.5 py-1 text-slate-400">Guest</span>
          )}
        </div>
      </header>

      <nav aria-label="Primary" className="flex flex-wrap gap-2">
        {(
          [
            ['overview', 'Overview'],
            ['account', 'Account & Preferences'],
            ['admin', 'Admin Console'],
          ] as const
        ).map(([tab, label]) => (
          <button
            key={tab}
            type="button"
            onClick={() => setActiveTab(tab)}
            className={`rounded px-3.5 py-1.5 text-xs font-semibold ${
              activeTab === tab
                ? 'bg-emerald-600 text-white'
                : 'border border-slate-700 bg-slate-900 text-slate-300 hover:bg-slate-800'
            }`}
          >
            {label}
          </button>
        ))}
      </nav>

      {wakingServer ? (
        <p role="status" className="rounded border border-amber-500/40 bg-amber-950/40 px-3 py-2 text-xs text-amber-200">
          Waking privileged API server (Render cold start)...
        </p>
      ) : null}

      {activeTab === 'overview' ? (
        <section className="flex flex-col gap-4 rounded-lg border border-slate-700 bg-slate-900/70 p-6">
          <h2 className="text-lg font-semibold text-white">Identity & Security Status</h2>
          <p className="text-sm text-slate-300">
            Phase 1 active: Firebase Auth (Email/Password + Google), email-verification-gated
            consent rules, App Check reCAPTCHA v3 wiring, and TOTP-protected privileged Admin
            sessions. Opportunity feeds ({SAMPLE_PREVIEW.category}, published=
            {String(SAMPLE_PREVIEW.published)}) arrive in Phase 2+.
          </p>
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => void checkApiHealth()}
              className="rounded bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
            >
              Check API Readiness
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('account')}
              className="rounded border border-slate-600 bg-slate-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-700"
            >
              Open Account & Preferences
            </button>
            {apiStatus ? <span className="text-xs text-slate-300">{apiStatus}</span> : null}
          </div>
        </section>
      ) : null}

      {activeTab === 'account' ? (
        <Suspense
          fallback={
            <p className="text-sm text-slate-300">Loading account & preferences module...</p>
          }
        >
          <UserPortal />
        </Suspense>
      ) : null}

      {activeTab === 'admin' ? (
        <Suspense
          fallback={<p className="text-sm text-slate-300">Loading privileged admin console...</p>}
        >
          <AdminPortal />
        </Suspense>
      ) : null}
    </main>
  );
}
