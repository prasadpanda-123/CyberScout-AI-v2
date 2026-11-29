import { useState } from 'react';
import type { Opportunity } from '@schemas';
import { apiFetch } from './lib/apiClient';

const SAMPLE_PREVIEW: Pick<Opportunity, 'title' | 'category' | 'published'> = {
  title: 'CyberScout AI v2 Foundation',
  category: 'ctf',
  published: false,
};

export function App() {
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
    <main className="mx-auto flex min-h-screen max-w-3xl flex-col justify-center gap-4 px-6 py-12">
      <p className="text-xs font-semibold uppercase tracking-widest text-emerald-400">
        CyberScout AI v2
      </p>
      <h1 className="text-3xl font-bold tracking-tight text-white">
        {SAMPLE_PREVIEW.title}
      </h1>
      <p className="text-sm text-slate-300">
        Render Static Site shell active. Shared schemas, Firestore rules, and emulator CI ready.
      </p>
      {wakingServer ? (
        <p role="status" className="rounded border border-amber-500/40 bg-amber-950/40 px-3 py-2 text-xs text-amber-200">
          Waking privileged API server (Render cold start)...
        </p>
      ) : null}
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={() => void checkApiHealth()}
          className="rounded bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
        >
          Check API Readiness
        </button>
        {apiStatus ? <span className="text-xs text-slate-300">{apiStatus}</span> : null}
      </div>
    </main>
  );
}
