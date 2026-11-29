import type { Opportunity } from '@schemas';

const SAMPLE_PREVIEW: Pick<Opportunity, 'title' | 'category' | 'published'> = {
  title: 'CyberScout AI v2 Foundation',
  category: 'ctf',
  published: false,
};

export function App() {
  return (
    <main className="mx-auto flex min-h-screen max-w-3xl flex-col justify-center gap-4 px-6 py-12">
      <p className="text-xs font-semibold uppercase tracking-widest text-emerald-400">
        CyberScout AI v2
      </p>
      <h1 className="text-3xl font-bold tracking-tight text-white">
        {SAMPLE_PREVIEW.title}
      </h1>
      <p className="text-sm text-slate-300">
        Phase 0 monorepo shell active. Shared schemas, Firestore rules, and emulator CI ready.
      </p>
    </main>
  );
}
