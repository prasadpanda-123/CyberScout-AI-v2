import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

interface DeploymentConfig {
  apiOrigin: string;
}

function resolveApiOrigin(): string {
  const cfgPath = resolve(__dirname, '../../deployment.config.json');
  const cfg = JSON.parse(readFileSync(cfgPath, 'utf8')) as DeploymentConfig;
  const raw = process.env.VITE_API_BASE_URL || process.env.API_ORIGIN || cfg.apiOrigin;
  return raw.replace(/\/+$/, '');
}

export default defineConfig(() => {
  process.env.VITE_API_BASE_URL = resolveApiOrigin();
  return {
    plugins: [react(), tailwindcss()],
    resolve: {
      alias: {
        '@schemas': resolve(__dirname, '../../packages/schemas/generated/ts/index.ts'),
      },
    },
  };
});
