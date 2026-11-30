import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const here = dirname(fileURLToPath(import.meta.url));
const authErrorsPath = resolve(here, '../src/lib/authErrors.ts');
const userPortalPath = resolve(here, '../src/components/UserPortal.tsx');
const authContextPath = resolve(here, '../src/lib/authContext.tsx');

const transformed = esbuild.transformSync(readFileSync(authErrorsPath, 'utf8'), {
  loader: 'ts',
  format: 'esm',
});
const authErrorsMod = await import(
  `data:text/javascript;base64,${Buffer.from(transformed.code).toString('base64')}`
);
const { mapAuthErrorMessage } = authErrorsMod;

test('mapAuthErrorMessage collapses credential/enumeration errors and hides raw SDK strings', () => {
  for (const code of ['auth/invalid-credential', 'auth/user-not-found', 'auth/wrong-password']) {
    const err = Object.assign(new Error(`Firebase: Error (${code}).`), { code });
    const mapped = mapAuthErrorMessage(err, 'signin');
    assert.equal(mapped, 'Incorrect email or password');
    assert.ok(!mapped.includes('Firebase:'), mapped);
    assert.ok(!mapped.includes('auth/'), mapped);
  }
});

test('mapAuthErrorMessage maps internal-error and network-request-failed cleanly', () => {
  for (const code of ['auth/internal-error', 'auth/network-request-failed']) {
    const err = Object.assign(new Error(`Firebase: Error (${code}).`), { code });
    for (const ctx of ['signin', 'google', 'signup', 'reset']) {
      const mapped = mapAuthErrorMessage(err, ctx);
      assert.equal(mapped, 'Sign-in is temporarily unavailable. Please try again.');
      assert.ok(!mapped.includes('Firebase:'));
      assert.ok(!mapped.includes(code));
    }
  }
});

test('mapAuthErrorMessage never returns raw Firebase SDK text for unknown or popup errors', () => {
  for (const code of [
    'auth/popup-blocked',
    'auth/popup-closed-by-user',
    'auth/cancelled-popup-request',
    'auth/unknown-unexpected-code',
  ]) {
    const err = Object.assign(new Error(`Firebase: Error (${code}).`), { code });
    const mapped = mapAuthErrorMessage(err, 'google');
    assert.ok(!mapped.includes('Firebase:'), mapped);
    assert.ok(!mapped.includes('auth/'), mapped);
    assert.ok(mapped.length > 0);
  }

  const rawThrow = new Error('Firebase: Error (auth/internal-error).');
  assert.equal(
    mapAuthErrorMessage(rawThrow, 'google'),
    'Sign-in is temporarily unavailable. Please try again.'
  );
});

test('UserPortal inputs specify required autocomplete attributes and authContext never logs credentials', () => {
  const userPortalSrc = readFileSync(userPortalPath, 'utf8');
  assert.match(userPortalSrc, /autoComplete="email"/);
  assert.match(userPortalSrc, /autoComplete=\{mode === 'signup' \? 'new-password' : 'current-password'\}/);

  const authCtxSrc = readFileSync(authContextPath, 'utf8');
  assert.ok(!/console\.(log|info|warn|error|debug)/.test(authCtxSrc));
});
