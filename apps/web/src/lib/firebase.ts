import { initializeApp, getApps, type FirebaseApp } from 'firebase/app';
import {
  connectAuthEmulator,
  getAuth,
  type Auth,
} from 'firebase/auth';
import {
  initializeAppCheck,
  ReCaptchaV3Provider,
  type AppCheck,
} from 'firebase/app-check';
import type { Firestore } from 'firebase/firestore';

export interface FirebaseServices {
  app: FirebaseApp;
  auth: Auth;
  appCheck: AppCheck | null;
  emulated: boolean;
}

declare global {
  var FIREBASE_APPCHECK_DEBUG_TOKEN: boolean | string | undefined;
}

const useEmulators = import.meta.env.VITE_USE_EMULATORS === 'true';

function readFirebaseConfig() {
  const apiKey = import.meta.env.VITE_FIREBASE_API_KEY?.trim();
  const authDomain = import.meta.env.VITE_FIREBASE_AUTH_DOMAIN?.trim();
  const projectId = import.meta.env.VITE_FIREBASE_PROJECT_ID?.trim();
  const appId = import.meta.env.VITE_FIREBASE_APP_ID?.trim();
  const messagingSenderId = import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID?.trim();

  if (apiKey && projectId && appId) {
    return {
      apiKey,
      authDomain: authDomain || `${projectId}.firebaseapp.com`,
      projectId,
      appId,
      ...(messagingSenderId ? { messagingSenderId } : {}),
    };
  }

  if (useEmulators) {
    const emuProjectId = projectId || 'demo-cyberscout';
    return {
      apiKey: 'demo-emulator-api-key',
      authDomain: `${emuProjectId}.firebaseapp.com`,
      projectId: emuProjectId,
      appId: '1:000000000000:web:cyberscout-emu',
    };
  }

  return null;
}

let cachedServices: FirebaseServices | null = null;
let cachedDb: Firestore | null = null;
let authEmulatorConnected = false;
let firestoreEmulatorConnected = false;

export const isFirebaseConfigured = readFirebaseConfig() !== null;

/**
 * Lazily initialize Firebase Auth and optional App Check.
 * Returns null when public Firebase config env vars are absent (e.g. static CI shell builds).
 */
export function getFirebaseServices(): FirebaseServices | null {
  if (cachedServices) {
    return cachedServices;
  }

  const config = readFirebaseConfig();
  if (!config) {
    return null;
  }

  const app = getApps()[0] ?? initializeApp(config);
  const auth = getAuth(app);

  if (useEmulators && !authEmulatorConnected) {
    connectAuthEmulator(auth, 'http://127.0.0.1:9099', { disableWarnings: true });
    authEmulatorConnected = true;
  }

  let appCheck: AppCheck | null = null;
  const siteKey = import.meta.env.VITE_FIREBASE_APPCHECK_SITE_KEY?.trim();
  if (siteKey && !useEmulators) {
    const debugToken = import.meta.env.VITE_APPCHECK_DEBUG_TOKEN?.trim();
    if (debugToken) {
      globalThis.FIREBASE_APPCHECK_DEBUG_TOKEN =
        debugToken === 'true' ? true : debugToken;
    }
    appCheck = initializeAppCheck(app, {
      provider: new ReCaptchaV3Provider(siteKey),
      isTokenAutoRefreshEnabled: true,
    });
  }

  cachedServices = { app, auth, appCheck, emulated: useEmulators };
  return cachedServices;
}

/**
 * Dynamically load Firestore SDK on demand to keep initial entry JS well under budget.
 */
export async function getFirestoreDb(): Promise<Firestore | null> {
  const services = getFirebaseServices();
  if (!services) {
    return null;
  }
  if (cachedDb) {
    return cachedDb;
  }

  const { connectFirestoreEmulator, getFirestore } = await import('firebase/firestore');
  const db = getFirestore(services.app);
  if (services.emulated && !firestoreEmulatorConnected) {
    connectFirestoreEmulator(db, '127.0.0.1', 8080);
    firestoreEmulatorConnected = true;
  }
  cachedDb = db;
  return cachedDb;
}
