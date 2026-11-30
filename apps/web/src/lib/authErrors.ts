export type AuthErrorContext = 'signin' | 'signup' | 'google' | 'reset' | 'verify' | 'signout';

/**
 * Extract Firebase Auth error code (e.g. "auth/invalid-credential") if present.
 */
export function getAuthErrorCode(err: unknown): string {
  if (typeof err === 'object' && err !== null && 'code' in err) {
    const code = String((err as { code?: unknown }).code ?? '').trim();
    if (code) {
      return code;
    }
  }
  if (err instanceof Error) {
    const match = /\b(auth\/[a-z0-9-]+)\b/i.exec(err.message);
    if (match) {
      return match[1].toLowerCase();
    }
  }
  return '';
}

const CODE_MESSAGES: Record<string, string> = {
  'auth/invalid-credential': 'Incorrect email or password',
  'auth/user-not-found': 'Incorrect email or password',
  'auth/wrong-password': 'Incorrect email or password',
  'auth/internal-error': 'Sign-in is temporarily unavailable. Please try again.',
  'auth/network-request-failed': 'Sign-in is temporarily unavailable. Please try again.',
  'auth/too-many-requests': 'Too many attempts. Please wait and try again.',
  'auth/popup-blocked': 'Sign-in popup was blocked by your browser. Allow popups and try again.',
  'auth/popup-closed-by-user': 'Sign-in was cancelled before completion.',
  'auth/cancelled-popup-request': 'Sign-in was cancelled before completion.',
  'auth/invalid-email': 'Please enter a valid email address.',
  'auth/weak-password': 'Password must be at least 6 characters.',
  'auth/email-already-in-use': 'Unable to create account with that email address.',
};

const CONTEXT_FALLBACKS: Record<AuthErrorContext, string> = {
  signin: 'Incorrect email or password',
  google: 'Sign-in is temporarily unavailable. Please try again.',
  signup: 'Unable to create account right now. Please try again.',
  reset: 'Sign-in is temporarily unavailable. Please try again.',
  verify: 'Unable to send verification email right now. Please try again.',
  signout: 'Unable to sign out right now. Please try again.',
};

/**
 * Convert raw Firebase Auth exceptions into user-safe, enumeration-safe messages.
 * Never returns raw SDK messages like "Firebase: Error (auth/...)".
 */
export function mapAuthErrorMessage(
  err: unknown,
  context: AuthErrorContext = 'signin'
): string {
  const code = getAuthErrorCode(err);
  if (code && code in CODE_MESSAGES) {
    return CODE_MESSAGES[code];
  }
  return CONTEXT_FALLBACKS[context];
}
