import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  createUserWithEmailAndPassword,
  GoogleAuthProvider,
  onAuthStateChanged,
  reload,
  sendEmailVerification,
  sendPasswordResetEmail,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  updateProfile,
  type User,
} from 'firebase/auth';
import { getFirebaseServices, isFirebaseConfigured } from './firebase';
import { getAuthErrorCode, mapAuthErrorMessage } from './authErrors';
import { AuthContext, type AuthContextValue } from './authStore';

export function AuthProvider({ children }: { children: ReactNode }) {
  const services = useMemo(() => getFirebaseServices(), []);
  const [user, setUser] = useState<User | null>(null);
  const [emailVerified, setEmailVerified] = useState(false);
  const [loading, setLoading] = useState(Boolean(services));

  useEffect(() => {
    if (!services) {
      setLoading(false);
      return;
    }
    const unsubscribe = onAuthStateChanged(services.auth, (nextUser) => {
      setUser(nextUser);
      setEmailVerified(Boolean(nextUser?.emailVerified));
      setLoading(false);
    });
    return unsubscribe;
  }, [services]);

  const requireAuth = useCallback(() => {
    if (!services) {
      throw new Error('Sign-in is temporarily unavailable. Please try again.');
    }
    return services.auth;
  }, [services]);

  const signInWithEmail = useCallback(
    async (email: string, password: string) => {
      const auth = requireAuth();
      try {
        const cred = await signInWithEmailAndPassword(auth, email.trim(), password);
        setUser(cred.user);
        setEmailVerified(cred.user.emailVerified);
      } catch (err) {
        throw new Error(mapAuthErrorMessage(err, 'signin'));
      }
    },
    [requireAuth]
  );

  const signUpWithEmail = useCallback(
    async (email: string, password: string, displayName?: string) => {
      const auth = requireAuth();
      try {
        const cred = await createUserWithEmailAndPassword(auth, email.trim(), password);
        const trimmedName = displayName?.trim();
        if (trimmedName) {
          await updateProfile(cred.user, { displayName: trimmedName });
        }
        await sendEmailVerification(cred.user);
        setUser(cred.user);
        setEmailVerified(cred.user.emailVerified);
      } catch (err) {
        throw new Error(mapAuthErrorMessage(err, 'signup'));
      }
    },
    [requireAuth]
  );

  const signInWithGoogle = useCallback(async () => {
    const auth = requireAuth();
    const provider = new GoogleAuthProvider();
    try {
      const cred = await signInWithPopup(auth, provider);
      setUser(cred.user);
      setEmailVerified(cred.user.emailVerified);
    } catch (err) {
      throw new Error(mapAuthErrorMessage(err, 'google'));
    }
  }, [requireAuth]);

  const sendPasswordReset = useCallback(
    async (email: string) => {
      const auth = requireAuth();
      const cleaned = email.trim();
      if (!cleaned) {
        throw new Error('Please enter your email address.');
      }
      try {
        await sendPasswordResetEmail(auth, cleaned);
      } catch (err) {
        const code = getAuthErrorCode(err);
        if (
          code === 'auth/network-request-failed' ||
          code === 'auth/internal-error' ||
          code === 'auth/too-many-requests'
        ) {
          throw new Error(mapAuthErrorMessage(err, 'reset'));
        }
        // Suppress auth/user-not-found to prevent account enumeration
      }
      return 'If an account exists for that email, a password reset link has been sent.';
    },
    [requireAuth]
  );

  const resendVerification = useCallback(async () => {
    const auth = requireAuth();
    if (!auth.currentUser) {
      throw new Error('Sign in to request a verification email.');
    }
    try {
      await sendEmailVerification(auth.currentUser);
    } catch (err) {
      throw new Error(mapAuthErrorMessage(err, 'verify'));
    }
  }, [requireAuth]);

  const refreshUser = useCallback(async () => {
    const auth = requireAuth();
    const current = auth.currentUser;
    if (!current) {
      setEmailVerified(false);
      return false;
    }
    try {
      await reload(current);
      // Refresh Firebase ID token so Firestore Security Rules observe updated email_verified claim
      await current.getIdToken(true);
    } catch (err) {
      throw new Error(mapAuthErrorMessage(err, 'verify'));
    }
    setUser(auth.currentUser);
    const verified = Boolean(auth.currentUser?.emailVerified);
    setEmailVerified(verified);
    return verified;
  }, [requireAuth]);

  const signOutUser = useCallback(async () => {
    const auth = requireAuth();
    try {
      await signOut(auth);
    } catch (err) {
      throw new Error(mapAuthErrorMessage(err, 'signout'));
    }
    setUser(null);
    setEmailVerified(false);
  }, [requireAuth]);

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      emailVerified,
      loading,
      configured: isFirebaseConfigured,
      emulated: Boolean(services?.emulated),
      signInWithEmail,
      signUpWithEmail,
      signInWithGoogle,
      sendPasswordReset,
      resendVerification,
      refreshUser,
      signOutUser,
    }),
    [
      user,
      emailVerified,
      loading,
      services,
      signInWithEmail,
      signUpWithEmail,
      signInWithGoogle,
      sendPasswordReset,
      resendVerification,
      refreshUser,
      signOutUser,
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
