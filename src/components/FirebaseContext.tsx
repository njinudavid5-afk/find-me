import React, {createContext, useCallback, useContext, useEffect, useState} from 'react';
import {
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import {auth, firebaseConfig, googleProvider} from '../firebase';
import {appendCloudAuditEntry, ensureUserCloudProfile} from '../services/cloudSync';

interface FirebaseContextValue {
  user: User | null;
  authReady: boolean;
  signingIn: boolean;
  cloudError: string | null;
  projectId: string;
  signInWithGoogle: () => Promise<User | null>;
  signOutGoogle: () => Promise<void>;
  clearCloudError: () => void;
}

const FirebaseContext = createContext<FirebaseContextValue>({
  user: null,
  authReady: false,
  signingIn: false,
  cloudError: null,
  projectId: firebaseConfig.projectId,
  signInWithGoogle: async () => null,
  signOutGoogle: async () => {},
  clearCloudError: () => {},
});

export const FirebaseProvider: React.FC<{children: React.ReactNode}> = ({children}) => {
  const [user, setUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [signingIn, setSigningIn] = useState(false);
  const [cloudError, setCloudError] = useState<string | null>(null);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (nextUser) => {
      setUser(nextUser);
      setAuthReady(true);
      if (nextUser && nextUser.emailVerified) {
        try {
          await ensureUserCloudProfile(nextUser);
        } catch (err) {
          setCloudError(
            err instanceof Error ? 'Cloud profile sync failed. Check permissions.' : 'Cloud profile sync failed.'
          );
        }
      }
    });
    return unsubscribe;
  }, []);

  const signInWithGoogle = useCallback(async (): Promise<User | null> => {
    setSigningIn(true);
    setCloudError(null);
    try {
      const cred = await signInWithPopup(auth, googleProvider);
      if (cred.user.emailVerified) {
        await ensureUserCloudProfile(cred.user);
        await appendCloudAuditEntry(cred.user.uid, {
          action: 'cloud.google_sso_signin',
          targetSummary: 'Google Sign-In SSO connected',
          outcome: 'success',
        });
      }
      return cred.user;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Google sign-in cancelled or blocked.';
      setCloudError(msg);
      return null;
    } finally {
      setSigningIn(false);
    }
  }, []);

  const signOutGoogle = useCallback(async (): Promise<void> => {
    setCloudError(null);
    try {
      await signOut(auth);
    } catch (err) {
      setCloudError(err instanceof Error ? err.message : 'Could not sign out.');
    }
  }, []);

  const clearCloudError = useCallback(() => setCloudError(null), []);

  return (
    <FirebaseContext.Provider
      value={{
        user,
        authReady,
        signingIn,
        cloudError,
        projectId: firebaseConfig.projectId,
        signInWithGoogle,
        signOutGoogle,
        clearCloudError,
      }}
    >
      {children}
    </FirebaseContext.Provider>
  );
};

export function useFirebaseAuth(): FirebaseContextValue {
  return useContext(FirebaseContext);
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class FirebaseErrorBoundary extends React.Component<
  {children: React.ReactNode},
  ErrorBoundaryState
> {
  constructor(props: {children: React.ReactNode}) {
    super(props);
    this.state = {hasError: false, message: ''};
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {hasError: true, message: error.message || 'Unexpected workspace error.'};
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-slate-50 dark:bg-[#0B0F17] text-slate-900 dark:text-slate-100 flex items-center justify-center p-6">
          <div className="max-w-lg w-full rounded-xl border border-red-200 dark:border-red-900/60 bg-white dark:bg-slate-900 p-6 space-y-3">
            <h2 className="text-base font-bold text-red-700 dark:text-red-300">
              Something went wrong in this session
            </h2>
            <p className="text-xs font-mono text-slate-600 dark:text-slate-400 break-words">
              {this.state.message}
            </p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="px-4 py-2 text-xs font-semibold rounded-lg bg-slate-900 dark:bg-blue-600 text-white"
            >
              Reload Workspace
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
