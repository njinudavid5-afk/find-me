import React, {useState} from 'react';
import {Eye, EyeOff, KeyRound, Lock, RefreshCw, ShieldCheck, UserPlus} from 'lucide-react';

export interface BurnerAuthSession {
  handle: string;
  token: string;
  transportKeyBase64: string;
  passphrase: string;
}

interface BurnerAuthScreenProps {
  isDark: boolean;
  terminatedNotice: boolean;
  onAuthenticated: (session: BurnerAuthSession) => void;
}

const PREFIXES = [
  'cipher', 'ghost', 'nexus', 'pulse', 'orbit', 'vector', 'zenith', 'quantum',
  'apex', 'vortex', 'helix', 'crypto', 'shadow', 'strata', 'beacon', 'prism',
  'ember', 'stellar', 'glitch', 'sigma', 'tau', 'omega', 'delta', 'titan'
];

const CODES = [
  'alpha', 'beta', 'gamma', 'lambda', 'nova', 'solaris', 'triton', 'valkyrie',
  'epoch', 'synergy', 'matrix', 'core', 'syntax', 'node', 'packet', 'proxy'
];

function generateBurnerHandle(): string {
  const p1 = PREFIXES[Math.floor(Math.random() * PREFIXES.length)];
  const p2 = CODES[Math.floor(Math.random() * CODES.length)];
  const randHex = Math.floor(Math.random() * 0xffff).toString(16).padStart(4, '0');
  const randNum = Math.floor(1000 + Math.random() * 9000);
  return `${p1}-${p2}-${randHex}-${randNum}`;
}

function generateStrongPassphrase(): string {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnpqrstuvwxyz';
  const digits = '23456789';
  const specials = '!@#$%^&*()_+-=[]{}|;:,.<>?';
  const allChars = upper + lower + digits + specials;
  
  const arr = new Uint32Array(24);
  crypto.getRandomValues(arr);
  
  let result = '';
  // Ensure diversity
  result += upper[arr[0] % upper.length];
  result += lower[arr[1] % lower.length];
  result += digits[arr[2] % digits.length];
  result += specials[arr[3] % specials.length];
  
  for (let i = 4; i < 24; i++) {
    result += allChars[arr[i] % allChars.length];
  }
  
  // Shuffle result deterministically using Fisher-Yates with crypto random
  const resArr = result.split('');
  for (let i = resArr.length - 1; i > 0; i--) {
    const j = arr[i] % (i + 1);
    [resArr[i], resArr[j]] = [resArr[j], resArr[i]];
  }
  return resArr.join('');
}

export const BurnerAuthScreen: React.FC<BurnerAuthScreenProps> = ({
  terminatedNotice,
  onAuthenticated,
}) => {
  const [mode, setMode] = useState<'create' | 'signin'>('create');
  const [handle, setHandle] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanHandle = handle.trim();
    if (!cleanHandle || !passphrase) {
      setError('Please enter both a burner name and a passphrase.');
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const endpoint =
        mode === 'create' ? '/api/auth/burner/register' : '/api/auth/burner/login';
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({handle: cleanHandle, passphrase}),
      });
      const data = (await res.json()) as {
        error?: string;
        handle?: string;
        token?: string;
        transportKeyBase64?: string;
      };
      if (!res.ok || !data.token || !data.handle || !data.transportKeyBase64) {
        throw new Error(data.error || 'Could not sign in with that burner account.');
      }

      onAuthenticated({
        handle: data.handle,
        token: data.token,
        transportKeyBase64: data.transportKeyBase64,
        passphrase,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#0B0F17] text-slate-900 dark:text-slate-100 flex items-center justify-center p-5">
      <div className="w-full max-w-md space-y-5">
        <div className="text-center space-y-2">
          <div className="inline-flex items-center justify-center w-11 h-11 rounded-xl bg-blue-600/10 text-blue-600 dark:text-blue-400">
            <ShieldCheck className="w-6 h-6" />
          </div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            FindMe
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Sign in with a temporary burner account to keep your session private.
          </p>
        </div>

        {terminatedNotice && (
          <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-800 dark:text-emerald-300">
            All records, notes, encrypted vaults, and active burner credentials have been permanently terminated.
          </div>
        )}

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-6 space-y-5 shadow-xs">
          <div className="grid grid-cols-2 gap-1 p-1 rounded-xl bg-slate-100 dark:bg-slate-950/70">
            <button
              type="button"
              onClick={() => {
                setMode('create');
                setError(null);
              }}
              className={`inline-flex items-center justify-center gap-1.5 py-2 text-xs font-semibold rounded-lg transition-colors ${
                mode === 'create'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <UserPlus className="w-3.5 h-3.5" />
              <span>Create Burner</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('signin');
                setError(null);
              }}
              className={`inline-flex items-center justify-center gap-1.5 py-2 text-xs font-semibold rounded-lg transition-colors ${
                mode === 'signin'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span>Sign In</span>
            </button>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Burner Name
                </label>
                {mode === 'create' && (
                  <button
                    type="button"
                    onClick={() => setHandle(generateBurnerHandle())}
                    className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
                  >
                    <RefreshCw className="w-3 h-3" />
                    <span>Pick Random</span>
                  </button>
                )}
              </div>
              <input
                type="text"
                value={handle}
                onChange={(e) => setHandle(e.target.value)}
                placeholder="e.g. quiet-owl-412"
                autoComplete="off"
                className="w-full px-3.5 py-2.5 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/70 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Secret Passphrase
                </label>
                {mode === 'create' && (
                  <button
                    type="button"
                    onClick={() => {
                      setPassphrase(generateStrongPassphrase());
                      setShowPass(true);
                    }}
                    className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
                  >
                    <Lock className="w-3 h-3" />
                    <span>Generate Key</span>
                  </button>
                )}
              </div>
              <div className="relative">
                <input
                  type={showPass ? 'text' : 'password'}
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="At least 6 characters"
                  autoComplete="off"
                  className="w-full pl-3.5 pr-10 py-2.5 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/70 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                />
                <button
                  type="button"
                  onClick={() => setShowPass((v) => !v)}
                  aria-label={showPass ? 'Hide passphrase' : 'Show passphrase'}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                >
                  {showPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {error && (
              <div className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 px-3.5 py-2.5 text-xs text-red-700 dark:text-red-300">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 text-sm font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50 transition-colors"
            >
              {loading
                ? 'Signing in…'
                : mode === 'create'
                  ? 'Start Burner Session'
                  : 'Sign In & Unlock'}
            </button>
          </form>

          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
            When you download your report, you can permanently wipe all records in one click.
          </div>
        </div>
      </div>
    </div>
  );
};
