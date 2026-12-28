import React, {useState} from 'react';
import {
  Check,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  LogIn,
  RefreshCw,
  ShieldCheck,
  UserPlus,
} from 'lucide-react';
import type {WorkspaceRole} from '../types/osint';
import {useFirebaseAuth} from './FirebaseContext';

export interface BurnerAuthSession {
  handle: string;
  token: string;
  role?: WorkspaceRole;
  transportKeyBase64: string;
  passphrase: string;
  authMethod?: 'burner' | 'google_sso';
  email?: string;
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
  result += upper[arr[0] % upper.length];
  result += lower[arr[1] % lower.length];
  result += digits[arr[2] % digits.length];
  result += specials[arr[3] % specials.length];

  for (let i = 4; i < 24; i++) {
    result += allChars[arr[i] % allChars.length];
  }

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
  const {signInWithGoogle, signingIn: googleSigningIn} = useFirebaseAuth();
  const [surface, setSurface] = useState<'auth' | 'overview'>('auth');
  const [mode, setMode] = useState<'create' | 'signin'>('create');
  const [handle, setHandle] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [demoEmail, setDemoEmail] = useState('');
  const [demoOrg, setDemoOrg] = useState('');
  const [demoSubmitted, setDemoSubmitted] = useState(false);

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
        role?: WorkspaceRole;
        transportKeyBase64?: string;
      };
      if (!res.ok || !data.token || !data.handle || !data.transportKeyBase64) {
        throw new Error(data.error || 'Could not sign in with that burner account.');
      }

      onAuthenticated({
        handle: data.handle,
        token: data.token,
        role: data.role,
        transportKeyBase64: data.transportKeyBase64,
        passphrase,
        authMethod: 'burner',
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleGoogleSso = async () => {
    setError(null);
    setLoading(true);
    try {
      const user = await signInWithGoogle();
      if (!user) {
        setLoading(false);
        return;
      }
      const idToken = await user.getIdToken();
      const res = await fetch('/api/auth/google', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({idToken}),
      });
      const data = (await res.json()) as {
        error?: string;
        handle?: string;
        token?: string;
        role?: WorkspaceRole;
        transportKeyBase64?: string;
        email?: string;
      };
      if (!res.ok || !data.token || !data.handle || !data.transportKeyBase64) {
        throw new Error(data.error || 'Google SSO backend verification failed.');
      }
      const ephemeralPass = generateStrongPassphrase();
      onAuthenticated({
        handle: data.handle,
        token: data.token,
        role: data.role,
        transportKeyBase64: data.transportKeyBase64,
        passphrase: ephemeralPass,
        authMethod: 'google_sso',
        email: data.email || user.email || undefined,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Google SSO sign-in failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleDemoBrief = (e: React.FormEvent) => {
    e.preventDefault();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(demoEmail.trim())) {
      setError('Please enter a valid work email address.');
      return;
    }
    setError(null);
    const body = `FindMe Evaluation Brief\nWork Email: ${demoEmail.trim()}\nOrganization: ${demoOrg.trim() || 'Not specified'}\nRequested Plan: Team / Enterprise Pilot\nDate: ${new Date().toISOString()}`;
    void navigator.clipboard?.writeText(body);
    setDemoSubmitted(true);
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#0B0F17] text-slate-900 dark:text-slate-100 flex flex-col">
      {/* Clean 3-Zone Top Bar */}
      <header className="h-16 px-6 max-w-6xl w-full mx-auto flex items-center justify-between gap-8 border-b border-slate-200 dark:border-slate-800/80">
        <a
          href="#top"
          onClick={(e) => {
            e.preventDefault();
            setSurface('overview');
          }}
          className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0"
        >
          FindMe
        </a>

        <nav className="hidden sm:flex items-center gap-6 text-sm font-medium text-slate-600 dark:text-slate-400">
          <button
            type="button"
            onClick={() => setSurface('overview')}
            className={`hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 ${
              surface === 'overview' ? 'text-slate-900 dark:text-slate-100 underline underline-offset-8' : ''
            }`}
          >
            Platform &amp; Pricing
          </button>
          <button
            type="button"
            onClick={() => setSurface('auth')}
            className={`hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 ${
              surface === 'auth' ? 'text-slate-900 dark:text-slate-100 underline underline-offset-8' : ''
            }`}
          >
            Launch Workspace
          </button>
        </nav>

        <button
          type="button"
          onClick={() => setSurface(surface === 'auth' ? 'overview' : 'auth')}
          className="px-4 py-2 text-xs font-semibold rounded-lg bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0"
        >
          {surface === 'auth' ? 'View Pricing' : 'Sign In'}
        </button>
      </header>

      {surface === 'auth' ? (
        <div className="flex-1 flex items-center justify-center p-5">
          <div className="w-full max-w-md space-y-5">
            <div className="text-center space-y-2">
              <div className="inline-flex items-center justify-center w-11 h-11 rounded-xl bg-blue-600/10 text-blue-600 dark:text-blue-400">
                <ShieldCheck className="w-6 h-6" />
              </div>
              <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
                Access FindMe
              </h1>
              <p className="text-sm text-slate-500 dark:text-slate-400">
                Sign in with Google SSO for cloud team workspaces, or start an isolated burner session.
              </p>
            </div>

            {terminatedNotice && (
              <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-800 dark:text-emerald-300">
                All records, notes, encrypted vaults, and active burner credentials have been permanently terminated.
              </div>
            )}

            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-6 space-y-5">
              {/* Unified 1-click Google SSO -> verified backend + Firestore session */}
              <button
                type="button"
                disabled={loading || googleSigningIn}
                onClick={() => void handleGoogleSso()}
                className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 text-sm font-semibold rounded-lg bg-slate-900 dark:bg-white text-white dark:text-slate-900 hover:bg-slate-800 dark:hover:bg-slate-100 disabled:opacity-50 transition-colors"
              >
                <LogIn className="w-4 h-4" />
                <span>{googleSigningIn ? 'Connecting Google…' : 'Continue with Google SSO'}</span>
              </button>

              <div className="flex items-center gap-3 text-[11px] text-slate-400">
                <span className="flex-1 h-px bg-slate-200 dark:bg-slate-800" />
                <span>or ephemeral burner session</span>
                <span className="flex-1 h-px bg-slate-200 dark:bg-slate-800" />
              </div>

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
                When you download your report, you can permanently wipe local burner records in one click.
              </div>
            </div>

            <p className="text-center text-[11px] leading-relaxed text-slate-500 dark:text-slate-400 px-2">
              By continuing, you agree to use FindMe strictly for lawful, authorized open-source research and defensive security. Full Acceptable Use, Privacy &amp; Retention policies are inside Trust &amp; Compliance.
            </p>
          </div>
        </div>
      ) : (
        <main className="flex-1 max-w-6xl w-full mx-auto px-6 py-12 space-y-16">
          {/* Hero */}
          <section className="max-w-3xl space-y-6">
            <h1 className="font-display text-4xl sm:text-5xl font-bold tracking-tight leading-[1.1] text-slate-900 dark:text-slate-100 [text-wrap:balance]">
              Open-source investigation, visual geolocation, and team casework in one workspace.
            </h1>
            <p className="text-base text-slate-600 dark:text-slate-400 leading-relaxed max-w-2xl">
              FindMe replaces disconnected scripts, desktop graph tools, and credit-heavy API subscriptions with zero-key open geospatial mapping, solar chronolocation, batch IOC triage, and audited team collaboration.
            </p>
            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                type="button"
                onClick={() => setSurface('auth')}
                className="px-5 py-2.5 text-sm font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 transition-colors"
              >
                Launch FindMe Workspace
              </button>
              <a
                href="#pricing"
                className="px-5 py-2.5 text-sm font-semibold rounded-lg border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              >
                Compare Commercial Plans
              </a>
            </div>
          </section>

          {/* Asymmetric Capabilities */}
          <section className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div className="md:col-span-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-2">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                01. Zero-Key Geospatial &amp; Solar Chronolocation
              </div>
              <h2 className="font-display text-xl font-bold text-slate-900 dark:text-slate-100">
                Map targets, scrub videos, and verify shadow geometry without map API keys.
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                Combines OpenStreetMap, Esri Satellite, and OpenTopoMap with binary MP4/MOV GPS inspection, ROI frame cropping, live IP geolocation, and offline NOAA sun/shadow elevation verification.
              </p>
            </div>
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-2">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                02. Batch IOC Triage
              </div>
              <h2 className="font-display text-xl font-bold text-slate-900 dark:text-slate-100">
                Refang and export STIX 2.1 or MISP.
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                Paste raw dumps containing defanged URLs, IPs, emails, hashes, and CVEs to classify, pivot, and download interoperable bundles.
              </p>
            </div>
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-2">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                03. Ephemeral or Cloud SSO
              </div>
              <h2 className="font-display text-xl font-bold text-slate-900 dark:text-slate-100">
                Burner privacy or shared team rooms.
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                Run sensitive inquiries in wipeable AES-256-GCM burner sessions, or switch to Google Sign-In SSO for real-time team cases and role-based access.
              </p>
            </div>
            <div className="md:col-span-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-2">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                04. Tamper-Evident Audit &amp; Chain of Custody
              </div>
              <h2 className="font-display text-xl font-bold text-slate-900 dark:text-slate-100">
                Accountability built into every investigation step.
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                SHA-256 hash-chained audit logs, masked network prefixes, append-only Firestore timelines, AUP v1.0 attestation, and server-side rate limits protect both investigators and enterprise teams.
              </p>
            </div>
          </section>

          {/* Planned Commercial Tiers */}
          <section id="pricing" className="space-y-6">
            <div className="space-y-1">
              <h2 className="font-display text-2xl font-bold text-slate-900 dark:text-slate-100">
                Commercial Packaging (Planned Tiers)
              </h2>
              <p className="text-sm text-slate-500 dark:text-slate-400">
                Proposed SaaS packaging designed to undercut credit-heavy desktop tools while scaling with team collaboration and dedicated SLA data feeds. Billing is not active during this preview.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              {[
                {
                  name: 'Solo Researcher',
                  audience: 'For journalists & independent analysts',
                  price: '$0 / evaluation',
                  features: [
                    'Zero-key OpenMap & Solar Chronolocation',
                    'Burner session AES-256-GCM transport',
                    'Batch IOC refanger (STIX 2.1 / MISP / CSV)',
                    'Standard public-tier API quotas',
                  ],
                },
                {
                  name: 'Team Operations',
                  audience: 'For SOC, fraud & investigative units',
                  price: 'Planned $79 / seat / mo',
                  features: [
                    'Google Sign-In SSO & Cloud Firestore sync',
                    'Shared workspaces & live case timelines',
                    'Workspace RBAC (Owner, Analyst, Viewer)',
                    'Exportable SHA-256 audit bundles',
                  ],
                },
                {
                  name: 'Enterprise Dedicated',
                  audience: 'For regulated & high-volume orgs',
                  price: 'Custom annual contract',
                  features: [
                    'Dedicated geocoding & map tile SLAs',
                    'Custom Abuse.ch & commercial feed keys',
                    'SAML/OIDC & self-hosted deployment',
                    'Legal DPA & extended retention policies',
                  ],
                },
              ].map((tier) => (
                <div
                  key={tier.name}
                  className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 flex flex-col justify-between gap-5"
                >
                  <div className="space-y-3">
                    <div>
                      <h3 className="text-base font-bold text-slate-900 dark:text-slate-100">
                        {tier.name}
                      </h3>
                      <p className="text-xs text-slate-500 dark:text-slate-400">{tier.audience}</p>
                    </div>
                    <div className="text-lg font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      {tier.price}
                    </div>
                    <ul className="space-y-2 text-xs text-slate-600 dark:text-slate-300">
                      {tier.features.map((f) => (
                        <li key={f} className="flex items-start gap-2">
                          <Check className="w-3.5 h-3.5 text-emerald-500 shrink-0 mt-0.5" />
                          <span>{f}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSurface('auth')}
                    className="w-full py-2 px-4 text-xs font-semibold rounded-lg border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
                  >
                    Open Workspace
                  </button>
                </div>
              ))}
            </div>
          </section>

          {/* Inquiry Brief Generator */}
          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 max-w-2xl space-y-4">
            <h3 className="text-base font-bold text-slate-900 dark:text-slate-100">
              Prepare Pilot Evaluation Brief
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Generate a ready-to-share pilot inquiry summary copied straight to your clipboard for investor demos or enterprise procurement discussions.
            </p>
            <form onSubmit={handleDemoBrief} className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <input
                type="email"
                required
                value={demoEmail}
                onChange={(e) => setDemoEmail(e.target.value)}
                placeholder="Work email"
                className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
              <input
                type="text"
                value={demoOrg}
                onChange={(e) => setDemoOrg(e.target.value)}
                placeholder="Organization (optional)"
                className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
              <button
                type="submit"
                className="px-4 py-2 text-xs font-semibold rounded-lg bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700 whitespace-nowrap"
              >
                Copy Brief
              </button>
            </form>
            {demoSubmitted && (
              <div className="text-xs text-emerald-700 dark:text-emerald-400">
                Evaluation brief copied to your clipboard.
              </div>
            )}
          </section>
        </main>
      )}
    </div>
  );
};
