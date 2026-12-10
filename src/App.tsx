/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, {useCallback, useEffect, useMemo, useState} from 'react';
import {
  AlertTriangle,
  Compass,
  Globe,
  Lock,
  Mail,
  Menu,
  Moon,
  Search,
  Share2,
  Sun,
  Trash2,
  UserCheck,
  X,
} from 'lucide-react';
import {BurnerAuthScreen} from './components/BurnerAuthScreen';
import {DossiersView} from './components/DossiersView';
import {EntityGraphView} from './components/EntityGraphView';
import {FrameworkMatrixView} from './components/FrameworkMatrixView';
import {ProfilerView} from './components/ProfilerView';
import {detectTargetTypeClient} from './data/osintFramework';
import type {
  CustomGraphLink,
  FrameworkCheckStatus,
  IntelligenceDossier,
  InvestigationResult,
  PinnedObservable,
  ProfilerCategory,
  TargetType,
  WorkspaceView,
} from './types/osint';
import {
  decryptTransportAes256,
  loadEncryptedBurnerVault,
  saveEncryptedBurnerVault,
  type SealedAesPayload,
  terminateAllLocalRecords,
} from './utils/cryptoVault';
import {exportDossierMarkdown} from './utils/forensics';

const STORAGE_KEY_THEME = 'findme_osint_theme_v1';

interface BurnerAuthSession {
  handle: string;
  token: string;
  transportKeyBase64: string;
  passphrase: string;
}

function createDefaultDossier(): IntelligenceDossier {
  const now = new Date().toISOString();
  return {
    id: `case-${Date.now()}`,
    title: 'My Search Notes',
    tlp: 'TLP:GREEN',
    primaryTarget: '',
    primaryType: 'domain',
    summaryNotes: '',
    createdAt: now,
    updatedAt: now,
    observables: [],
    customLinks: [],
    frameworkChecks: {},
    pivotHistory: [],
  };
}

const CORE_CATEGORIES: Array<{
  id: ProfilerCategory;
  label: string;
  icon: React.ComponentType<{className?: string}>;
}> = [
  {id: 'overview', label: 'Summary', icon: Compass},
  {id: 'username', label: 'Username Checks', icon: UserCheck},
  {id: 'domain_ip', label: 'Website & IP', icon: Globe},
  {id: 'social', label: 'Social Media', icon: Share2},
  {id: 'email', label: 'Email Search', icon: Mail},
];

const FRIENDLY_DETECTED: Record<TargetType, string> = {
  domain: 'Website',
  ip: 'IP Address',
  email: 'Email Address',
  username: 'Username',
  hash: 'File Hash',
  url: 'Web Link',
};

const SEARCH_TYPE_OPTIONS: Array<{
  id: 'auto' | TargetType;
  label: string;
  placeholder: string;
}> = [
  {
    id: 'auto',
    label: 'Auto',
    placeholder: 'Type anything: website, @username, email, IP, or hash...',
  },
  {
    id: 'username',
    label: 'Name / Username',
    placeholder: 'Enter any person name, gaming tag, or @username (e.g. mrbeast, Linus Torvalds)...',
  },
  {
    id: 'domain',
    label: 'Website',
    placeholder: 'Enter any website (e.g. cloudflare.com, wikipedia.org)...',
  },
  {
    id: 'email',
    label: 'Email',
    placeholder: 'Enter any email address (e.g. name@company.com)...',
  },
  {
    id: 'ip',
    label: 'IP Address',
    placeholder: 'Enter a public IP address (e.g. 1.1.1.1, 8.8.8.8)...',
  },
  {
    id: 'url',
    label: 'Web Link',
    placeholder: 'Paste a full web link (e.g. https://example.com/page)...',
  },
  {
    id: 'hash',
    label: 'File Hash',
    placeholder: 'Paste an MD5, SHA-1, or SHA-256 fingerprint...',
  },
];

export default function App() {
  const [isDark, setIsDark] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY_THEME);
      return saved ? saved === 'dark' : true;
    } catch {
      return true;
    }
  });

  const [authSession, setAuthSession] = useState<BurnerAuthSession | null>(null);
  const [terminatedNotice, setTerminatedNotice] = useState(false);
  const [showTerminateModal, setShowTerminateModal] = useState(false);
  const [terminateFromDownload, setTerminateFromDownload] = useState(false);
  const [terminating, setTerminating] = useState(false);

  const [activeView, setActiveView] = useState<WorkspaceView>('profiler');
  const [activeCategory, setActiveCategory] = useState<ProfilerCategory>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [targetInput, setTargetInput] = useState('');
  const [selectedType, setSelectedType] = useState<'auto' | TargetType>('auto');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<InvestigationResult | null>(null);

  const [dossiers, setDossiers] = useState<IntelligenceDossier[]>(() => [createDefaultDossier()]);
  const [activeDossierId, setActiveDossierId] = useState<string>(() => dossiers[0].id);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', isDark);
    try {
      localStorage.setItem(STORAGE_KEY_THEME, isDark ? 'dark' : 'light');
    } catch {
      // ignore
    }
  }, [isDark]);

  // Persist dossiers strictly encrypted with AES-256-GCM while burner session is active
  useEffect(() => {
    if (!authSession) return;
    saveEncryptedBurnerVault(authSession.handle, dossiers, authSession.passphrase);
  }, [dossiers, authSession]);

  const handleAuthenticated = async (session: BurnerAuthSession) => {
    setTerminatedNotice(false);
    const loaded = await loadEncryptedBurnerVault<IntelligenceDossier[]>(
      session.handle,
      session.passphrase
    );
    if (loaded.found && loaded.data && Array.isArray(loaded.data) && loaded.data.length > 0) {
      setDossiers(loaded.data);
      setActiveDossierId(loaded.data[0].id);
    } else {
      const fresh = createDefaultDossier();
      setDossiers([fresh]);
      setActiveDossierId(fresh.id);
    }
    setAuthSession(session);
  };

  const activeDossier = useMemo(
    () => dossiers.find((d) => d.id === activeDossierId) ?? dossiers[0],
    [dossiers, activeDossierId]
  );

  const autoDetectedType = useMemo(() => detectTargetTypeClient(targetInput), [targetInput]);

  const pinnedValues = useMemo(
    () => new Set(activeDossier.observables.map((o) => o.value)),
    [activeDossier.observables]
  );

  const updateActiveDossier = useCallback(
    (updater: (prev: IntelligenceDossier) => IntelligenceDossier) => {
      setDossiers((prevList) =>
        prevList.map((d) =>
          d.id === activeDossier.id
            ? {...updater(d), updatedAt: new Date().toISOString()}
            : d
        )
      );
    },
    [activeDossier.id]
  );

  const runInvestigation = useCallback(
    async (target: string, explicitType?: TargetType) => {
      if (!authSession) return;
      const clean = target.trim();
      if (!clean) return;
      setTargetInput(clean);
      if (explicitType) setSelectedType(explicitType);
      setLoading(true);
      setError(null);
      setActiveView('profiler');

      try {
        const res = await fetch('/api/osint/investigate', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authSession.token}`,
          },
          body: JSON.stringify({
            target: clean,
            ...(explicitType ? {type: explicitType} : {}),
          }),
        });
        const raw = (await res.json()) as {
          sealed?: SealedAesPayload;
          error?: string;
        };
        if (res.status === 401) {
          setAuthSession(null);
          return;
        }
        if (!res.ok || !raw.sealed) {
          throw new Error(raw.error || 'Could not look up that target.');
        }

        const data = await decryptTransportAes256<InvestigationResult>(
          raw.sealed,
          authSession.transportKeyBase64
        );
        setResult(data);
        setActiveCategory((prevCat) => {
          if (prevCat === 'overview') return prevCat;
          if (
            (data.detectedType === 'username' && (prevCat === 'username' || prevCat === 'social')) ||
            ((data.detectedType === 'domain' || data.detectedType === 'url' || data.detectedType === 'ip') &&
              prevCat === 'domain_ip') ||
            (data.detectedType === 'email' && prevCat === 'email')
          ) {
            return prevCat;
          }
          return 'overview';
        });

        updateActiveDossier((prev) => ({
          ...prev,
          primaryTarget: data.target,
          primaryType: data.detectedType,
          pivotHistory: [
            {target: data.target, type: data.detectedType, timestamp: data.timestamp},
            ...prev.pivotHistory.filter((p) => p.target !== data.target),
          ].slice(0, 25),
        }));
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to run search.');
      } finally {
        setLoading(false);
      }
    },
    [authSession, updateActiveDossier]
  );

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    runInvestigation(targetInput, selectedType === 'auto' ? undefined : selectedType);
  };

  const handlePinObservable = (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => {
    updateActiveDossier((prev) => {
      const exists = prev.observables.some((o) => o.value === obs.value);
      if (exists) {
        return {
          ...prev,
          observables: prev.observables.filter((o) => o.value !== obs.value),
        };
      }
      return {
        ...prev,
        observables: [
          {
            ...obs,
            id: `obs-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            addedAt: new Date().toISOString(),
          },
          ...prev.observables,
        ],
      };
    });
  };

  const handleAddCustomLink = (link: Omit<CustomGraphLink, 'id'>) => {
    updateActiveDossier((prev) => ({
      ...prev,
      customLinks: [...prev.customLinks, {...link, id: `lnk-${Date.now()}`}],
    }));
  };

  const handleUpdateCheck = (toolId: string, status: FrameworkCheckStatus, note?: string) => {
    updateActiveDossier((prev) => ({
      ...prev,
      frameworkChecks: {
        ...prev.frameworkChecks,
        [toolId]: {status, note},
      },
    }));
  };

  const handleDownloadReport = () => {
    const md = exportDossierMarkdown(activeDossier);
    const slug = activeDossier.title.toLowerCase().replace(/[^a-z0-9]+/g, '-') || 'report';
    const blob = new Blob([md], {type: 'text/markdown'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${slug}.md`;
    a.click();
    URL.revokeObjectURL(url);

    setTerminateFromDownload(true);
    setShowTerminateModal(true);
  };

  const handleTerminateAllRecords = async () => {
    setTerminating(true);
    if (authSession) {
      try {
        await fetch('/api/auth/burner/terminate', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${authSession.token}`,
          },
        });
      } catch {
        // Proceed with full local memory/vault wipe even if network already disconnected
      }
    }

    terminateAllLocalRecords();
    const cleanDossier = createDefaultDossier();
    setDossiers([cleanDossier]);
    setActiveDossierId(cleanDossier.id);
    setResult(null);
    setTargetInput('');
    setError(null);
    setActiveCategory('overview');
    setActiveView('profiler');
    setShowTerminateModal(false);
    setTerminating(false);
    setTerminatedNotice(true);
    setAuthSession(null);
  };

  const handleCreateDossier = (title: string) => {
    const now = new Date().toISOString();
    const created: IntelligenceDossier = {
      id: `case-${Date.now()}`,
      title,
      tlp: 'TLP:GREEN',
      primaryTarget: result?.target ?? targetInput,
      primaryType: result?.detectedType ?? autoDetectedType,
      summaryNotes: '',
      createdAt: now,
      updatedAt: now,
      observables: [],
      customLinks: [],
      frameworkChecks: {},
      pivotHistory: [],
    };
    setDossiers((prev) => [created, ...prev]);
    setActiveDossierId(created.id);
  };

  const handleDeleteDossier = (id: string) => {
    setDossiers((prev) => {
      const next = prev.filter((d) => d.id !== id);
      if (next.length === 0) {
        const fallback = createDefaultDossier();
        setActiveDossierId(fallback.id);
        return [fallback];
      }
      if (activeDossierId === id) {
        setActiveDossierId(next[0].id);
      }
      return next;
    });
  };

  if (!authSession) {
    return (
      <BurnerAuthScreen
        isDark={isDark}
        terminatedNotice={terminatedNotice}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#0B0F17] text-slate-900 dark:text-slate-100 flex flex-col">
      {/* Top Bar: 3 clean zones */}
      <header className="sticky top-0 z-30 h-14 px-4 lg:px-6 bg-white/95 dark:bg-[#0B0F17]/95 backdrop-blur border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-6">
        <div className="flex items-center gap-3 shrink-0">
          <button
            onClick={() => setMobileNavOpen((o) => !o)}
            aria-label="Toggle categories menu"
            className="lg:hidden p-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300"
          >
            {mobileNavOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
          </button>
          <a
            href="#search"
            onClick={(e) => {
              e.preventDefault();
              setActiveView('profiler');
              setActiveCategory('overview');
            }}
            className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0"
          >
            FindMe
          </a>
        </div>

        <nav className="hidden md:flex items-center gap-7 text-sm font-medium">
          {(
            [
              ['profiler', 'Search'],
              ['graph', 'Visual Map'],
              ['framework', 'OSINT Tools'],
              ['dossiers', 'Saved Notes'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              onClick={() => setActiveView(id)}
              className={`py-4 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                activeView === id
                  ? 'border-blue-600 dark:border-blue-400 text-slate-900 dark:text-slate-100'
                  : 'border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </nav>

        <div className="flex items-center gap-3 shrink-0">
          <span className="hidden lg:inline-flex items-center gap-1.5 text-xs font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
            <Lock className="w-3.5 h-3.5 text-emerald-500" />
            <span>{authSession.handle}</span>
          </span>
          <button
            onClick={handleDownloadReport}
            className="px-4 py-2 text-xs font-semibold rounded-lg bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0"
          >
            Download Report
          </button>
          <button
            onClick={() => {
              setTerminateFromDownload(false);
              setShowTerminateModal(true);
            }}
            title="Terminate session & wipe all records"
            className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:text-red-600 dark:hover:text-red-400 hover:border-red-300 dark:hover:border-red-800 transition-colors shrink-0"
            aria-label="Terminate all records"
          >
            <Trash2 className="w-4 h-4" />
          </button>
        </div>
      </header>

      {/* Main Workspace */}
      <div className="flex-1 flex max-w-[1320px] w-full mx-auto">
        {/* Clean Slim Sidebar: Core OSINT Categories */}
        <aside
          className={`${
            mobileNavOpen ? 'fixed inset-y-14 left-0 z-20 block' : 'hidden'
          } lg:block w-56 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D121C] p-4`}
        >
          <div className="px-3 mb-2 text-xs font-medium text-slate-500 dark:text-slate-400">
            Categories
          </div>
          <div className="space-y-1">
            {CORE_CATEGORIES.map((cat) => {
              const Icon = cat.icon;
              const isActive = activeView === 'profiler' && activeCategory === cat.id;
              return (
                <button
                  key={cat.id}
                  onClick={() => {
                    setActiveCategory(cat.id);
                    setActiveView('profiler');
                    setMobileNavOpen(false);
                    if (cat.id === 'username' && result?.detectedType !== 'username') {
                      setSelectedType('username');
                    } else if (cat.id === 'email' && result?.detectedType !== 'email') {
                      setSelectedType('email');
                    } else if (
                      cat.id === 'domain_ip' &&
                      result?.detectedType !== 'domain' &&
                      result?.detectedType !== 'ip'
                    ) {
                      setSelectedType('domain');
                    }
                  }}
                  className={`w-full text-left px-3 py-2.5 rounded-lg flex items-center gap-2.5 text-sm font-medium transition-colors ${
                    isActive
                      ? 'bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300'
                      : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/60'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span className="truncate">{cat.label}</span>
                </button>
              );
            })}
          </div>
        </aside>

        {/* Main Content Area */}
        <main className="flex-1 min-w-0 p-5 lg:p-8 space-y-6">
          {/* Mobile View Switcher */}
          <div className="flex md:hidden items-center gap-1 p-1 rounded-xl bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-x-auto">
            {(
              [
                ['profiler', 'Search'],
                ['graph', 'Visual Map'],
                ['framework', 'Tools'],
                ['dossiers', 'Notes'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                onClick={() => setActiveView(id)}
                className={`px-3 py-1.5 text-xs font-semibold rounded-lg whitespace-nowrap shrink-0 ${
                  activeView === id
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {/* One Big Friendly Search Box + Clear Type Chooser */}
          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
            <div className="flex items-center justify-between gap-3">
              <h1 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                1. Choose what you are searching for, then type it below
              </h1>
              <button
                onClick={() => setIsDark((d) => !d)}
                aria-label={isDark ? 'Switch to light theme' : 'Switch to dark theme'}
                className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                title={isDark ? 'Light mode' : 'Dark mode'}
              >
                {isDark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 p-1 rounded-xl bg-slate-100 dark:bg-slate-950/70 w-fit">
              {SEARCH_TYPE_OPTIONS.map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setSelectedType(opt.id)}
                  className={`px-3 py-1.5 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 ${
                    selectedType === opt.id
                      ? 'bg-white dark:bg-slate-800 text-blue-600 dark:text-blue-400 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>

            <form onSubmit={handleFormSubmit} className="flex flex-col sm:flex-row gap-3">
              <div className="relative flex-1">
                <Search className="w-5 h-5 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={targetInput}
                  onChange={(e) => setTargetInput(e.target.value)}
                  placeholder={
                    SEARCH_TYPE_OPTIONS.find((o) => o.id === selectedType)?.placeholder ??
                    'Type anything...'
                  }
                  className="w-full pl-11 pr-4 py-3 text-sm rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/70 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                />
              </div>

              <button
                type="submit"
                disabled={loading || !targetInput.trim()}
                className="px-7 py-3 text-sm font-semibold rounded-xl bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
              >
                {loading ? 'Searching…' : 'Search'}
              </button>
            </form>

            {targetInput.trim() && (
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {selectedType === 'auto'
                  ? `Auto-detected ${FRIENDLY_DETECTED[autoDetectedType].toLowerCase()}: `
                  : `Searching as ${FRIENDLY_DETECTED[selectedType].toLowerCase()}: `}
                <span className="font-mono text-slate-800 dark:text-slate-200">
                  {targetInput.trim()}
                </span>
              </div>
            )}
          </section>

          {/* Active View */}
          {activeView === 'profiler' && (
            <ProfilerView
              result={result}
              loading={loading}
              error={error}
              activeCategory={activeCategory}
              onPivot={runInvestigation}
              onPinObservable={handlePinObservable}
              pinnedValues={pinnedValues}
              onOpenToolsTab={() => setActiveView('framework')}
            />
          )}

          {activeView === 'graph' && (
            <EntityGraphView
              result={result}
              customLinks={activeDossier.customLinks}
              onAddCustomLink={handleAddCustomLink}
              onPivot={runInvestigation}
              onPinObservable={handlePinObservable}
              pinnedValues={pinnedValues}
            />
          )}

          {activeView === 'framework' && (
            <FrameworkMatrixView
              activeTarget={result?.target ?? targetInput}
              activeTargetType={result?.detectedType ?? autoDetectedType}
              checks={activeDossier.frameworkChecks}
              onUpdateCheck={handleUpdateCheck}
              onPivotIp={(ip) => runInvestigation(ip, 'ip')}
            />
          )}

          {activeView === 'dossiers' && (
            <DossiersView
              dossiers={dossiers}
              activeDossier={activeDossier}
              onSelectDossier={setActiveDossierId}
              onCreateDossier={handleCreateDossier}
              onDeleteDossier={handleDeleteDossier}
              onUpdateDossier={(patch) =>
                updateActiveDossier((prev) => ({...prev, ...patch}))
              }
              onRemoveObservable={(obsId) =>
                updateActiveDossier((prev) => ({
                  ...prev,
                  observables: prev.observables.filter((o) => o.id !== obsId),
                }))
              }
              onPivot={runInvestigation}
              onDownloadReport={handleDownloadReport}
            />
          )}
        </main>
      </div>

      {/* Permission Modal to Terminate All Records After Downloading Report */}
      {showTerminateModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/70 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4 shadow-xl">
            <div className="flex items-start gap-3">
              <div className="p-2.5 rounded-lg bg-red-500/10 text-red-600 dark:text-red-400 shrink-0">
                <AlertTriangle className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  {terminateFromDownload
                    ? 'Report Downloaded — Terminate All Records?'
                    : 'Terminate All Records & Burner Account?'}
                </h2>
                <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-300">
                  {terminateFromDownload
                    ? 'Your report has been saved to your device. Do you want to permanently delete all search history, saved notes, and your active burner account now?'
                    : 'This will permanently erase all search history, saved notes, and sign out your burner account.'}
                </p>
              </div>
            </div>

            <div className="pt-2 flex flex-col sm:flex-row sm:justify-end gap-2.5">
              <button
                type="button"
                disabled={terminating}
                onClick={() => setShowTerminateModal(false)}
                className="px-4 py-2 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                No, Keep Working
              </button>
              <button
                type="button"
                disabled={terminating}
                onClick={handleTerminateAllRecords}
                className="px-4 py-2 text-xs font-semibold rounded-lg bg-red-600 text-white hover:bg-red-700 disabled:opacity-50"
              >
                {terminating ? 'Terminating…' : 'Yes, Terminate All Records'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
