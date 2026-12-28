import React, {useMemo, useState} from 'react';
import {
  CheckCircle2,
  Code2,
  Crosshair,
  Download,
  FileCode2,
  FileSpreadsheet,
  FolderPlus,
  History,
  KeyRound,
  Lock,
  ShieldCheck,
  Trash2,
  Unlock,
  Upload,
} from 'lucide-react';
import {CloudDossierSyncBar} from './CloudSyncBar';
import {BatchIocTriagePanel} from './BatchIocTriagePanel';
import type {
  CustomGraphLink,
  IntelligenceDossier,
  InvestigationResult,
  PinnedObservable,
  TargetType,
} from '../types/osint';
import {
  decryptVaultAes256,
  encryptVaultAes256,
  type EncryptedVaultEnvelope,
} from '../utils/cryptoVault';
import {
  computeObservableIntegrityHash,
  computeSha256HexClient,
  exportOpencoreCsv,
  exportOpencoreJson,
  exportStix21Bundle,
  parseOpencoreImport,
  type ParsedOpencoreImport,
  verifyObservableIntegrity,
} from '../utils/opencore';

interface DossiersViewProps {
  dossiers: IntelligenceDossier[];
  activeDossier: IntelligenceDossier;
  onSelectDossier: (id: string) => void;
  onCreateDossier: (title: string) => void;
  onDeleteDossier: (id: string) => void;
  onUpdateDossier: (patch: Partial<IntelligenceDossier>) => void;
  onRemoveObservable: (obsId: string) => void;
  onPivot: (target: string, type?: TargetType) => void;
  onDownloadReport: () => void;
  onDownloadHtmlReport?: () => void;
  resultsHistory?: InvestigationResult[];
  activeResult?: InvestigationResult | null;
  authHandle?: string;
  onRecordRevision?: (action: string, summary: string) => void;
  onImportOpencore?: (parsed: ParsedOpencoreImport) => void;
  onPinObservable?: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
}

interface LockedCaseBundle {
  summaryNotes: string;
  observables: PinnedObservable[];
  customLinks: CustomGraphLink[];
}

function downloadTextBlob(content: string, fileName: string, mimeType: string) {
  const blob = new Blob([content], {type: mimeType});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  a.click();
  URL.revokeObjectURL(url);
}

export const DossiersView: React.FC<DossiersViewProps> = ({
  dossiers,
  activeDossier,
  onSelectDossier,
  onCreateDossier,
  onDeleteDossier,
  onUpdateDossier,
  onRemoveObservable,
  onPivot,
  onDownloadReport,
  onDownloadHtmlReport,
  resultsHistory = [],
  activeResult,
  authHandle = 'analyst',
  onRecordRevision,
  onImportOpencore,
  onPinObservable,
}) => {
  const [newTitle, setNewTitle] = useState('');
  const [casePasscode, setCasePasscode] = useState('');
  const [unlockPasscode, setUnlockPasscode] = useState('');
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [vaultNotice, setVaultNotice] = useState<string | null>(null);
  const [integrityStatus, setIntegrityStatus] = useState<
    Record<string, 'verified' | 'unhashed' | 'modified'>
  >({});
  const [showApiSpec, setShowApiSpec] = useState(false);

  const combinedResults = useMemo(() => {
    const map = new Map<string, InvestigationResult>();
    for (const r of resultsHistory) {
      map.set(`${r.detectedType}:${r.target.toLowerCase()}`, r);
    }
    if (activeResult) {
      map.set(`${activeResult.detectedType}:${activeResult.target.toLowerCase()}`, activeResult);
    }
    return Array.from(map.values());
  }, [resultsHistory, activeResult]);

  const accessMode = activeDossier.accessControl?.accessMode ?? 'open_session';
  const isLocked = Boolean(activeDossier.accessControl?.isLocked);
  const isReadOnly = accessMode === 'read_only' || isLocked;

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    onCreateDossier(newTitle.trim());
    setNewTitle('');
  };

  const handleAccessModeChange = (mode: 'open_session' | 'read_only' | 'passcode_locked') => {
    setVaultError(null);
    setVaultNotice(null);
    if (isLocked) {
      setVaultError('Unlock this case with its case passcode before changing access controls.');
      return;
    }
    onUpdateDossier({
      accessControl: {
        accessMode: mode,
        authorizedInvestigator: activeDossier.accessControl?.authorizedInvestigator || authHandle,
        isLocked: false,
      },
    });
    onRecordRevision?.('ACCESS_POLICY_UPDATED', `Access policy set to ${mode}`);
  };

  const handleLockCase = async (e: React.FormEvent) => {
    e.preventDefault();
    setVaultError(null);
    setVaultNotice(null);
    if (casePasscode.trim().length < 6) {
      setVaultError('Case lock passcode must be at least 6 characters.');
      return;
    }
    try {
      const bundle: LockedCaseBundle = {
        summaryNotes: activeDossier.summaryNotes,
        observables: activeDossier.observables,
        customLinks: activeDossier.customLinks,
      };
      const envelope = await encryptVaultAes256(bundle, casePasscode.trim());
      const passHash = await computeSha256HexClient(casePasscode.trim());
      onUpdateDossier({
        summaryNotes: '',
        observables: [],
        customLinks: [],
        accessControl: {
          accessMode: 'passcode_locked',
          authorizedInvestigator: activeDossier.accessControl?.authorizedInvestigator || authHandle,
          isLocked: true,
          lockedPayload: envelope,
          passcodeHashPreview: passHash.slice(0, 12),
        },
      });
      onRecordRevision?.('VAULT_LOCKED', 'Investigation payload sealed with AES-256-GCM case passcode');
      setCasePasscode('');
      setVaultNotice('Investigation locked with AES-256-GCM per-case encryption.');
    } catch (err) {
      setVaultError(err instanceof Error ? err.message : 'Failed to lock investigation.');
    }
  };

  const handleUnlockCase = async (e: React.FormEvent) => {
    e.preventDefault();
    setVaultError(null);
    setVaultNotice(null);
    const lockedPayload = activeDossier.accessControl?.lockedPayload as
      | EncryptedVaultEnvelope
      | undefined;
    if (!lockedPayload) {
      setVaultError('No encrypted payload found for this case.');
      return;
    }
    try {
      const decrypted = await decryptVaultAes256<LockedCaseBundle>(
        lockedPayload,
        unlockPasscode.trim()
      );
      onUpdateDossier({
        summaryNotes: decrypted.summaryNotes,
        observables: decrypted.observables,
        customLinks: decrypted.customLinks,
        accessControl: {
          accessMode: 'passcode_locked',
          authorizedInvestigator: activeDossier.accessControl?.authorizedInvestigator || authHandle,
          isLocked: false,
          passcodeHashPreview: activeDossier.accessControl?.passcodeHashPreview,
        },
      });
      onRecordRevision?.('VAULT_UNLOCKED', 'Investigation unlocked after passcode verification');
      setUnlockPasscode('');
      setVaultNotice('Case unlocked and decrypted in memory.');
    } catch {
      setVaultError('Incorrect case passcode — AES-256-GCM authentication tag rejected.');
    }
  };

  const handleVerifyAllIntegrity = async () => {
    setVaultError(null);
    const nextStatus: Record<string, 'verified' | 'unhashed' | 'modified'> = {};
    const updatedObservables: PinnedObservable[] = [];
    let sealedCount = 0;

    for (const obs of activeDossier.observables) {
      if (!obs.sha256Integrity) {
        const hash = await computeObservableIntegrityHash(obs);
        updatedObservables.push({...obs, sha256Integrity: hash});
        nextStatus[obs.id] = 'verified';
        sealedCount += 1;
      } else {
        updatedObservables.push(obs);
        nextStatus[obs.id] = await verifyObservableIntegrity(obs);
      }
    }

    setIntegrityStatus(nextStatus);
    if (sealedCount > 0 && !isReadOnly) {
      onUpdateDossier({observables: updatedObservables});
      onRecordRevision?.(
        'INTEGRITY_SEALED',
        `Computed SHA-256 integrity hashes for ${sealedCount} observable(s)`
      );
    }

    const modifiedCount = Object.values(nextStatus).filter((s) => s === 'modified').length;
    if (modifiedCount > 0) {
      setVaultError(`${modifiedCount} observable(s) failed SHA-256 integrity check!`);
    } else {
      setVaultNotice(
        `Verified SHA-256 integrity across ${activeDossier.observables.length} vault observable(s).`
      );
    }
  };

  const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setVaultError(null);
    setVaultNotice(null);
    if (isReadOnly) {
      setVaultError('Unlock or switch off Read-Only mode before importing indicators.');
      return;
    }
    try {
      const text = await file.text();
      const parsed = parseOpencoreImport(text, file.name);
      onImportOpencore?.(parsed);
      setVaultNotice(
        `Imported ${parsed.observables.length} observable(s) from ${parsed.format} (${file.name}).`
      );
    } catch (err) {
      setVaultError(err instanceof Error ? err.message : 'Failed to parse Opencore file.');
    }
  };

  const slug = activeDossier.title.toLowerCase().replace(/[^a-z0-9]+/g, '-') || 'case';

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Left: Investigation Vaults */}
      <div className="space-y-4">
        <form
          onSubmit={handleCreate}
          className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-4 space-y-3"
        >
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Create Investigation Vault
          </h3>
          <div className="flex gap-2">
            <input
              type="text"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="New case vault title..."
              className="flex-1 px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
            />
            <button
              type="submit"
              className="inline-flex items-center gap-1 px-3 py-2 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 shrink-0"
            >
              <FolderPlus className="w-3.5 h-3.5" />
              <span>New</span>
            </button>
          </div>
        </form>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 divide-y divide-slate-200 dark:divide-slate-800 overflow-hidden">
          {dossiers.map((d) => {
            const isActive = d.id === activeDossier.id;
            const locked = Boolean(d.accessControl?.isLocked);
            return (
              <div
                key={d.id}
                onClick={() => {
                  setVaultError(null);
                  setVaultNotice(null);
                  onSelectDossier(d.id);
                }}
                className={`p-4 cursor-pointer transition-colors flex items-start justify-between gap-3 ${
                  isActive
                    ? 'bg-blue-50/70 dark:bg-blue-950/30'
                    : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                }`}
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {locked && <Lock className="w-3.5 h-3.5 text-amber-500 shrink-0" />}
                    <span className="truncate">{d.title}</span>
                  </div>
                  <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                    {d.tlp} · {locked ? 'AES-256 Locked' : `${d.observables.length} observables`}
                  </div>
                </div>
                {dossiers.length > 1 && (
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      onDeleteDossier(d.id);
                    }}
                    className="text-slate-400 hover:text-red-500 p-1 shrink-0"
                    title="Delete vault"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            );
          })}
        </div>

        {/* Opencore API Spec Reference */}
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-4 space-y-3 text-xs">
          <button
            type="button"
            onClick={() => setShowApiSpec((s) => !s)}
            className="w-full flex items-center justify-between text-left font-semibold text-slate-900 dark:text-slate-100"
          >
            <span className="inline-flex items-center gap-1.5">
              <Code2 className="w-4 h-4 text-blue-500" />
              <span>Opencore Open API &amp; Format Spec</span>
            </span>
            <span className="text-[11px] text-blue-600 dark:text-blue-400">
              {showApiSpec ? 'Hide' : 'View'}
            </span>
          </button>
          <p className="text-slate-500 dark:text-slate-400">
            Zero vendor lock-in: export or ingest standard OASIS STIX 2.1 bundles, normalized CSV indicators, and portable JSON schemas.
          </p>
          {showApiSpec && (
            <div className="space-y-1.5 pt-2 border-t border-slate-200 dark:border-slate-800 font-mono text-[11px] text-slate-700 dark:text-slate-300">
              <div>POST /api/osint/investigate</div>
              <div>POST /api/osint/global-research</div>
              <div>POST /api/osint/decode-encrypted</div>
              <div>POST /api/osint/analyze-file</div>
              <div>GET /api/osint/my-ip</div>
              <div className="text-[10px] font-sans text-slate-500 pt-1">
                All authenticated routes return AES-256-GCM transport-sealed JSON payloads keyed per burner session.
              </div>
            </div>
          )}
        </section>
      </div>

      {/* Right: Intel Vault Custody, Opencore Export/Import, Observables & History */}
      <div className="lg:col-span-2 space-y-6">
        {vaultError && (
          <div className="rounded-xl border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/20 p-3.5 text-xs text-red-700 dark:text-red-300">
            {vaultError}
          </div>
        )}
        {vaultNotice && (
          <div className="rounded-xl border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/20 p-3.5 text-xs text-emerald-800 dark:text-emerald-300 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>{vaultNotice}</span>
          </div>
        )}

        {/* Access Controls & Opencore Export Bar */}
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <CloudDossierSyncBar
            activeDossier={activeDossier}
            onRestoreCloudDossier={(summary, observables) => {
              onUpdateDossier({
                title: summary.title,
                tlp: summary.tlp,
                primaryTarget: summary.primaryTarget,
                primaryType: summary.primaryType,
                summaryNotes: summary.summaryNotes,
                observables,
                integrityDigest: summary.integrityDigest,
                updatedAt: summary.updatedAt,
              });
              onRecordRevision?.(
                'CLOUD_RESTORED',
                `Restored dossier "${summary.title}" (${observables.length} observables) from Cloud Firestore`
              );
            }}
          />
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Intel Vault &amp; Opencore Custody
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Investigation-specific access controls, cryptographic evidence hashing, and open-standard imports/exports.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <label className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer">
                <Upload className="w-3.5 h-3.5" />
                <span>Import STIX / CSV / JSON</span>
                <input
                  type="file"
                  accept=".json,.csv,.stix,.txt"
                  onChange={handleImportFile}
                  className="sr-only"
                />
              </label>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
            <div>
              <label className="block text-slate-500 dark:text-slate-400 mb-1">
                Handling (TLP)
              </label>
              <select
                value={activeDossier.tlp}
                disabled={isReadOnly}
                onChange={(e) => {
                  const tlp = e.target.value as IntelligenceDossier['tlp'];
                  onUpdateDossier({tlp});
                  onRecordRevision?.('TLP_CHANGED', `Classification set to ${tlp}`);
                }}
                className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 disabled:opacity-50"
              >
                <option value="TLP:CLEAR">TLP:CLEAR</option>
                <option value="TLP:GREEN">TLP:GREEN</option>
                <option value="TLP:AMBER">TLP:AMBER</option>
                <option value="TLP:RED">TLP:RED</option>
              </select>
            </div>

            <div>
              <label className="block text-slate-500 dark:text-slate-400 mb-1">
                Vault Access Control
              </label>
              <select
                value={accessMode}
                disabled={isLocked}
                onChange={(e) =>
                  handleAccessModeChange(
                    e.target.value as 'open_session' | 'read_only' | 'passcode_locked'
                  )
                }
                className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 disabled:opacity-50"
              >
                <option value="open_session">Open Session (Editable)</option>
                <option value="read_only">Read-Only Custody Lock</option>
                <option value="passcode_locked">Per-Case AES-256 Passcode</option>
              </select>
            </div>

            <div>
              <label className="block text-slate-500 dark:text-slate-400 mb-1">
                Authorized Investigator
              </label>
              <div className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 font-mono text-slate-800 dark:text-slate-200 truncate">
                {activeDossier.accessControl?.authorizedInvestigator || authHandle}
              </div>
            </div>
          </div>

          {isLocked ? (
            <form
              onSubmit={handleUnlockCase}
              className="p-4 rounded-lg border border-amber-200 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/20 space-y-3 text-xs"
            >
              <div className="flex items-center gap-2 font-semibold text-amber-900 dark:text-amber-200">
                <Lock className="w-4 h-4" />
                <span>
                  This investigation vault is sealed with per-case AES-256-GCM encryption.
                </span>
              </div>
              <div className="flex gap-2">
                <input
                  type="password"
                  value={unlockPasscode}
                  onChange={(e) => setUnlockPasscode(e.target.value)}
                  placeholder="Enter case passcode to decrypt..."
                  className="flex-1 px-3 py-2 rounded-lg border border-amber-300 dark:border-amber-800 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 px-4 py-2 font-semibold rounded-lg bg-amber-600 text-white hover:bg-amber-700"
                >
                  <Unlock className="w-3.5 h-3.5" />
                  <span>Unlock Vault</span>
                </button>
              </div>
            </form>
          ) : (
            accessMode === 'passcode_locked' && (
              <form
                onSubmit={handleLockCase}
                className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 flex flex-col sm:flex-row items-stretch sm:items-center gap-2 text-xs"
              >
                <div className="flex items-center gap-2 text-slate-700 dark:text-slate-300 shrink-0">
                  <KeyRound className="w-4 h-4 text-blue-500" />
                  <span>Seal this case with a dedicated passcode:</span>
                </div>
                <input
                  type="password"
                  value={casePasscode}
                  onChange={(e) => setCasePasscode(e.target.value)}
                  placeholder="Min 6 characters..."
                  className="flex-1 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
                <button
                  type="submit"
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-1.5 font-semibold rounded-lg bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700 shrink-0"
                >
                  <Lock className="w-3.5 h-3.5" />
                  <span>Lock Now</span>
                </button>
              </form>
            )
          )}

          {/* Opencore Export Matrix */}
          <div className="pt-2 flex flex-wrap items-center gap-2">
            {onDownloadHtmlReport && (
              <button
                type="button"
                onClick={onDownloadHtmlReport}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-lg bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700"
              >
                <Download className="w-3.5 h-3.5" />
                <span>HTML / PDF Report</span>
              </button>
            )}
            <button
              type="button"
              onClick={onDownloadReport}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Markdown (.MD)</span>
            </button>
            <button
              type="button"
              disabled={isLocked}
              onClick={() =>
                downloadTextBlob(
                  exportStix21Bundle(activeDossier, combinedResults),
                  `${slug}.stix.json`,
                  'application/stix+json'
                )
              }
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
            >
              <FileCode2 className="w-3.5 h-3.5 text-emerald-500" />
              <span>STIX 2.1 (.stix.json)</span>
            </button>
            <button
              type="button"
              disabled={isLocked}
              onClick={() =>
                downloadTextBlob(
                  exportOpencoreCsv(activeDossier, combinedResults),
                  `${slug}-opencore.csv`,
                  'text/csv'
                )
              }
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
            >
              <FileSpreadsheet className="w-3.5 h-3.5 text-blue-500" />
              <span>Opencore CSV</span>
            </button>
            <button
              type="button"
              disabled={isLocked}
              onClick={() =>
                downloadTextBlob(
                  exportOpencoreJson(activeDossier, combinedResults),
                  `${slug}-opencore.json`,
                  'application/json'
                )
              }
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Portable JSON</span>
            </button>
          </div>
        </section>

        {!isLocked && (
          <>
            {/* Case Title & Notes */}
            <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
              <div>
                <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1">
                  Vault Name
                </label>
                <input
                  type="text"
                  value={activeDossier.title}
                  disabled={isReadOnly}
                  onChange={(e) => onUpdateDossier({title: e.target.value})}
                  className="w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 disabled:opacity-60"
                />
              </div>

              <div>
                <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1">
                  Analyst Findings &amp; Assessment
                </label>
                <textarea
                  rows={4}
                  value={activeDossier.summaryNotes}
                  disabled={isReadOnly}
                  onChange={(e) => onUpdateDossier({summaryNotes: e.target.value})}
                  placeholder="Record verified attribution notes, next steps, and investigative conclusions..."
                  className="w-full p-3 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 disabled:opacity-60"
                />
              </div>
            </section>

            {/* Intel Vault Evidence Repository */}
            <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
              <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Vault Evidence Repository ({activeDossier.observables.length})
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Source-attributed observables sealed with canonical SHA-256 digests.
                  </p>
                </div>
                {activeDossier.observables.length > 0 && (
                  <button
                    type="button"
                    onClick={() => void handleVerifyAllIntegrity()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
                    <span>Verify Integrity</span>
                  </button>
                )}
              </div>
              {activeDossier.observables.length === 0 ? (
                <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
                  Save findings from Omniscope, Nexus, Global, or import STIX 2.1 / CSV files above.
                </div>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-slate-800">
                  {activeDossier.observables.map((obs) => {
                    const checkState = integrityStatus[obs.id];
                    return (
                      <div
                        key={obs.id}
                        className="p-4 flex flex-wrap items-center justify-between gap-3 text-xs"
                      >
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 break-all">
                              {obs.value}
                            </span>
                            <span className="font-mono text-[11px] text-blue-600 dark:text-blue-400">
                              Tier {obs.reliabilityTier ?? 'B2'}
                            </span>
                            {checkState && (
                              <span
                                className={`font-mono text-[11px] uppercase font-semibold ${
                                  checkState === 'verified'
                                    ? 'text-emerald-600 dark:text-emerald-400'
                                    : checkState === 'modified'
                                      ? 'text-red-600 dark:text-red-400'
                                      : 'text-amber-600 dark:text-amber-400'
                                }`}
                              >
                                {checkState}
                              </span>
                            )}
                          </div>
                          <div className="text-slate-500 dark:text-slate-400">
                            {obs.relation} · Source: {obs.sourceAttribution || obs.sourceTarget}
                            {obs.sha256Integrity
                              ? ` · SHA-256: ${obs.sha256Integrity.slice(0, 14)}…`
                              : ''}
                          </div>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          {obs.type !== 'entity' && obs.type !== 'note' && (
                            <button
                              onClick={() => onPivot(obs.value, obs.type as TargetType)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 text-blue-600 dark:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              <Crosshair className="w-3 h-3" />
                              <span>Inspect</span>
                            </button>
                          )}
                          {!isReadOnly && (
                            <button
                              onClick={() => onRemoveObservable(obs.id)}
                              className="text-slate-400 hover:text-red-500 p-1"
                              title="Remove observable"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          </>
        )}

        <BatchIocTriagePanel
          dossierTitle={activeDossier.title}
          onPivot={onPivot}
          onPinObservable={onPinObservable}
        />

        {/* Append-Only Version & Custody Audit History */}
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
          <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
            <History className="w-4 h-4 text-slate-500" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Vault Version &amp; Custody Audit History ({activeDossier.revisions?.length ?? 0})
            </h3>
          </div>
          {!activeDossier.revisions || activeDossier.revisions.length === 0 ? (
            <div className="p-5 text-xs text-slate-500 dark:text-slate-400">
              Revision history automatically records observable pins, imports, integrity seals, and access control updates.
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-60 overflow-y-auto text-xs">
              {activeDossier.revisions.map((rev) => (
                <div key={rev.id} className="p-3 flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      {rev.action} <span className="font-normal text-slate-500">by {rev.actor}</span>
                    </div>
                    <div className="text-slate-600 dark:text-slate-300">{rev.summary}</div>
                  </div>
                  <div className="text-right font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums shrink-0">
                    <div>{rev.timestamp.slice(0, 19).replace('T', ' ')}</div>
                    <div>#{rev.integrityHash.slice(0, 10)}</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
