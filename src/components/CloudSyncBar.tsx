import React, {useCallback, useEffect, useState} from 'react';
import {
  CheckCircle2,
  Cloud,
  CloudOff,
  Download,
  LogIn,
  LogOut,
  RefreshCw,
  Upload,
} from 'lucide-react';
import {useFirebaseAuth} from './FirebaseContext';
import {
  acceptCloudPolicy,
  appendCloudAuditEntry,
  fetchCloudAuditLogs,
  fetchCloudDossiers,
  fetchCloudObservables,
  syncDossierToCloud,
  type CloudAuditRecord,
  type CloudDossierSummary,
} from '../services/cloudSync';
import type {IntelligenceDossier, PinnedObservable} from '../types/osint';

export const CloudSsoStatusCard: React.FC = () => {
  const {user, authReady, signingIn, cloudError, projectId, signInWithGoogle, signOutGoogle} =
    useFirebaseAuth();
  const [cloudLogs, setCloudLogs] = useState<CloudAuditRecord[]>([]);
  const [loadingLogs, setLoadingLogs] = useState(false);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const loadCloudLogs = useCallback(async () => {
    if (!user || !user.emailVerified) return;
    setLoadingLogs(true);
    setActionError(null);
    try {
      const items = await fetchCloudAuditLogs(user.uid);
      setCloudLogs(items);
    } catch {
      setActionError('Could not load cloud audit records.');
    } finally {
      setLoadingLogs(false);
    }
  }, [user]);

  useEffect(() => {
    if (user && user.emailVerified) {
      void loadCloudLogs();
    } else {
      setCloudLogs([]);
    }
  }, [user, loadCloudLogs]);

  const handleCloudAttest = async () => {
    if (!user) return;
    setActionError(null);
    setActionNotice(null);
    try {
      await acceptCloudPolicy(user.uid);
      const prevHash = cloudLogs[0]?.entryHash;
      await appendCloudAuditEntry(user.uid, {
        action: 'cloud.aup_accepted',
        targetSummary: 'AUP v1.0 attested in Cloud Firestore',
        outcome: 'success',
        prevHash,
      });
      setActionNotice('Policy acceptance synced to Cloud Firestore.');
      await loadCloudLogs();
    } catch {
      setActionError('Could not save cloud attestation.');
    }
  };

  return (
    <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            {user ? (
              <Cloud className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
            ) : (
              <CloudOff className="w-4 h-4 text-slate-400" />
            )}
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Cloud Firestore Sync &amp; Google Sign-In SSO
            </h3>
            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
              Project: {projectId}
            </span>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {user
              ? `Signed in as ${user.displayName || user.email} (${user.email}). Dossiers and compliance logs persist across sessions with strict owner-only rules.`
              : 'Optional: connect Google Sign-In to persist dossiers, pinned observables, and append-only audit logs across devices while keeping your burner session active.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {user ? (
            <>
              <button
                type="button"
                onClick={() => void handleCloudAttest()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg bg-emerald-600 text-white hover:bg-emerald-700 whitespace-nowrap shrink-0"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>Attest AUP in Cloud</span>
              </button>
              <button
                type="button"
                onClick={() => void loadCloudLogs()}
                disabled={loadingLogs}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loadingLogs ? 'animate-spin' : ''}`} />
                <span>Refresh</span>
              </button>
              <button
                type="button"
                onClick={() => void signOutGoogle()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Disconnect</span>
              </button>
            </>
          ) : (
            <button
              type="button"
              disabled={!authReady || signingIn}
              onClick={() => void signInWithGoogle()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <LogIn className="w-3.5 h-3.5" />
              <span>{signingIn ? 'Connecting…' : 'Sign in with Google'}</span>
            </button>
          )}
        </div>
      </div>

      {(cloudError || actionError) && (
        <div className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/20 px-3 py-2 text-xs text-red-700 dark:text-red-300">
          {actionError || cloudError}
        </div>
      )}

      {actionNotice && (
        <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/20 px-3 py-2 text-xs text-emerald-800 dark:text-emerald-300 flex items-center gap-1.5">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
          <span>{actionNotice}</span>
        </div>
      )}

      {user && cloudLogs.length > 0 && (
        <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-1.5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Recent Cloud Audit Trail ({cloudLogs.length})
          </div>
          <div className="max-h-36 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800 text-[11px] font-mono">
            {cloudLogs.slice(0, 8).map((log) => (
              <div key={log.id} className="py-1.5 flex flex-wrap items-center justify-between gap-2">
                <span className="text-slate-800 dark:text-slate-200 font-semibold">{log.action}</span>
                <span className="text-slate-500 dark:text-slate-400 truncate max-w-xs">
                  {log.targetSummary}
                </span>
                <span className="text-slate-400 tabular-nums">{log.entryHash.slice(0, 12)}…</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
};

interface CloudDossierSyncBarProps {
  activeDossier: IntelligenceDossier;
  onRestoreCloudDossier: (
    summary: CloudDossierSummary,
    observables: PinnedObservable[]
  ) => void;
}

export const CloudDossierSyncBar: React.FC<CloudDossierSyncBarProps> = ({
  activeDossier,
  onRestoreCloudDossier,
}) => {
  const {user, signingIn, signInWithGoogle} = useFirebaseAuth();
  const [syncing, setSyncing] = useState(false);
  const [loadingList, setLoadingList] = useState(false);
  const [cloudDossiers, setCloudDossiers] = useState<CloudDossierSummary[]>([]);
  const [showList, setShowList] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleSaveToCloud = async () => {
    if (!user || !user.emailVerified) return;
    setSyncing(true);
    setError(null);
    setNotice(null);
    try {
      const id = await syncDossierToCloud(user.uid, activeDossier);
      await appendCloudAuditEntry(user.uid, {
        action: 'cloud.dossier_synced',
        targetSummary: `${activeDossier.title} (${Math.min(activeDossier.observables.length, 50)} obs)`,
        outcome: 'success',
      });
      setNotice(`Synced "${activeDossier.title}" to Cloud Firestore (ID: ${id}).`);
    } catch {
      setError('Could not sync dossier to Cloud Firestore. Ensure your account email is verified.');
    } finally {
      setSyncing(false);
    }
  };

  const handleLoadList = async () => {
    if (!user || !user.emailVerified) return;
    setLoadingList(true);
    setError(null);
    setShowList(true);
    try {
      const list = await fetchCloudDossiers(user.uid);
      setCloudDossiers(list);
    } catch {
      setError('Could not list cloud dossiers.');
    } finally {
      setLoadingList(false);
    }
  };

  const handleRestore = async (summary: CloudDossierSummary) => {
    if (!user) return;
    setError(null);
    try {
      const obs = await fetchCloudObservables(user.uid, summary.id);
      onRestoreCloudDossier(summary, obs);
      setNotice(`Loaded "${summary.title}" (${obs.length} observables) from Cloud Firestore.`);
      setShowList(false);
    } catch {
      setError('Could not load observables for that cloud dossier.');
    }
  };

  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/50 px-3.5 py-2.5 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
          {user ? (
            <Cloud className="w-4 h-4 text-emerald-500 shrink-0" />
          ) : (
            <CloudOff className="w-4 h-4 text-slate-400 shrink-0" />
          )}
          <span>
            {user
              ? `Cloud Sync ready (${user.email})`
              : 'Optional: save dossiers across devices with Google Sign-In'}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {user ? (
            <>
              <button
                type="button"
                disabled={syncing}
                onClick={() => void handleSaveToCloud()}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-[11px] font-semibold rounded-md bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap"
              >
                <Upload className="w-3 h-3" />
                <span>{syncing ? 'Syncing…' : 'Sync Dossier'}</span>
              </button>
              <button
                type="button"
                disabled={loadingList}
                onClick={() => void handleLoadList()}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-[11px] font-semibold rounded-md border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-slate-900 whitespace-nowrap"
              >
                <Download className="w-3 h-3" />
                <span>{loadingList ? 'Loading…' : 'Load from Cloud'}</span>
              </button>
            </>
          ) : (
            <button
              type="button"
              disabled={signingIn}
              onClick={() => void signInWithGoogle()}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-[11px] font-semibold rounded-md bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap"
            >
              <LogIn className="w-3 h-3" />
              <span>{signingIn ? 'Connecting…' : 'Connect Google Sync'}</span>
            </button>
          )}
        </div>
      </div>

      {error && <div className="text-[11px] text-red-600 dark:text-red-400">{error}</div>}
      {notice && <div className="text-[11px] text-emerald-700 dark:text-emerald-400">{notice}</div>}

      {showList && user && (
        <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-1.5">
          {cloudDossiers.length === 0 ? (
            <div className="text-[11px] text-slate-500">No cloud dossiers saved yet.</div>
          ) : (
            cloudDossiers.map((d) => (
              <div
                key={d.id}
                className="flex items-center justify-between gap-2 text-[11px] py-1 px-2 rounded bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800"
              >
                <div className="min-w-0">
                  <span className="font-semibold text-slate-900 dark:text-slate-100">{d.title}</span>
                  <span className="ml-2 font-mono text-slate-500 tabular-nums">
                    {d.tlp} · {d.observableCount} obs
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => void handleRestore(d)}
                  className="px-2 py-1 font-semibold text-blue-600 dark:text-blue-400 hover:underline shrink-0"
                >
                  Open
                </button>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
};
