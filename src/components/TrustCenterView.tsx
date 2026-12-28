import React, {useCallback, useEffect, useMemo, useState} from 'react';
import {
  Activity,
  AlertCircle,
  CheckCircle2,
  Download,
  FileCheck2,
  Lock,
  RefreshCw,
  Scale,
  Search,
  Shield,
  ShieldCheck,
  Users,
} from 'lucide-react';
import type {
  AuditLogEntry,
  UsageSummary,
  WorkspaceMemberSummary,
  WorkspaceRole,
} from '../types/osint';
import {decryptTransportAes256, type SealedAesPayload} from '../utils/cryptoVault';
import {CloudSsoStatusCard} from './CloudSyncBar';
import {firebaseConfig} from '../firebase';

type TrustTab = 'audit' | 'usage' | 'members' | 'legal' | 'security';

interface TrustCenterViewProps {
  authSession: {
    token: string;
    transportKeyBase64: string;
    handle: string;
    role?: WorkspaceRole;
  } | null;
  onRequestCloudSetup?: () => void;
}

function formatUtcShort(iso?: string): string {
  if (!iso) return '—';
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export const TrustCenterView: React.FC<TrustCenterViewProps> = ({authSession}) => {
  const [tab, setTab] = useState<TrustTab>('audit');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [auditEntries, setAuditEntries] = useState<AuditLogEntry[]>([]);
  const [chainStatus, setChainStatus] = useState<{
    valid: boolean;
    verifiedCount: number;
    brokenAtId?: string;
  } | null>(null);
  const [auditFilter, setAuditFilter] = useState('');
  const [auditOutcomeFilter, setAuditOutcomeFilter] = useState<'all' | AuditLogEntry['outcome']>('all');

  const [usage, setUsage] = useState<UsageSummary | null>(null);
  const [members, setMembers] = useState<WorkspaceMemberSummary[]>([]);
  const [membersError, setMembersError] = useState<string | null>(null);
  const [roleUpdating, setRoleUpdating] = useState<string | null>(null);

  const [policyAcceptedAt, setPolicyAcceptedAt] = useState<string | null>(null);
  const [acceptingPolicy, setAcceptingPolicy] = useState(false);

  const userRole: WorkspaceRole = authSession?.role || 'analyst';

  const loadComplianceData = useCallback(async () => {
    if (!authSession) return;
    setLoading(true);
    setError(null);
    setMembersError(null);

    try {
      const headers = {Authorization: `Bearer ${authSession.token}`};
      const [auditRes, usageRes] = await Promise.all([
        fetch('/api/compliance/audit-logs?limit=250', {headers}),
        fetch('/api/compliance/usage', {headers}),
      ]);

      if (auditRes.ok) {
        const raw = (await auditRes.json()) as {sealed?: SealedAesPayload};
        if (raw.sealed) {
          const dec = await decryptTransportAes256<{
            entries: AuditLogEntry[];
            chainStatus: {valid: boolean; verifiedCount: number; brokenAtId?: string};
          }>(raw.sealed, authSession.transportKeyBase64);
          setAuditEntries(dec.entries || []);
          setChainStatus(dec.chainStatus || null);
        }
      }

      if (usageRes.ok) {
        const raw = (await usageRes.json()) as {sealed?: SealedAesPayload};
        if (raw.sealed) {
          const dec = await decryptTransportAes256<UsageSummary>(
            raw.sealed,
            authSession.transportKeyBase64
          );
          setUsage(dec);
        }
      }

      if (userRole === 'admin') {
        const memRes = await fetch('/api/workspace/members', {headers});
        if (memRes.ok) {
          const raw = (await memRes.json()) as {sealed?: SealedAesPayload};
          if (raw.sealed) {
            const dec = await decryptTransportAes256<{members: WorkspaceMemberSummary[]}>(
              raw.sealed,
              authSession.transportKeyBase64
            );
            setMembers(dec.members || []);
            const me = (dec.members || []).find(
              (m) => m.handle.toLowerCase() === authSession.handle.toLowerCase()
            );
            if (me?.policyAcceptedAt) setPolicyAcceptedAt(me.policyAcceptedAt);
          }
        } else if (memRes.status === 403) {
          setMembersError('Admin role required to inspect the full workspace roster.');
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load compliance telemetry.');
    } finally {
      setLoading(false);
    }
  }, [authSession, userRole]);

  useEffect(() => {
    void loadComplianceData();
  }, [loadComplianceData]);

  const handleExportAuditBundle = async () => {
    if (!authSession) return;
    try {
      const res = await fetch('/api/compliance/audit-logs/export', {
        headers: {Authorization: `Bearer ${authSession.token}`},
      });
      const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
      if (!res.ok || !raw.sealed) {
        throw new Error(raw.error || 'Could not export audit bundle.');
      }
      const dec = await decryptTransportAes256<Record<string, unknown>>(
        raw.sealed,
        authSession.transportKeyBase64
      );
      const blob = new Blob([JSON.stringify(dec, null, 2)], {type: 'application/json'});
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `findme-audit-chain-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      void loadComplianceData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Audit export failed.');
    }
  };

  const handleUpdateRole = async (handle: string, role: WorkspaceRole) => {
    if (!authSession) return;
    setRoleUpdating(handle);
    setMembersError(null);
    try {
      const res = await fetch('/api/workspace/members/role', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authSession.token}`,
        },
        body: JSON.stringify({handle, role}),
      });
      const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
      if (!res.ok || !raw.sealed) {
        throw new Error(raw.error || 'Role update failed.');
      }
      await loadComplianceData();
    } catch (err) {
      setMembersError(err instanceof Error ? err.message : 'Could not update role.');
    } finally {
      setRoleUpdating(null);
    }
  };

  const handleAcceptPolicy = async () => {
    if (!authSession) return;
    setAcceptingPolicy(true);
    setError(null);
    try {
      const res = await fetch('/api/compliance/accept-policy', {
        method: 'POST',
        headers: {Authorization: `Bearer ${authSession.token}`},
      });
      const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
      if (!res.ok || !raw.sealed) {
        throw new Error(raw.error || 'Could not record policy acceptance.');
      }
      const dec = await decryptTransportAes256<{acceptedAt: string}>(
        raw.sealed,
        authSession.transportKeyBase64
      );
      setPolicyAcceptedAt(dec.acceptedAt);
      void loadComplianceData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Policy acceptance failed.');
    } finally {
      setAcceptingPolicy(false);
    }
  };

  const filteredAudit = useMemo(() => {
    const q = auditFilter.trim().toLowerCase();
    return auditEntries.filter((e) => {
      if (auditOutcomeFilter !== 'all' && e.outcome !== auditOutcomeFilter) return false;
      if (!q) return true;
      return (
        e.actor.toLowerCase().includes(q) ||
        e.action.toLowerCase().includes(q) ||
        e.targetSummary.toLowerCase().includes(q) ||
        e.entryHash.toLowerCase().includes(q)
      );
    });
  }, [auditEntries, auditFilter, auditOutcomeFilter]);

  const counters = usage?.counters;
  const quotas = usage?.quotas;

  return (
    <div className="space-y-6">
      <CloudSsoStatusCard />

      {/* Header */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <ShieldCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400" />
              <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                Trust, Compliance &amp; Workspace Administration
              </h2>
              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                Role: {userRole.toUpperCase()}
              </span>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 max-w-3xl">
              Tamper-evident SHA-256 audit log, live API usage &amp; cost-protection quotas, role-based access control (RBAC), Acceptable Use Policy attestation, and enterprise readiness checklist.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void handleExportAuditBundle()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export Audit Bundle</span>
            </button>

            <button
              type="button"
              disabled={loading}
              onClick={() => void loadComplianceData()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {/* Section Tabs */}
        <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 overflow-x-auto">
          {(
            [
              ['audit', 'Audit Chain', FileCheck2],
              ['usage', 'Usage & Quotas', Activity],
              ['members', 'Workspace RBAC', Users],
              ['legal', 'Legal & AUP', Scale],
              ['security', 'Security & Readiness', Shield],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                tab === id
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{label}</span>
            </button>
          ))}
        </div>
      </section>

      {error && (
        <div className="p-3.5 rounded-xl border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/20 text-xs text-red-700 dark:text-red-300 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* TAB 1: AUDIT LOG & HASH CHAIN */}
      {tab === 'audit' && (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="font-semibold text-sm text-slate-900 dark:text-slate-100">
                Chain-of-Custody Audit Log
              </span>
              {chainStatus && (
                <span
                  className={`inline-flex items-center gap-1 font-mono text-[11px] font-semibold ${
                    chainStatus.valid
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-red-600 dark:text-red-400'
                  }`}
                >
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>
                    {chainStatus.valid
                      ? `SHA-256 Chain Verified (${chainStatus.verifiedCount} records)`
                      : `Chain Integrity Broken at ${chainStatus.brokenAtId}`}
                  </span>
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  value={auditFilter}
                  onChange={(e) => setAuditFilter(e.target.value)}
                  placeholder="Filter actor, action, hash..."
                  className="pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 w-48 focus:outline-hidden focus:border-blue-500"
                />
              </div>

              <select
                value={auditOutcomeFilter}
                onChange={(e) => setAuditOutcomeFilter(e.target.value as 'all' | AuditLogEntry['outcome'])}
                aria-label="Filter outcome"
                className="px-2.5 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              >
                <option value="all">All outcomes</option>
                <option value="success">Success</option>
                <option value="denied">Denied</option>
                <option value="rate_limited">Rate Limited</option>
                <option value="error">Error</option>
              </select>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Timestamp (UTC)</th>
                  <th className="px-4 py-2.5 font-medium">Operator</th>
                  <th className="px-4 py-2.5 font-medium">Action</th>
                  <th className="px-4 py-2.5 font-medium">Summary</th>
                  <th className="px-4 py-2.5 font-medium">Outcome</th>
                  <th className="px-4 py-2.5 font-medium">Network</th>
                  <th className="px-4 py-2.5 font-medium">SHA-256 Digest</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredAudit.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                      No audit records match your current filter.
                    </td>
                  </tr>
                ) : (
                  filteredAudit.map((entry) => (
                    <tr key={entry.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-950/40">
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-600 dark:text-slate-300 whitespace-nowrap tabular-nums">
                        {formatUtcShort(entry.timestamp)}
                      </td>
                      <td className="px-4 py-2.5 whitespace-nowrap">
                        <span className="font-medium text-slate-900 dark:text-slate-100">
                          {entry.actor}
                        </span>
                        <span className="ml-1.5 font-mono text-[10px] text-slate-500 uppercase">
                          {entry.role}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-800 dark:text-slate-200 whitespace-nowrap">
                        {entry.action}
                      </td>
                      <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400 max-w-[220px] truncate" title={entry.targetSummary}>
                        {entry.targetSummary || '—'}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] font-semibold uppercase whitespace-nowrap">
                        <span
                          className={
                            entry.outcome === 'success'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : entry.outcome === 'denied' || entry.outcome === 'error'
                                ? 'text-red-600 dark:text-red-400'
                                : 'text-amber-600 dark:text-amber-400'
                          }
                        >
                          {entry.outcome}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-500 whitespace-nowrap tabular-nums">
                        {entry.ipPrefix}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-500 whitespace-nowrap tabular-nums" title={entry.entryHash}>
                        {entry.entryHash.slice(0, 12)}&hellip;
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* TAB 2: REAL USAGE COUNTERS & RATE-LIMIT QUOTAS */}
      {tab === 'usage' && usage && counters && quotas && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            {[
              ['Investigations', counters.investigations],
              ['Visual Geo Runs', counters.visualGeo],
              ['Video Metadata', counters.videoMetadata],
              ['IP Lookups', counters.ipLookups],
              ['File Scans', counters.fileAnalysis],
              ['Face Searches', counters.faceSearches],
              ['Rate-Limited Hits', counters.rateLimited],
              ['Active AI Quota (hr)', `${quotas.aiUsedThisHour} / ${quotas.aiPerHour}`],
            ].map(([label, val]) => (
              <div
                key={String(label)}
                className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70"
              >
                <div className="text-[11px] text-slate-500 dark:text-slate-400">{label}</div>
                <div className="mt-1 text-lg font-bold font-mono text-slate-900 dark:text-slate-100 tabular-nums">
                  {val}
                </div>
              </div>
            ))}
          </div>

          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 space-y-3 text-xs">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-2 border-b border-slate-200 dark:border-slate-800">
              Active Cost-Protection &amp; Rate-Limit Guardrails ({usage.scope} scope)
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 tabular-nums">
              <div>
                <div className="text-slate-500">Global API Limit</div>
                <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {quotas.globalPerMinute} req / min / IP
                </div>
              </div>
              <div>
                <div className="text-slate-500">Auth Brute-Force Limit</div>
                <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {quotas.authPerMinute} req / min / IP
                </div>
              </div>
              <div>
                <div className="text-slate-500">AI Analysis Burst Cap</div>
                <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {quotas.aiUsedThisMinute} / {quotas.aiPerMinute} this minute
                </div>
              </div>
              <div>
                <div className="text-slate-500">AI Analysis Hourly Cap</div>
                <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {quotas.aiUsedThisHour} / {quotas.aiPerHour} this hour
                </div>
              </div>
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Counts reflect live server-measured requests since last restart. Override defaults in production via <span className="font-mono">RATE_LIMIT_GLOBAL_PER_MIN</span>, <span className="font-mono">RATE_LIMIT_AI_PER_MIN</span>, and <span className="font-mono">RATE_LIMIT_AI_PER_HOUR</span>.
            </p>
          </section>
        </div>
      )}

      {/* TAB 3: WORKSPACE RBAC */}
      {tab === 'members' && (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Workspace Members &amp; Role-Based Access Control (RBAC)
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Admins can inspect the full audit chain, export workspace logs, and assign roles (`admin`, `analyst`, `viewer`). First registered account becomes workspace admin.
            </p>
          </div>

          {userRole !== 'admin' ? (
            <div className="p-6 text-xs text-slate-600 dark:text-slate-400 flex items-center gap-2">
              <Lock className="w-4 h-4 text-slate-400 shrink-0" />
              <span>
                You are signed in as <strong className="font-mono uppercase">{userRole}</strong>. Only workspace Admins can view or modify team role assignments.
              </span>
            </div>
          ) : membersError ? (
            <div className="p-6 text-xs text-red-600 dark:text-red-400">{membersError}</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                  <tr>
                    <th className="px-4 py-2.5 font-medium">Handle</th>
                    <th className="px-4 py-2.5 font-medium">Role</th>
                    <th className="px-4 py-2.5 font-medium">Active Sessions</th>
                    <th className="px-4 py-2.5 font-medium">AUP Accepted</th>
                    <th className="px-4 py-2.5 font-medium">Created</th>
                    <th className="px-4 py-2.5 font-medium text-right">Update Role</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {members.map((m) => (
                    <tr key={m.handle}>
                      <td className="px-4 py-2.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {m.handle}
                      </td>
                      <td className="px-4 py-2.5 font-mono uppercase text-[11px] font-semibold text-blue-700 dark:text-blue-400">
                        {m.role}
                      </td>
                      <td className="px-4 py-2.5 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {m.activeSessions}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-500 tabular-nums">
                        {m.policyAcceptedAt ? formatUtcShort(m.policyAcceptedAt) : 'Pending'}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-500 tabular-nums">
                        {formatUtcShort(m.createdAt)}
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <select
                          aria-label={`Role for ${m.handle}`}
                          value={m.role}
                          disabled={roleUpdating === m.handle}
                          onChange={(e) => void handleUpdateRole(m.handle, e.target.value as WorkspaceRole)}
                          className="px-2 py-1 text-xs rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                        >
                          <option value="admin">Admin</option>
                          <option value="analyst">Analyst</option>
                          <option value="viewer">Viewer</option>
                        </select>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* TAB 4: LEGAL, ACCEPTABLE USE, PRIVACY & RETENTION */}
      {tab === 'legal' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs leading-relaxed">
          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-2 border-b border-slate-200 dark:border-slate-800">
              Acceptable Use Policy (v1.0)
            </h3>
            <ul className="space-y-2 text-slate-600 dark:text-slate-300 list-disc pl-4">
              <li>
                <strong>Authorized Public-Source Research Only:</strong> FindMe aggregates publicly accessible records, infrastructure telemetry, media metadata, and open environmental feeds for security defense, fraud triage, incident response, journalism, and verification.
              </li>
              <li>
                <strong>Strictly Prohibited Uses:</strong> Stalking, harassment, doxxing, unauthorized access, unlawful surveillance, FCRA-regulated consumer credit/employment screening, or tracking private individuals without consent or legal authority.
              </li>
              <li>
                <strong>Attribution &amp; Human Verification:</strong> Automated findings, AI visual matches, and IP geolocation estimates must be independently corroborated before taking legal, HR, or enforcement action.
              </li>
            </ul>

            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
              {policyAcceptedAt ? (
                <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold text-emerald-700 dark:text-emerald-400">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>Attested {formatUtcShort(policyAcceptedAt)}</span>
                </span>
              ) : (
                <span className="text-slate-500">
                  Record operator acceptance into the SHA-256 audit log:
                </span>
              )}
              <button
                type="button"
                disabled={acceptingPolicy}
                onClick={() => void handleAcceptPolicy()}
                className="px-3 py-1.5 rounded-lg bg-emerald-600 text-white font-semibold hover:bg-emerald-700 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                {acceptingPolicy ? 'Recording…' : policyAcceptedAt ? 'Re-Attest AUP v1.0' : 'Accept & Log AUP v1.0'}
              </button>
            </div>
          </section>

          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-2 border-b border-slate-200 dark:border-slate-800">
              Privacy, Data Retention &amp; Commercial Terms
            </h3>
            <ul className="space-y-2 text-slate-600 dark:text-slate-300 list-disc pl-4">
              <li>
                <strong>Client-Side Media Scrubbing:</strong> Video files loaded into the Video &amp; Visual Geo workbench stay in browser memory; only user-triggered frame snapshots or optional header slices are sent to your FindMe backend.
              </li>
              <li>
                <strong>Masked Network Logs:</strong> Server audit logs store only masked `/24` IPv4 (or truncated IPv6) prefixes to preserve accountability while minimizing personal data exposure.
              </li>
              <li>
                <strong>Instant Account Termination:</strong> Operators can revoke active sessions and wipe credentials immediately via Terminate Session.
              </li>
              <li>
                <strong>Upstream Licensing Notice:</strong> Default free OSS map tiles (OpenStreetMap / Esri / OpenTopoMap) and Nominatim are ideal for evaluation; configure commercial or self-hosted endpoints (<span className="font-mono">NOMINATIM_URL</span>, <span className="font-mono">VITE_CUSTOM_TILE_URL</span>) for high-volume SLA deployments.
              </li>
            </ul>
          </section>
        </div>
      )}

      {/* TAB 5: SECURITY ARCHITECTURE & ENTERPRISE READINESS */}
      {tab === 'security' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs">
          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-2 border-b border-slate-200 dark:border-slate-800">
              Active Technical Safeguards
            </h3>
            <div className="space-y-2.5 text-slate-700 dark:text-slate-300">
              {[
                ['AES-256-GCM Transport Sealing', 'Authenticated OSINT payloads encrypted per session with 256-bit keys.'],
                ['Server-Side Secret Isolation', 'Gemini API keys and threat-feed credentials remain strictly on the server.'],
                ['Salted Scrypt Password Hashing', 'Account passphrases are hashed with per-user random salt and constant-time comparison.'],
                ['HMAC-Signed Bearer Sessions', '12-hour TTL sessions verified via timing-safe HMAC-SHA256 signatures.'],
                ['Security Headers & Origin Controls', 'nosniff, Referrer-Policy, Permissions-Policy, HSTS (prod), and explicit origin allowlist.'],
                ['Sliding-Window Rate Limits & Quotas', 'Per-IP auth/global throttling plus per-account AI cost-protection caps.'],
                ['SHA-256 Hash-Chained Audit Log', 'Tamper-evident operator action history with exportable JSON digest bundle.'],
                ['Open Standards Export', 'STIX 2.1 bundles, normalized CSV, JSON, and print-ready dossier reports.'],
              ].map(([title, desc]) => (
                <div key={title} className="flex items-start gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{title}</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">{desc}</div>
                  </div>
                </div>
              ))}
            </div>
          </section>

          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-2 border-b border-slate-200 dark:border-slate-800">
              Production Deployment Checklist
            </h3>
            <div className="space-y-2.5">
              {[
                {
                  label: 'Persistent Cloud Database & Google SSO',
                  ok: Boolean(firebaseConfig.projectId && firebaseConfig.firestoreDatabaseId),
                  detail: `Connected to Cloud Firestore (${firebaseConfig.projectId}) with Google Sign-In SSO and deployed security rules.`,
                },
                {
                  label: 'Persistent SESSION_SECRET configured',
                  ok: Boolean(usage?.commercialConfig.sessionSecretConfigured),
                  detail: 'Set SESSION_SECRET in server environment so sessions survive restarts.',
                },
                {
                  label: 'Explicit ALLOWED_ORIGINS allowlist',
                  ok: Boolean(usage?.commercialConfig.allowedOriginsConfigured),
                  detail: 'Set ALLOWED_ORIGINS for cross-origin production web domains.',
                },
                {
                  label: 'Commercial / Self-Hosted Geocoder SLA',
                  ok: Boolean(usage?.commercialConfig.customGeocoderConfigured),
                  detail: 'Optional: set NOMINATIM_URL to a paid or self-hosted geocoding instance.',
                },
                {
                  label: 'Abuse.ch Auth-Key Configured',
                  ok: Boolean(usage?.commercialConfig.abuseChKeyConfigured),
                  detail: 'Optional: enables higher-tier ThreatFox / MalwareBazaar API queries.',
                },
              ].map((item) => (
                <div key={item.label} className="flex items-start gap-2">
                  {item.ok ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
                  ) : (
                    <AlertCircle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
                  )}
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      {item.label}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">
                      {item.detail}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}
    </div>
  );
};
