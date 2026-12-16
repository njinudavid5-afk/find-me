import React, {useCallback, useEffect, useState} from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Bookmark,
  Check,
  Crosshair,
  Database,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type {
  InvestigationResult,
  LiveThreatPulseItem,
  PinnedObservable,
  TargetType,
  ThreatFeedStatus,
  ThreatIntelFeedReport,
} from '../types/osint';
import {decryptTransportAes256, type SealedAesPayload} from '../utils/cryptoVault';
import type {BurnerAuthSession} from './BurnerAuthScreen';

interface ThreatIntelViewProps {
  authSession: BurnerAuthSession;
  activeResult: InvestigationResult | null;
  onPivot: (target: string, type?: TargetType) => void;
  onPinObservable: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
  pinnedValues: Set<string>;
}

const FEED_FILTERS = [
  {id: 'all', label: 'All Feeds'},
  {id: 'feodo', label: 'Feodo C2'},
  {id: 'threatfox', label: 'ThreatFox'},
  {id: 'urlhaus', label: 'URLhaus'},
  {id: 'malwarebazaar', label: 'MalwareBazaar'},
  {id: 'cisa', label: 'CISA KEV'},
];

const SEVERITY_BADGE: Record<'critical' | 'high' | 'medium' | 'low', string> = {
  critical: 'text-red-600 dark:text-red-400 border-red-500/30 bg-red-500/10',
  high: 'text-orange-600 dark:text-orange-400 border-orange-500/30 bg-orange-500/10',
  medium: 'text-amber-600 dark:text-amber-400 border-amber-500/30 bg-amber-500/10',
  low: 'text-slate-600 dark:text-slate-300 border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800',
};

export const ThreatIntelView: React.FC<ThreatIntelViewProps> = ({
  authSession,
  activeResult,
  onPivot,
  onPinObservable,
  pinnedValues,
}) => {
  const [pulses, setPulses] = useState<LiveThreatPulseItem[]>([]);
  const [feeds, setFeeds] = useState<ThreatFeedStatus[]>([]);
  const [updatedAt, setUpdatedAt] = useState<string>('');
  const [loadingFeed, setLoadingFeed] = useState(false);
  const [feedError, setFeedError] = useState<string | null>(null);

  const [filterQuery, setFilterQuery] = useState('');
  const [selectedFeed, setSelectedFeed] = useState('all');

  const [iocInput, setIocInput] = useState('');
  const [correlating, setCorrelating] = useState(false);
  const [correlateError, setCorrelateError] = useState<string | null>(null);
  const [correlationReport, setCorrelationReport] = useState<ThreatIntelFeedReport | null>(
    () => activeResult?.threatIntel ?? null
  );

  useEffect(() => {
    if (activeResult?.threatIntel) {
      setCorrelationReport(activeResult.threatIntel);
    }
  }, [activeResult]);

  const loadFeedCatalog = useCallback(async () => {
    setLoadingFeed(true);
    setFeedError(null);
    try {
      const qs = new URLSearchParams({
        query: filterQuery.trim(),
        feed: selectedFeed,
        limit: '60',
      });
      const res = await fetch(`/api/osint/threat-intel?${qs.toString()}`, {
        headers: {
          Authorization: `Bearer ${authSession.token}`,
        },
      });
      const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
      if (!res.ok || !raw.sealed) {
        throw new Error(raw.error || 'Failed to load live threat feeds.');
      }
      const data = await decryptTransportAes256<{
        pulses: LiveThreatPulseItem[];
        feeds: ThreatFeedStatus[];
        updatedAt: string;
      }>(raw.sealed, authSession.transportKeyBase64);
      setPulses(data.pulses);
      setFeeds(data.feeds);
      setUpdatedAt(data.updatedAt);
    } catch (err) {
      setFeedError(err instanceof Error ? err.message : 'Unable to reach threat feeds.');
    } finally {
      setLoadingFeed(false);
    }
  }, [authSession.token, authSession.transportKeyBase64, filterQuery, selectedFeed]);

  useEffect(() => {
    void loadFeedCatalog();
  }, [loadFeedCatalog]);

  const handleCorrelateIocs = async (e: React.FormEvent) => {
    e.preventDefault();
    const text = iocInput.trim();
    if (!text) return;
    setCorrelating(true);
    setCorrelateError(null);
    try {
      const res = await fetch('/api/osint/threat-intel', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authSession.token}`,
        },
        body: JSON.stringify({text}),
      });
      const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
      if (!res.ok || !raw.sealed) {
        throw new Error(raw.error || 'IOC correlation failed.');
      }
      const report = await decryptTransportAes256<ThreatIntelFeedReport>(
        raw.sealed,
        authSession.transportKeyBase64
      );
      setCorrelationReport(report);
    } catch (err) {
      setCorrelateError(err instanceof Error ? err.message : 'IOC correlation failed.');
    } finally {
      setCorrelating(false);
    }
  };

  const handleCorrelateActiveTarget = async () => {
    if (!activeResult) return;
    const iocs: string[] = [];
    if (activeResult.detectedType === 'ip' || activeResult.detectedType === 'domain' || activeResult.detectedType === 'url' || activeResult.detectedType === 'hash') {
      iocs.push(activeResult.target);
    }
    if (activeResult.geoIp?.ip) iocs.push(activeResult.geoIp.ip);
    for (const mx of activeResult.emailIntel?.mxIps ?? []) iocs.push(mx.ip);
    for (const site of activeResult.discoveredSites ?? []) {
      iocs.push(site.domain, site.ip);
    }
    for (const cve of activeResult.ipOsint?.vulns ?? []) iocs.push(cve);
    const unique = Array.from(new Set(iocs)).slice(0, 30);
    if (unique.length === 0) return;

    setIocInput(unique.join(', '));
    setCorrelating(true);
    setCorrelateError(null);
    try {
      const res = await fetch('/api/osint/threat-intel', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authSession.token}`,
        },
        body: JSON.stringify({indicators: unique}),
      });
      const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
      if (!res.ok || !raw.sealed) {
        throw new Error(raw.error || 'Correlation failed.');
      }
      const report = await decryptTransportAes256<ThreatIntelFeedReport>(
        raw.sealed,
        authSession.transportKeyBase64
      );
      setCorrelationReport(report);
    } catch (err) {
      setCorrelateError(err instanceof Error ? err.message : 'Correlation failed.');
    } finally {
      setCorrelating(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* IOC Multi-Feed Correlator */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-start gap-2.5">
            <ShieldAlert className="w-5 h-5 text-red-500 shrink-0 mt-0.5" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Live Threat Intelligence &amp; Malware Repository Correlator
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Correlate public IPs, domains, malicious URLs, MD5/SHA-256 hashes, and CVEs in real time against Abuse.ch (Feodo Tracker, ThreatFox, URLhaus, MalwareBazaar), CISA KEV, Spamhaus DROP, Blocklist.de, and Tor Exit Nodes.
              </p>
            </div>
          </div>
          {activeResult && (
            <button
              type="button"
              onClick={handleCorrelateActiveTarget}
              disabled={correlating}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Crosshair className="w-3.5 h-3.5 text-blue-500" />
              <span>Pull IOCs from Active Target ({activeResult.target})</span>
            </button>
          )}
        </div>

        <form onSubmit={handleCorrelateIocs} className="flex flex-col sm:flex-row gap-2.5">
          <input
            type="text"
            value={iocInput}
            onChange={(e) => setIocInput(e.target.value)}
            placeholder="Paste IPs, domains, URLs, SHA-256/MD5 hashes, or CVE IDs (comma or space separated)..."
            className="flex-1 px-3.5 py-2.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/70 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
          />
          <button
            type="submit"
            disabled={correlating || !iocInput.trim()}
            className="px-5 py-2.5 text-xs font-semibold rounded-lg bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            {correlating ? 'Correlating…' : 'Correlate IOCs'}
          </button>
        </form>

        {correlateError && (
          <div className="p-3 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300">
            {correlateError}
          </div>
        )}

        {correlationReport && (
          <div className="space-y-3 pt-1">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2">
                {correlationReport.matches.length > 0 ? (
                  <AlertTriangle className="w-4 h-4 text-red-500" />
                ) : (
                  <ShieldCheck className="w-4 h-4 text-emerald-500" />
                )}
                <span className="font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                  {correlationReport.matches.length > 0
                    ? `${correlationReport.matches.length} Live Malware / Threat Match(es)`
                    : `Clean Sweep across ${correlationReport.correlatedIocs.length} Observable(s)`}
                </span>
                <span className="text-slate-400">·</span>
                <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                  {correlationReport.feedsChecked.filter((f) => f.status !== 'unavailable').length}/
                  {correlationReport.feedsChecked.length} Repositories Online
                </span>
              </div>
              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                Checked {new Date(correlationReport.generatedAt).toLocaleTimeString()}
              </span>
            </div>

            {correlationReport.matches.length > 0 && (
              <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-red-200 dark:border-red-900/50 bg-red-50/30 dark:bg-red-950/10">
                {correlationReport.matches.map((m, idx) => (
                  <div key={`${m.feedSource}-${m.ioc}-${idx}`} className="p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`px-2 py-0.5 rounded border font-mono text-[10px] font-bold uppercase ${SEVERITY_BADGE[m.severity]}`}>
                          {m.severity}
                        </span>
                        <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 break-all">
                          {m.ioc}
                        </span>
                        <span className="text-slate-400">·</span>
                        <span className="font-medium text-red-600 dark:text-red-400">
                          {m.malwareFamily || m.threatType}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-600 dark:text-slate-400 flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-slate-700 dark:text-slate-300">{m.feedSource}</span>
                        <span>·</span>
                        <span>{m.threatType}</span>
                        <span>·</span>
                        <span className="font-mono tabular-nums">Confidence {m.confidence}%</span>
                        {m.tags.length > 0 && (
                          <>
                            <span>·</span>
                            <span className="font-mono">{m.tags.slice(0, 4).join(', ')}</span>
                          </>
                        )}
                      </div>
                      {m.details && (
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">{m.details}</div>
                      )}
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {(m.iocType === 'ip' || m.iocType === 'domain' || m.iocType === 'hash') && (
                        <button
                          type="button"
                          onClick={() => onPivot(m.ioc, m.iocType === 'ip' ? 'ip' : m.iocType === 'hash' ? 'hash' : 'domain')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <Crosshair className="w-3 h-3 text-blue-500" />
                          <span>Investigate</span>
                        </button>
                      )}
                      {m.referenceUrl && (
                        <a
                          href={m.referenceUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 text-blue-600 dark:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <span>Feed Ref</span>
                          <ArrowUpRight className="w-3 h-3" />
                        </a>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

      {/* Repository Health Matrix */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-blue-500" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Connected Malware &amp; Blocklist Repositories ({feeds.length})
            </h3>
          </div>
          {updatedAt && (
            <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
              Sync: {new Date(updatedAt).toLocaleTimeString()}
            </span>
          )}
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 text-xs">
          {feeds.map((feed) => (
            <div
              key={feed.source}
              className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 space-y-1"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                  {feed.source}
                </span>
                <span
                  className={`font-mono text-[10px] font-semibold uppercase ${
                    feed.status === 'unavailable'
                      ? 'text-slate-400'
                      : 'text-emerald-600 dark:text-emerald-400'
                  }`}
                >
                  {feed.status === 'unavailable' ? 'Offline' : 'Online'}
                </span>
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">{feed.category}</div>
              <div className="pt-1 flex items-center justify-between font-mono text-[11px] text-slate-600 dark:text-slate-300 tabular-nums">
                <span>{feed.entriesIndexed.toLocaleString()} IOCs</span>
                <span>{feed.latencyMs}ms</span>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Live Malware & Exploit Pulse Stream */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Live Malware &amp; Exploited IOC Stream ({pulses.length})
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Recent botnet C2 hosts, ThreatFox malware IOCs, URLhaus distribution URLs, MalwareBazaar SHA-256 digests, and CISA KEV vulnerabilities.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void loadFeedCatalog()}
            disabled={loadingFeed}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingFeed ? 'animate-spin' : ''}`} />
            <span>Refresh Feeds</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-950/70">
            {FEED_FILTERS.map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setSelectedFeed(f.id)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  selectedFeed === f.id
                    ? 'bg-white dark:bg-slate-800 text-blue-600 dark:text-blue-400 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-64">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={filterQuery}
              onChange={(e) => setFilterQuery(e.target.value)}
              placeholder="Filter IOC, malware family, CVE..."
              className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>
        </div>

        {feedError && (
          <div className="p-3 rounded-lg border border-red-200 dark:border-red-900/60 text-xs text-red-600 dark:text-red-400">
            {feedError}
          </div>
        )}

        <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
          {loadingFeed && pulses.length === 0 ? (
            <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
              Synchronizing live malware repositories…
            </div>
          ) : pulses.length === 0 ? (
            <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
              No indicators matched your current filter.
            </div>
          ) : (
            pulses.map((item, idx) => {
              const isSaved = pinnedValues.has(item.ioc);
              const pivotType: TargetType | undefined =
                item.iocType === 'ip'
                  ? 'ip'
                  : item.iocType === 'domain'
                    ? 'domain'
                    : item.iocType === 'url'
                      ? 'url'
                      : item.iocType === 'hash'
                        ? 'hash'
                        : undefined;
              return (
                <div
                  key={`${item.feedSource}-${item.ioc}-${idx}`}
                  className="p-3 flex flex-wrap items-center justify-between gap-3 text-xs hover:bg-slate-50 dark:hover:bg-slate-950/40"
                >
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`px-1.5 py-0.5 rounded border font-mono text-[10px] font-bold uppercase ${SEVERITY_BADGE[item.severity]}`}>
                        {item.iocType}
                      </span>
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 break-all">
                        {item.ioc}
                      </span>
                      {item.malwareFamily && (
                        <>
                          <span className="text-slate-400">·</span>
                          <span className="font-medium text-red-600 dark:text-red-400">
                            {item.malwareFamily}
                          </span>
                        </>
                      )}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-2">
                      <span>{item.feedSource}</span>
                      <span>·</span>
                      <span>{item.threatType}</span>
                      {item.firstSeen && (
                        <>
                          <span>·</span>
                          <span className="font-mono tabular-nums">{item.firstSeen.slice(0, 16)}</span>
                        </>
                      )}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {pivotType && (
                      <button
                        type="button"
                        onClick={() => onPivot(item.ioc, pivotType)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <Crosshair className="w-3 h-3 text-blue-500" />
                        <span>Run Dossier</span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() =>
                        onPinObservable({
                          value: item.ioc,
                          type: pivotType ?? 'entity',
                          relation: `${item.feedSource}: ${item.malwareFamily || item.threatType}`,
                          sourceTarget: item.feedSource,
                          reliabilityTier: 'A1',
                        })
                      }
                      className={`inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded border transition-colors ${
                        isSaved
                          ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                          : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                      }`}
                    >
                      {isSaved ? <Check className="w-3 h-3" /> : <Bookmark className="w-3 h-3" />}
                      <span>{isSaved ? 'Saved' : 'Pin'}</span>
                    </button>
                    {item.referenceUrl && (
                      <a
                        href={item.referenceUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-slate-500 hover:text-blue-600 dark:hover:text-blue-400"
                        title="Open repository record"
                      >
                        <ArrowUpRight className="w-3.5 h-3.5" />
                      </a>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </section>
    </div>
  );
};
