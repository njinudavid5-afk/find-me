import React, {useMemo, useState} from 'react';
import {
  ArrowUpRight,
  Bookmark,
  Building2,
  Check,
  Cpu,
  Crosshair,
  Globe,
  Landmark,
  MapPin,
  Search,
  ShieldAlert,
  TrendingUp,
} from 'lucide-react';
import type {
  GlobalResearchResult,
  GlobalSectorId,
  PinnedObservable,
  TargetType,
} from '../types/osint';
import {decryptTransportAes256, type SealedAesPayload} from '../utils/cryptoVault';
import {OpenSourceMap, type OpenSourceMapMarker} from './OpenSourceMap';

interface GlobalIntelViewProps {
  authSession: {
    token: string;
    transportKeyBase64: string;
  } | null;
  isDark?: boolean;
  initialQuery?: string;
  onPivot: (target: string, type?: TargetType) => void;
  onPinObservable: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
  pinnedValues: Set<string>;
}

const SECTORS: Array<{
  id: 'all' | GlobalSectorId;
  label: string;
  placeholder: string;
  icon: React.ComponentType<{className?: string}>;
}> = [
  {
    id: 'all',
    label: 'All Domains',
    placeholder: 'Research any entity, nation, company, CVE, or topic across all 6 global sectors...',
    icon: Globe,
  },
  {
    id: 'organizations',
    label: 'Organizations',
    placeholder: 'Search legal entities, foundations, or registries (e.g. OpenAI, Wikimedia, Stripe)...',
    icon: Landmark,
  },
  {
    id: 'economics',
    label: 'Economics',
    placeholder: 'Search country or macroeconomic code (e.g. Kenya, Germany, USA, Japan)...',
    icon: TrendingUp,
  },
  {
    id: 'businesses',
    label: 'Businesses',
    placeholder: 'Search public corporations & SEC filings (e.g. Cloudflare, NVIDIA, Microsoft)...',
    icon: Building2,
  },
  {
    id: 'technology',
    label: 'Technology',
    placeholder: 'Search open-source repos, papers & standards (e.g. post-quantum, rust, kubernetes)...',
    icon: Cpu,
  },
  {
    id: 'cybersecurity',
    label: 'Cybersecurity',
    placeholder: 'Search CVEs, exploited flaws & threats (e.g. Fortinet, Ivanti, OpenSSL, CVE-2024)...',
    icon: ShieldAlert,
  },
  {
    id: 'geographic',
    label: 'Geographic',
    placeholder: 'Search cities, ports, infrastructure & news (e.g. Nairobi, Rotterdam, Singapore)...',
    icon: MapPin,
  },
];

const BENCHMARK_ROWS = [
  {
    capability: 'Link Explainability (Nexus)',
    legacyGap: 'Opaque graph lines with hidden confidence logic in proprietary analysts suites',
    findmeAdvantage: 'Every node edge stores source provenance, snippet, URL, confidence, and reliability grade.',
  },
  {
    capability: 'Fact vs. Assumption Separation (Verity)',
    legacyGap: 'Blends raw registry facts with scraped rumors into single risk ratings',
    findmeAdvantage: 'Enforces A1–D4 source tiers, separates Facts vs. Assumptions, and flags cross-provider contradictions.',
  },
  {
    capability: 'Temporal Reconstruction (Chronos)',
    legacyGap: 'Static point-in-time profile snapshots overwrite earlier observations',
    findmeAdvantage: 'Reconstructs RDAP/CT/Wayback/account timelines and tracks field-level drift across scans.',
  },
  {
    capability: 'Gap Synthesis & File Decryption (Oracle)',
    legacyGap: 'Requires separate commercial forensics suites to decode ciphers and inspect missing leads',
    findmeAdvantage: 'Built-in X.509/AES-GCM/OpenSSL/JWT/XOR decoder with auto-IOC extraction and gap pivots.',
  },
  {
    capability: 'Data Portability (Opencore)',
    legacyGap: 'Vendor lock-in using closed binary formats and costly export seat licenses',
    findmeAdvantage: 'One-click OASIS STIX 2.1, Normalized CSV, Portable JSON, HTML/PDF, and Markdown import/export.',
  },
  {
    capability: 'Evidence Custody (Intel Vault)',
    legacyGap: 'Weak per-case isolation and missing client-side cryptographic tamper detection',
    findmeAdvantage: 'SHA-256 observable integrity verification, append-only version history, and AES-256-GCM case passcodes.',
  },
];

export const GlobalIntelView: React.FC<GlobalIntelViewProps> = ({
  authSession,
  isDark = false,
  initialQuery = '',
  onPivot,
  onPinObservable,
  pinnedValues,
}) => {
  const [sector, setSector] = useState<'all' | GlobalSectorId>('all');
  const [query, setQuery] = useState(initialQuery || 'Cloudflare');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<GlobalResearchResult | null>(null);

  const runResearch = async (overrideSector?: 'all' | GlobalSectorId, overrideQuery?: string) => {
    if (!authSession) return;
    const cleanQuery = (overrideQuery ?? query).trim();
    if (!cleanQuery) return;
    const targetSector = overrideSector ?? sector;

    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/osint/global-research', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authSession.token}`,
        },
        body: JSON.stringify({
          query: cleanQuery,
          sector: targetSector,
        }),
      });
      const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
      if (!res.ok || !raw.sealed) {
        throw new Error(raw.error || 'Global research query failed.');
      }
      const decrypted = await decryptTransportAes256<GlobalResearchResult>(
        raw.sealed,
        authSession.transportKeyBase64
      );
      setData(decrypted);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to query global sources.');
    } finally {
      setLoading(false);
    }
  };

  const mapMarkers = useMemo<OpenSourceMapMarker[]>(() => {
    if (!data) return [];
    return data.items
      .filter((it) => typeof it.latitude === 'number' && typeof it.longitude === 'number')
      .map((it) => ({
        id: it.id,
        title: it.title,
        subtitle: `${it.source} · ${it.sector}`,
        kind: it.sector === 'geographic' ? 'exif' : 'ip',
        lat: it.latitude!,
        lng: it.longitude!,
      }));
  }, [data]);

  const activeSectorMeta = SECTORS.find((s) => s.id === sector) ?? SECTORS[0];

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Global Cross-Domain Intelligence Environment
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Query live authoritative open registries across organizations, macroeconomics, public businesses, research &amp; code, cybersecurity advisories, and geographic telemetry.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 p-1 rounded-xl bg-slate-100 dark:bg-slate-950/70 w-fit">
          {SECTORS.map((sec) => {
            const Icon = sec.icon;
            return (
              <button
                key={sec.id}
                type="button"
                onClick={() => setSector(sec.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 ${
                  sector === sec.id
                    ? 'bg-white dark:bg-slate-800 text-blue-600 dark:text-blue-400 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{sec.label}</span>
              </button>
            );
          })}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void runResearch();
          }}
          className="flex flex-col sm:flex-row gap-3"
        >
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={activeSectorMeta.placeholder}
              className="w-full pl-10 pr-4 py-2.5 text-sm rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/70 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>
          <button
            type="submit"
            disabled={loading || !query.trim()}
            className="px-5 py-2.5 text-xs font-semibold rounded-xl bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            {loading ? 'Querying Global Feeds…' : 'Run Global Research'}
          </button>
        </form>

        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
          <span>Quick presets:</span>
          {[
            {q: 'Cloudflare', sec: 'all' as const},
            {q: 'Kenya', sec: 'economics' as const},
            {q: 'Ivanti', sec: 'cybersecurity' as const},
            {q: 'post-quantum', sec: 'technology' as const},
            {q: 'Rotterdam', sec: 'geographic' as const},
          ].map((preset) => (
            <button
              key={`${preset.sec}-${preset.q}`}
              type="button"
              onClick={() => {
                setSector(preset.sec);
                setQuery(preset.q);
                void runResearch(preset.sec, preset.q);
              }}
              className="px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              {preset.q} ({preset.sec})
            </button>
          ))}
        </div>
      </section>

      {error && (
        <div className="rounded-xl border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/20 p-4 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {data && (
        <div className="space-y-6">
          {data.groundedBrief && (
            <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Source-Grounded Intelligence Brief — &ldquo;{data.query}&rdquo;
                </h3>
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                  {data.items.length} records
                </span>
              </div>
              <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed whitespace-pre-line">
                {data.groundedBrief}
              </p>
              {data.citations.length > 0 && (
                <div className="flex flex-wrap gap-2 pt-1">
                  {data.citations.map((src, i) => (
                    <a
                      key={`${src.url}-${i}`}
                      href={src.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/60 text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline"
                    >
                      <span className="truncate max-w-[220px]">{src.title}</span>
                      <ArrowUpRight className="w-3 h-3 shrink-0" />
                    </a>
                  ))}
                </div>
              )}
            </section>
          )}

          {mapMarkers.length > 0 && (
            <OpenSourceMap
              markers={mapMarkers}
              zoom={4}
              heightClass="h-64"
              isDark={isDark}
              caption={`Geographic Telemetry for "${data.query}" (${mapMarkers.length} coordinates)`}
            />
          )}

          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
            <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Cross-Domain Intelligence Records ({data.items.length})
              </h3>
              <span className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                {data.timestamp.slice(0, 19).replace('T', ' ')} UTC
              </span>
            </div>

            {data.items.length === 0 ? (
              <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
                No public records returned for this query across the selected domain(s). Try a broader organization, country, or technology keyword.
              </div>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {data.items.map((item) => {
                  const pinVal = item.pivotTarget ?? item.title;
                  const isSaved = pinnedValues.has(pinVal);
                  return (
                    <div
                      key={item.id}
                      className="p-4 flex flex-col md:flex-row md:items-start justify-between gap-4 hover:bg-slate-50/60 dark:hover:bg-slate-800/30 transition-colors"
                    >
                      <div className="min-w-0 flex-1 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <span className="font-mono font-semibold uppercase text-blue-600 dark:text-blue-400">
                            {item.sector}
                          </span>
                          <span className="text-slate-400">·</span>
                          <span className="font-semibold text-slate-800 dark:text-slate-200">
                            {item.source}
                          </span>
                          <span className="text-slate-400">·</span>
                          <span className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                            Tier {item.reliabilityTier}
                          </span>
                          {item.publishedAt && (
                            <>
                              <span className="text-slate-400">·</span>
                              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                                {item.publishedAt.slice(0, 10)}
                              </span>
                            </>
                          )}
                        </div>
                        <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                          {item.title}
                        </div>
                        {item.subtitle && (
                          <div className="text-xs font-medium text-slate-600 dark:text-slate-400">
                            {item.subtitle}
                          </div>
                        )}
                        <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                          {item.summary}
                        </p>
                        {item.metrics && Object.keys(item.metrics).length > 0 && (
                          <div className="flex flex-wrap gap-3 pt-1 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                            {Object.entries(item.metrics).map(([k, v]) => (
                              <span key={k}>
                                {k}: <strong className="text-slate-800 dark:text-slate-200">{v}</strong>
                              </span>
                            ))}
                          </div>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-2 shrink-0">
                        {item.pivotTarget && (
                          <button
                            type="button"
                            onClick={() => onPivot(item.pivotTarget!, item.pivotType)}
                            className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700"
                          >
                            <Crosshair className="w-3.5 h-3.5" />
                            <span>Hunt in Omniscope</span>
                          </button>
                        )}
                        {item.url && (
                          <a
                            href={item.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                          >
                            <span>Source</span>
                            <ArrowUpRight className="w-3.5 h-3.5" />
                          </a>
                        )}
                        <button
                          type="button"
                          onClick={() =>
                            onPinObservable({
                              value: pinVal,
                              type: item.pivotType ?? 'entity',
                              relation: `Global ${item.sector} (${item.source})`,
                              sourceTarget: data.query,
                              sourceAttribution: item.source,
                              reliabilityTier: item.reliabilityTier,
                              note: item.summary.slice(0, 180),
                            })
                          }
                          className={`inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
                            isSaved
                              ? 'border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300'
                              : 'border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                          }`}
                        >
                          {isSaved ? <Check className="w-3.5 h-3.5" /> : <Bookmark className="w-3.5 h-3.5" />}
                          <span>{isSaved ? 'Saved' : 'Save'}</span>
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      )}

      {/* Architectural Comparison Against Legacy Platforms */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            FindMe 8-Pillar Open Architecture vs. Legacy Investigative Suites
          </h3>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Designed to address structural weaknesses documented across traditional closed investigative platforms (opaque entity links, unverified data mixing, static snapshots, and proprietary data lock-in).
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-4 font-medium">Pillar &amp; Capability</th>
                <th className="py-2.5 px-4 font-medium">Legacy Platform Weakness</th>
                <th className="py-2.5 px-4 font-medium">FindMe Open Implementation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {BENCHMARK_ROWS.map((row) => (
                <tr key={row.capability}>
                  <td className="py-3 px-4 font-semibold text-slate-900 dark:text-slate-100">
                    {row.capability}
                  </td>
                  <td className="py-3 px-4 text-slate-500 dark:text-slate-400">
                    {row.legacyGap}
                  </td>
                  <td className="py-3 px-4 text-slate-800 dark:text-slate-200">
                    {row.findmeAdvantage}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
