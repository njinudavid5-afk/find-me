import React, {useMemo, useState} from 'react';
import {Bookmark, Crosshair, Download, Search, Trash2} from 'lucide-react';
import {
  exportBatchCsv,
  exportBatchMispEvent,
  exportBatchStix21,
  extractBatchIocs,
  type ExtractedIocItem,
  type ExtractedIocKind,
} from '../utils/iocExtractor';
import type {PinnedObservable, TargetType} from '../types/osint';

interface BatchIocTriagePanelProps {
  dossierTitle: string;
  onPivot?: (target: string, type?: TargetType) => void;
  onPinObservable?: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
}

function downloadFile(content: string, filename: string, mime: string) {
  const blob = new Blob([content], {type: mime});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export const BatchIocTriagePanel: React.FC<BatchIocTriagePanelProps> = ({
  dossierTitle,
  onPivot,
  onPinObservable,
}) => {
  const [rawText, setRawText] = useState('');
  const [kindFilter, setKindFilter] = useState<'all' | ExtractedIocKind>('all');
  const [pinnedLocal, setPinnedLocal] = useState<Set<string>>(new Set());

  const {items, refangReplacements} = useMemo(() => extractBatchIocs(rawText), [rawText]);

  const visible = useMemo(
    () => (kindFilter === 'all' ? items : items.filter((i) => i.kind === kindFilter)),
    [items, kindFilter]
  );

  const kindCounts = useMemo(() => {
    const counts = new Map<ExtractedIocKind, number>();
    for (const item of items) {
      counts.set(item.kind, (counts.get(item.kind) ?? 0) + 1);
    }
    return counts;
  }, [items]);

  const handlePin = (item: ExtractedIocItem) => {
    if (!onPinObservable) return;
    onPinObservable({
      value: item.value,
      type: item.pivotType ?? 'note',
      relation: `batch_${item.kind}`,
      sourceTarget: 'Batch IOC Triage',
      sourceAttribution: item.defangedDetected ? 'Refanged & Extracted (Batch Triage)' : 'Extracted (Batch Triage)',
      reliabilityTier: 'C3',
    });
    setPinnedLocal((prev) => new Set(prev).add(item.value));
  };

  const handlePinAllVisible = () => {
    if (!onPinObservable) return;
    for (const item of visible.slice(0, 50)) {
      if (!pinnedLocal.has(item.value)) {
        handlePin(item);
      }
    }
  };

  return (
    <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
        <div className="space-y-1">
          <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Batch IOC Triage &amp; Defang Extractor
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Paste raw threat reports, email dumps, or defanged indicators (hxxps://, [.], [at]). Automatically refangs, deduplicates, classifies, and exports STIX 2.1, MISP Event JSON, or CSV.
          </p>
        </div>
        {rawText && (
          <button
            type="button"
            onClick={() => {
              setRawText('');
              setKindFilter('all');
            }}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:text-red-600"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Clear</span>
          </button>
        )}
      </div>

      <textarea
        value={rawText}
        onChange={(e) => setRawText(e.target.value)}
        rows={4}
        placeholder="Paste indicators here (e.g. hxxps://login-check[.]example-host[.]net/verify, 185[.]220[.]101[.]1, CVE-2025-12345, analyst[at]domain[.]org, SHA-256 hashes, MAC addresses)…"
        className="w-full px-3.5 py-2.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/70 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
      />

      {items.length > 0 && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="text-slate-600 dark:text-slate-300 font-mono tabular-nums">
              {items.length} unique indicators · {refangReplacements} defanged tokens restored
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {onPinObservable && (
                <button
                  type="button"
                  onClick={handlePinAllVisible}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 whitespace-nowrap"
                >
                  <Bookmark className="w-3 h-3" />
                  <span>Pin All ({Math.min(visible.length, 50)})</span>
                </button>
              )}
              <button
                type="button"
                onClick={() =>
                  downloadFile(
                    exportBatchStix21(visible, dossierTitle),
                    `findme-batch-stix21-${Date.now()}.json`,
                    'application/json'
                  )
                }
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <Download className="w-3 h-3" />
                <span>STIX 2.1</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  downloadFile(
                    exportBatchMispEvent(visible, dossierTitle),
                    `findme-batch-misp-${Date.now()}.json`,
                    'application/json'
                  )
                }
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <Download className="w-3 h-3" />
                <span>MISP JSON</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  downloadFile(
                    exportBatchCsv(visible),
                    `findme-batch-iocs-${Date.now()}.csv`,
                    'text/csv'
                  )
                }
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <Download className="w-3 h-3" />
                <span>CSV</span>
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-950/60 w-fit">
            <button
              type="button"
              onClick={() => setKindFilter('all')}
              className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                kindFilter === 'all'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              All ({items.length})
            </button>
            {Array.from(kindCounts.entries()).map(([kind, count]) => (
              <button
                key={kind}
                type="button"
                onClick={() => setKindFilter(kind)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                  kindFilter === kind
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                {kind.toUpperCase()} ({count})
              </button>
            ))}
          </div>

          <div className="overflow-x-auto border-t border-slate-200 dark:border-slate-800">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                  <th className="py-2 pr-3 font-medium">Type</th>
                  <th className="py-2 pr-3 font-medium">Observable</th>
                  <th className="py-2 pr-3 font-medium">Source</th>
                  <th className="py-2 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {visible.slice(0, 60).map((item) => (
                  <tr key={`${item.kind}:${item.value}`}>
                    <td className="py-2 pr-3 font-mono text-slate-600 dark:text-slate-400 uppercase whitespace-nowrap">
                      {item.kind}
                    </td>
                    <td className="py-2 pr-3 font-mono text-slate-900 dark:text-slate-100 break-all">
                      {item.value}
                    </td>
                    <td className="py-2 pr-3 text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {item.defangedDetected ? 'Refanged' : 'Raw'}
                    </td>
                    <td className="py-2 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        {item.pivotType && onPivot && (
                          <button
                            type="button"
                            onClick={() => onPivot(item.value, item.pivotType)}
                            className="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400 hover:underline font-medium"
                          >
                            <Crosshair className="w-3 h-3" />
                            <span>Pivot</span>
                          </button>
                        )}
                        {onPinObservable && (
                          <button
                            type="button"
                            onClick={() => handlePin(item)}
                            className="inline-flex items-center gap-1 text-slate-600 dark:text-slate-300 hover:text-blue-600 font-medium"
                          >
                            <Bookmark className="w-3 h-3" />
                            <span>{pinnedLocal.has(item.value) ? 'Pinned' : 'Pin'}</span>
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {rawText.trim() && items.length === 0 && (
        <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
          <Search className="w-3.5 h-3.5" />
          <span>No standard IPs, domains, URLs, emails, hashes, CVEs, or MAC addresses detected.</span>
        </div>
      )}
    </section>
  );
};
