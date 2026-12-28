import React, {useMemo, useState} from 'react';
import {ArrowUpRight, CheckCircle2, Circle, Search} from 'lucide-react';
import {
  FRAMEWORK_CATEGORIES,
  interpolateToolUrl,
  OSINT_FRAMEWORK_TOOLS,
} from '../data/osintFramework';
import type {
  FrameworkCheckStatus,
  HeaderTraceResponse,
  InvestigationResult,
  MapFocusRequest,
  MyIpTelemetry,
  PinnedObservable,
  TargetType,
} from '../types/osint';
import {type LabHelperTab, LabView} from './LabView';
import type {UnifiedMapMarker} from './UnifiedGeospatialMap';

interface FrameworkMatrixViewProps {
  activeTarget: string;
  activeTargetType: TargetType;
  resolvedIp?: string;
  checks: Record<string, {status: FrameworkCheckStatus; note?: string}>;
  onUpdateCheck: (toolId: string, status: FrameworkCheckStatus, note?: string) => void;
  onPivotIp: (ip: string) => void;
  onPivotTarget?: (target: string, type?: TargetType) => void;
  isDark?: boolean;
  initialSection?: 'directory' | 'helpers';
  initialHelperTab?: LabHelperTab;
  onMyIpTelemetry?: (telemetry: MyIpTelemetry) => void;
  onInvestigationCaptured?: (result: InvestigationResult) => void;
  onHeaderTraceCaptured?: (trace: HeaderTraceResponse) => void;
  onPinObservable?: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
  pinnedValues?: Set<string>;
  onSendToOpenMap?: (markers: UnifiedMapMarker[], focus?: MapFocusRequest) => void;
  authSession?: {
    token: string;
    transportKeyBase64: string;
  } | null;
}

export const FrameworkMatrixView: React.FC<FrameworkMatrixViewProps> = ({
  activeTarget,
  activeTargetType,
  resolvedIp,
  checks,
  onUpdateCheck,
  onPivotIp,
  onPivotTarget,
  isDark = false,
  initialSection = 'directory',
  initialHelperTab = 'ipcheck',
  onMyIpTelemetry,
  onInvestigationCaptured,
  onHeaderTraceCaptured,
  onPinObservable,
  pinnedValues,
  onSendToOpenMap,
  authSession,
}) => {
  const [section, setSection] = useState<'directory' | 'helpers'>(initialSection);
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState('');

  React.useEffect(() => {
    setSection(initialSection);
  }, [initialSection, initialHelperTab]);

  const filteredTools = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return OSINT_FRAMEWORK_TOOLS.filter((tool) => {
      if (selectedCategory !== 'ALL' && tool.category !== selectedCategory) return false;
      if (q) {
        const hay = `${tool.name} ${tool.category} ${tool.description}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [selectedCategory, searchQuery]);

  const toggleChecked = (toolId: string) => {
    const current = checks[toolId]?.status ?? 'unchecked';
    const next: FrameworkCheckStatus = current === 'unchecked' ? 'investigated' : 'unchecked';
    onUpdateCheck(toolId, next, checks[toolId]?.note);
  };

  return (
    <div className="space-y-6">
      {/* Simple 2-way toggle: External Websites vs Helper Utilities */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-1 p-1 rounded-xl bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <button
            onClick={() => setSection('directory')}
            className={`px-4 py-2 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap ${
              section === 'directory'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            OSINT Framework Websites ({OSINT_FRAMEWORK_TOOLS.length})
          </button>
          <button
            onClick={() => setSection('helpers')}
            className={`px-4 py-2 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap ${
              section === 'helpers'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            Built-In Helper Tools (Dorks, Decoder, Email &amp; Photos)
          </button>
        </div>
      </div>

      {section === 'helpers' ? (
        <LabView
          activeTarget={activeTarget}
          activeTargetType={activeTargetType}
          initialTab={initialHelperTab}
          onPivotIp={onPivotIp}
          onPivotTarget={onPivotTarget}
          isDark={isDark}
          onMyIpTelemetry={onMyIpTelemetry}
          onInvestigationCaptured={onInvestigationCaptured}
          onHeaderTraceCaptured={onHeaderTraceCaptured}
          onPinObservable={onPinObservable}
          pinnedValues={pinnedValues}
          onSendToOpenMap={onSendToOpenMap}
          authSession={authSession}
        />
      ) : (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                All OSINT Framework Websites
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Pick a category or search below. Every link automatically opens with{' '}
                <span className="font-mono text-slate-800 dark:text-slate-200">
                  {activeTarget || 'your target'}
                </span>
                .
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="relative">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Find a tool (e.g. Shodan, email, phone, map)..."
                  className="w-full pl-9 pr-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                />
              </div>

              <select
                value={selectedCategory}
                onChange={(e) => setSelectedCategory(e.target.value)}
                aria-label="Choose category"
                className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
              >
                <option value="ALL">All Categories ({FRAMEWORK_CATEGORIES.length})</option>
                {FRAMEWORK_CATEGORIES.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 divide-y divide-slate-200 dark:divide-slate-800 overflow-hidden">
            {filteredTools.length === 0 ? (
              <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
                No matching tools found. Try clearing your search.
              </div>
            ) : (
              filteredTools.map((tool) => {
                const isDone = checks[tool.id]?.status === 'investigated';
                const launchHref = interpolateToolUrl(
                  tool,
                  activeTarget || 'example.com',
                  activeTargetType,
                  resolvedIp
                );
                return (
                  <div
                    key={tool.id}
                    className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4 hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                          {tool.name}
                        </span>
                        <span className="text-xs text-slate-500 dark:text-slate-400">
                          · {tool.category}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                        {tool.description}
                      </p>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        onClick={() => toggleChecked(tool.id)}
                        className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
                          isDone
                            ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                            : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                        }`}
                      >
                        {isDone ? (
                          <CheckCircle2 className="w-3.5 h-3.5" />
                        ) : (
                          <Circle className="w-3.5 h-3.5" />
                        )}
                        <span>{isDone ? 'Checked' : 'Mark Done'}</span>
                      </button>

                      <a
                        href={launchHref}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 transition-colors whitespace-nowrap"
                      >
                        <span>Open</span>
                        <ArrowUpRight className="w-3.5 h-3.5" />
                      </a>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
};
