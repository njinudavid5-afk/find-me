import React, {useEffect, useMemo, useRef, useState} from 'react';
import {
  Compass,
  Crosshair,
  Download,
  FileText,
  Globe,
  MapPin,
  Moon,
  Scale,
  Search,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Users,
  X,
} from 'lucide-react';
import type {WorkspaceView} from '../types/osint';

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (view: WorkspaceView) => void;
  onInvestigate: (target: string) => void;
  onDownloadReport: () => void;
  isDark: boolean;
  onToggleTheme: () => void;
}

interface PaletteAction {
  id: string;
  label: string;
  hint: string;
  icon: React.FC<{className?: string}>;
  run: () => void;
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  open,
  onClose,
  onNavigate,
  onInvestigate,
  onDownloadReport,
  isDark,
  onToggleTheme,
}) => {
  const [query, setQuery] = useState('');
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  const actions = useMemo<PaletteAction[]>(
    () => [
      {id: 'nav-profiler', label: 'Entity Dossier', hint: 'Core profiler & search', icon: Search, run: () => onNavigate('profiler')},
      {id: 'nav-openmap', label: 'OpenMap & IP Geo', hint: 'Zero-key Leaflet map & sun calculator', icon: MapPin, run: () => onNavigate('open_map')},
      {id: 'nav-team', label: 'Team Workspaces', hint: 'Shared cases & live notes', icon: Users, run: () => onNavigate('team_workspace')},
      {id: 'nav-dossiers', label: 'Intel Vault & Batch IOC Triage', hint: 'STIX 2.1, MISP, cloud sync', icon: FileText, run: () => onNavigate('dossiers')},
      {id: 'nav-threat', label: 'Threat Feeds', hint: 'IOC enrichment & advisories', icon: ShieldAlert, run: () => onNavigate('threat_intel')},
      {id: 'nav-graph', label: 'Nexus Graph', hint: 'Entity relationship explorer', icon: Share2, run: () => onNavigate('graph')},
      {id: 'nav-global', label: 'Global Intel', hint: 'Regional sector research', icon: Globe, run: () => onNavigate('global')},
      {id: 'nav-lab', label: 'OSINT Lab & Visual Geo', hint: 'Video scrubber, ROI crop, EXIF', icon: Compass, run: () => onNavigate('framework')},
      {id: 'nav-rescue', label: 'Digital Rescue & Sentinel', hint: 'Device & safety guidance', icon: Scale, run: () => onNavigate('digital_rescue')},
      {id: 'nav-trust', label: 'Trust & Compliance', hint: 'Audit chain, quotas, RBAC, SSO', icon: ShieldCheck, run: () => onNavigate('trust_center')},
      {id: 'act-report', label: 'Download Full Report', hint: 'Export printable HTML dossier', icon: Download, run: onDownloadReport},
      {id: 'act-theme', label: isDark ? 'Switch to Light Mode' : 'Switch to Dark Mode', hint: 'Toggle workspace appearance', icon: isDark ? Sun : Moon, run: onToggleTheme},
    ],
    [onNavigate, onDownloadReport, isDark, onToggleTheme]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter(
      (a) => a.label.toLowerCase().includes(q) || a.hint.toLowerCase().includes(q)
    );
  }, [actions, query]);

  if (!open) return null;

  const trimmed = query.trim();

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (filtered.length === 1) {
      filtered[0].run();
      onClose();
      return;
    }
    if (trimmed) {
      onInvestigate(trimmed);
      onClose();
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/50 backdrop-blur-xs flex items-start justify-center pt-[12vh] px-4"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div
        className="w-full max-w-xl rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <form onSubmit={handleSubmit} className="flex items-center gap-3 px-4 py-3 border-b border-slate-200 dark:border-slate-800">
          <Search className="w-4 h-4 text-slate-400 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to a tool, or enter an IP, domain, email, or handle to investigate…"
            className="flex-1 bg-transparent text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className="p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
          >
            <X className="w-4 h-4" />
          </button>
        </form>

        <div className="max-h-80 overflow-y-auto p-2 space-y-0.5">
          {trimmed && (
            <button
              type="button"
              onClick={() => {
                onInvestigate(trimmed);
                onClose();
              }}
              className="w-full flex items-center justify-between gap-3 px-3 py-2.5 rounded-lg text-left text-xs bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300 hover:bg-blue-100 dark:hover:bg-blue-950/70"
            >
              <span className="flex items-center gap-2 font-semibold truncate">
                <Crosshair className="w-4 h-4 shrink-0" />
                <span className="truncate">Investigate &ldquo;{trimmed}&rdquo;</span>
              </span>
              <span className="font-mono text-[11px] shrink-0">Enter</span>
            </button>
          )}
          {filtered.map((action) => {
            const Icon = action.icon;
            return (
              <button
                key={action.id}
                type="button"
                onClick={() => {
                  action.run();
                  onClose();
                }}
                className="w-full flex items-center justify-between gap-3 px-3 py-2.5 rounded-lg text-left text-xs hover:bg-slate-100 dark:hover:bg-slate-800/70 transition-colors"
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className="w-4 h-4 text-slate-500 dark:text-slate-400 shrink-0" />
                  <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {action.label}
                  </span>
                </span>
                <span className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  {action.hint}
                </span>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
};
