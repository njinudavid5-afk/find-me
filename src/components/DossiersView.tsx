import React, {useState} from 'react';
import {Crosshair, Download, FolderPlus, Trash2} from 'lucide-react';
import type {IntelligenceDossier, TargetType} from '../types/osint';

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
}) => {
  const [newTitle, setNewTitle] = useState('');

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    onCreateDossier(newTitle.trim());
    setNewTitle('');
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Left: Folders / Cases */}
      <div className="space-y-4">
        <form
          onSubmit={handleCreate}
          className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-4 space-y-3"
        >
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Start a New Notebook
          </h3>
          <div className="flex gap-2">
            <input
              type="text"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="Give this search a name..."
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
            return (
              <div
                key={d.id}
                onClick={() => onSelectDossier(d.id)}
                className={`p-4 cursor-pointer transition-colors flex items-start justify-between gap-3 ${
                  isActive
                    ? 'bg-blue-50/70 dark:bg-blue-950/30'
                    : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                }`}
              >
                <div className="min-w-0">
                  <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {d.title}
                  </div>
                  <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    {d.observables.length} saved items
                  </div>
                </div>
                {dossiers.length > 1 && (
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      onDeleteDossier(d.id);
                    }}
                    className="text-slate-400 hover:text-red-500 p-1 shrink-0"
                    title="Delete notebook"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Right: Notes & Saved Items */}
      <div className="lg:col-span-2 space-y-6">
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Your Notes
            </h3>
            <button
              onClick={onDownloadReport}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download Report</span>
            </button>
          </div>

          <div>
            <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1">
              Notebook Name
            </label>
            <input
              type="text"
              value={activeDossier.title}
              onChange={(e) => onUpdateDossier({title: e.target.value})}
              className="w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1">
              Write down what you found
            </label>
            <textarea
              rows={4}
              value={activeDossier.summaryNotes}
              onChange={(e) => onUpdateDossier({summaryNotes: e.target.value})}
              placeholder="Write simple notes about this website, person, or IP..."
              className="w-full p-3 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100"
            />
          </div>
        </section>

        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
          <div className="p-4 border-b border-slate-200 dark:border-slate-800">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Saved Items ({activeDossier.observables.length})
            </h3>
          </div>
          {activeDossier.observables.length === 0 ? (
            <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
              Click the &ldquo;Save&rdquo; button on anything you find in Search or the Visual Map to keep it here.
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {activeDossier.observables.map((obs) => (
                <div
                  key={obs.id}
                  className="p-4 flex items-center justify-between gap-3 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {obs.value}
                    </div>
                    <div className="mt-0.5 text-slate-500 dark:text-slate-400">
                      {obs.relation}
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
                    <button
                      onClick={() => onRemoveObservable(obs.id)}
                      className="text-slate-400 hover:text-red-500 p-1"
                      title="Remove item"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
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
