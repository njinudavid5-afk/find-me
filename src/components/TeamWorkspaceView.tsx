import React, {useCallback, useEffect, useState} from 'react';
import {
  Check,
  Copy,
  Crosshair,
  FolderPlus,
  LogIn,
  MessageSquarePlus,
  Trash2,
  UserPlus,
  Users,
} from 'lucide-react';
import {useFirebaseAuth} from './FirebaseContext';
import {
  addCaseNote,
  addWorkspaceMember,
  createSharedCase,
  createTeamWorkspace,
  deleteCaseNote,
  fetchWorkspaceDetailsAndMembers,
  joinWorkspaceById,
  removeWorkspaceMember,
  subscribeCaseNotes,
  subscribeUserWorkspaceRefs,
  subscribeWorkspaceCases,
  updateSharedCaseStatus,
  type CaseNoteRecord,
  type CaseNoteType,
  type SharedCaseRecord,
  type SharedCaseStatus,
  type TeamMemberRecord,
  type TeamWorkspaceRecord,
  type TlpLevel,
  type WorkspaceRefItem,
} from '../services/teamWorkspace';
import type {TargetType} from '../types/osint';

interface TeamWorkspaceViewProps {
  onPivotTarget?: (target: string, type?: TargetType) => void;
  activeTarget?: string;
}

const TLP_OPTIONS: TlpLevel[] = ['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:RED'];
const STATUS_OPTIONS: SharedCaseStatus[] = ['open', 'investigating', 'resolved', 'archived'];
const NOTE_TYPES: CaseNoteType[] = ['finding', 'lead', 'verification', 'ioc'];

function formatUtc(iso: string): string {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

export const TeamWorkspaceView: React.FC<TeamWorkspaceViewProps> = ({
  onPivotTarget,
  activeTarget = '',
}) => {
  const {user, authReady, signingIn, signInWithGoogle} = useFirebaseAuth();

  const [refs, setRefs] = useState<WorkspaceRefItem[]>([]);
  const [selectedWsId, setSelectedWsId] = useState<string | null>(null);
  const [workspace, setWorkspace] = useState<TeamWorkspaceRecord | null>(null);
  const [members, setMembers] = useState<TeamMemberRecord[]>([]);
  const [cases, setCases] = useState<SharedCaseRecord[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [notes, setNotes] = useState<CaseNoteRecord[]>([]);

  const [newWsName, setNewWsName] = useState('');
  const [newWsDesc, setNewWsDesc] = useState('');
  const [joinWsId, setJoinWsId] = useState('');
  const [memberUidInput, setMemberUidInput] = useState('');
  const [memberNameInput, setMemberNameInput] = useState('');
  const [memberRoleInput, setMemberRoleInput] = useState<'analyst' | 'viewer'>('analyst');

  const [caseTitle, setCaseTitle] = useState('');
  const [caseTlp, setCaseTlp] = useState<TlpLevel>('TLP:AMBER');
  const [caseTarget, setCaseTarget] = useState(activeTarget);
  const [caseSummary, setCaseSummary] = useState('');

  const [noteType, setNoteType] = useState<CaseNoteType>('finding');
  const [noteBody, setNoteBody] = useState('');

  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const uid = user?.uid;

  useEffect(() => {
    if (!authReady || !uid || !user?.emailVerified) {
      setRefs([]);
      return;
    }
    return subscribeUserWorkspaceRefs(
      uid,
      (nextRefs) => {
        setRefs(nextRefs);
        setSelectedWsId((prev) =>
          prev && nextRefs.some((r) => r.workspaceId === prev)
            ? prev
            : nextRefs[0]?.workspaceId ?? null
        );
      },
      () => setError('Could not load your workspaces.')
    );
  }, [authReady, uid, user?.emailVerified]);

  const loadWorkspaceMeta = useCallback(async (wsId: string) => {
    try {
      const meta = await fetchWorkspaceDetailsAndMembers(wsId);
      setWorkspace(meta.workspace);
      setMembers(meta.members);
    } catch {
      setError('Could not load workspace details or members.');
    }
  }, []);

  useEffect(() => {
    if (!authReady || !uid || !selectedWsId || !user?.emailVerified) {
      setWorkspace(null);
      setMembers([]);
      setCases([]);
      setSelectedCaseId(null);
      return;
    }
    void loadWorkspaceMeta(selectedWsId);
    return subscribeWorkspaceCases(
      selectedWsId,
      (nextCases) => {
        setCases(nextCases);
        setSelectedCaseId((prev) =>
          prev && nextCases.some((c) => c.id === prev) ? prev : nextCases[0]?.id ?? null
        );
      },
      () => setError('Could not subscribe to shared cases.')
    );
  }, [authReady, uid, selectedWsId, user?.emailVerified, loadWorkspaceMeta]);

  useEffect(() => {
    if (!authReady || !uid || !selectedWsId || !selectedCaseId || !user?.emailVerified) {
      setNotes([]);
      return;
    }
    return subscribeCaseNotes(
      selectedWsId,
      selectedCaseId,
      setNotes,
      () => setError('Could not load case timeline notes.')
    );
  }, [authReady, uid, selectedWsId, selectedCaseId, user?.emailVerified]);

  const activeRef = refs.find((r) => r.workspaceId === selectedWsId) ?? null;
  const activeCase = cases.find((c) => c.id === selectedCaseId) ?? null;
  const myMember = members.find((m) => m.uid === uid);
  const effectiveRole = myMember?.role ?? activeRef?.role ?? 'viewer';
  const canEdit = effectiveRole === 'owner' || effectiveRole === 'analyst';
  const isOwner = effectiveRole === 'owner';

  const copyText = (key: string, value: string) => {
    void navigator.clipboard?.writeText(value);
    setCopiedId(key);
    setTimeout(() => setCopiedId((prev) => (prev === key ? null : prev)), 1500);
  };

  const handleCreateWorkspace = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !newWsName.trim()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const wsId = await createTeamWorkspace(user, newWsName, newWsDesc);
      setNewWsName('');
      setNewWsDesc('');
      setSelectedWsId(wsId);
      setNotice(`Workspace created. Share ID "${wsId}" with invited teammates.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create workspace.');
    } finally {
      setBusy(false);
    }
  };

  const handleJoinWorkspace = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !joinWsId.trim()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const wsId = await joinWorkspaceById(user, joinWsId);
      setJoinWsId('');
      setSelectedWsId(wsId);
      setNotice(`Joined shared workspace "${wsId}".`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not join workspace.');
    } finally {
      setBusy(false);
    }
  };

  const handleAddMember = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedWsId || !memberUidInput.trim()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await addWorkspaceMember(selectedWsId, memberUidInput, memberNameInput, memberRoleInput);
      setMemberUidInput('');
      setMemberNameInput('');
      await loadWorkspaceMeta(selectedWsId);
      setNotice('Member added. They can now join using the Workspace ID.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not add member.');
    } finally {
      setBusy(false);
    }
  };

  const handleRemoveMember = async (targetUid: string) => {
    if (!selectedWsId) return;
    setError(null);
    try {
      await removeWorkspaceMember(selectedWsId, targetUid);
      await loadWorkspaceMeta(selectedWsId);
      setNotice('Member removed and access revoked immediately.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not remove member.');
    }
  };

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !selectedWsId || !caseTitle.trim()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const id = await createSharedCase(user, selectedWsId, {
        title: caseTitle,
        tlp: caseTlp,
        primaryTarget: caseTarget,
        summaryNotes: caseSummary,
      });
      setCaseTitle('');
      setCaseSummary('');
      setSelectedCaseId(id);
      setNotice('Shared case created and synced live to all workspace members.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not create shared case.');
    } finally {
      setBusy(false);
    }
  };

  const handleStatusChange = async (next: SharedCaseStatus) => {
    if (!selectedWsId || !activeCase) return;
    setError(null);
    try {
      await updateSharedCaseStatus(selectedWsId, activeCase.id, next);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Status update failed.');
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !selectedWsId || !activeCase || !noteBody.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await addCaseNote(user, selectedWsId, activeCase.id, noteType, noteBody);
      setNoteBody('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not post finding note.');
    } finally {
      setBusy(false);
    }
  };

  if (!user) {
    return (
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-8 max-w-2xl mx-auto text-center space-y-4">
        <div className="inline-flex items-center justify-center w-11 h-11 rounded-xl bg-blue-600/10 text-blue-600 dark:text-blue-400">
          <Users className="w-6 h-6" />
        </div>
        <h2 className="font-display text-xl font-bold text-slate-900 dark:text-slate-100">
          Shared Team Workspaces
        </h2>
        <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
          Collaborate on live OSINT investigations with role-based access (Owner, Analyst, Viewer), TLP markings, real-time findings timelines, and instant access revocation powered by Cloud Firestore.
        </p>
        <div className="pt-2">
          <button
            type="button"
            disabled={!authReady || signingIn}
            onClick={() => void signInWithGoogle()}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50 transition-colors"
          >
            <LogIn className="w-4 h-4" />
            <span>{signingIn ? 'Connecting…' : 'Sign in with Google to Open Team Workspaces'}</span>
          </button>
        </div>
      </section>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <h2 className="font-display text-lg font-bold text-slate-900 dark:text-slate-100">
            Team Workspaces &amp; Shared Cases
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Live multi-analyst case rooms with role-based access control and append-only findings timelines.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-600 dark:text-slate-300">
          <span>Your User ID: {user.uid.slice(0, 14)}…</span>
          <button
            type="button"
            onClick={() => copyText('uid', user.uid)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 font-sans font-medium whitespace-nowrap"
          >
            {copiedId === 'uid' ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copiedId === 'uid' ? 'Copied' : 'Copy ID'}</span>
          </button>
        </div>
      </section>

      {error && (
        <div className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/20 px-4 py-2.5 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/20 px-4 py-2.5 text-xs text-emerald-800 dark:text-emerald-300">
          {notice}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
        {/* Column 1: Workspaces List, Create/Join & Members */}
        <div className="space-y-5">
          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-4 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Your Workspaces
            </h3>
            {refs.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                No workspaces yet. Create a team room below or join one using an invite ID.
              </p>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {refs.map((r) => (
                  <button
                    key={r.workspaceId}
                    type="button"
                    onClick={() => setSelectedWsId(r.workspaceId)}
                    className={`w-full text-left py-2.5 px-2 -mx-2 rounded-lg transition-colors ${
                      selectedWsId === r.workspaceId
                        ? 'bg-blue-50 dark:bg-blue-950/40'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                    }`}
                  >
                    <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {r.workspaceName}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-0.5">
                      {r.role} · {r.workspaceId}
                    </div>
                  </button>
                ))}
              </div>
            )}

            <form onSubmit={handleCreateWorkspace} className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
              <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Create New Workspace
              </div>
              <input
                type="text"
                value={newWsName}
                onChange={(e) => setNewWsName(e.target.value)}
                placeholder="e.g. Threat Response Unit"
                className="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
              <input
                type="text"
                value={newWsDesc}
                onChange={(e) => setNewWsDesc(e.target.value)}
                placeholder="Short focus description (optional)"
                className="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
              <button
                type="submit"
                disabled={busy || !newWsName.trim()}
                className="w-full inline-flex items-center justify-center gap-1.5 py-2 px-3 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50"
              >
                <FolderPlus className="w-3.5 h-3.5" />
                <span>Create Workspace</span>
              </button>
            </form>

            <form onSubmit={handleJoinWorkspace} className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
              <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Join by Workspace ID
              </div>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={joinWsId}
                  onChange={(e) => setJoinWsId(e.target.value)}
                  placeholder="ws-..."
                  className="flex-1 min-w-0 px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
                <button
                  type="submit"
                  disabled={busy || !joinWsId.trim()}
                  className="px-3 py-2 text-xs font-semibold rounded-lg border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
                >
                  Join
                </button>
              </div>
            </form>
          </section>

          {workspace && (
            <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Members ({members.length})
                </h3>
                <button
                  type="button"
                  onClick={() => copyText('ws', workspace.id)}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
                >
                  {copiedId === 'ws' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  <span>{copiedId === 'ws' ? 'ID Copied' : 'Copy Invite ID'}</span>
                </button>
              </div>

              <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {members.map((m) => (
                  <div key={m.uid} className="py-2 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                        {m.displayName}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                        {m.role} · {m.uid.slice(0, 10)}…
                      </div>
                    </div>
                    {isOwner && m.uid !== user.uid && (
                      <button
                        type="button"
                        onClick={() => void handleRemoveMember(m.uid)}
                        title="Remove member"
                        className="p-1 text-slate-400 hover:text-red-500 shrink-0"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                ))}
              </div>

              {isOwner && (
                <form onSubmit={handleAddMember} className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
                  <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Add Teammate by User ID
                  </div>
                  <input
                    type="text"
                    value={memberUidInput}
                    onChange={(e) => setMemberUidInput(e.target.value)}
                    placeholder="Teammate Firebase User ID"
                    className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  />
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      type="text"
                      value={memberNameInput}
                      onChange={(e) => setMemberNameInput(e.target.value)}
                      placeholder="Display name"
                      className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                    />
                    <select
                      value={memberRoleInput}
                      onChange={(e) => setMemberRoleInput(e.target.value as 'analyst' | 'viewer')}
                      className="px-2.5 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                    >
                      <option value="analyst">Analyst</option>
                      <option value="viewer">Viewer</option>
                    </select>
                  </div>
                  <button
                    type="submit"
                    disabled={busy || !memberUidInput.trim()}
                    className="w-full inline-flex items-center justify-center gap-1.5 py-2 px-3 text-xs font-semibold rounded-lg bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700 disabled:opacity-50"
                  >
                    <UserPlus className="w-3.5 h-3.5" />
                    <span>Grant Access</span>
                  </button>
                </form>
              )}
            </section>
          )}
        </div>

        {/* Column 2 & 3: Shared Cases & Live Findings Timeline */}
        <div className="lg:col-span-2 space-y-5">
          {!workspace ? (
            <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-8 text-center text-sm text-slate-500 dark:text-slate-400">
              Select or create a workspace to open shared investigation cases.
            </section>
          ) : (
            <>
              <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
                  <div>
                    <h3 className="text-base font-bold text-slate-900 dark:text-slate-100">
                      {workspace.name}
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      {workspace.description || 'Shared workspace'} · Your role: {effectiveRole}
                    </p>
                  </div>
                </div>

                {canEdit && (
                  <form onSubmit={handleCreateCase} className="grid grid-cols-1 md:grid-cols-12 gap-2.5">
                    <input
                      type="text"
                      value={caseTitle}
                      onChange={(e) => setCaseTitle(e.target.value)}
                      placeholder="New shared case title…"
                      className="md:col-span-5 px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                    />
                    <input
                      type="text"
                      value={caseTarget}
                      onChange={(e) => setCaseTarget(e.target.value)}
                      placeholder="Primary target (optional)"
                      className="md:col-span-3 px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                    />
                    <select
                      value={caseTlp}
                      onChange={(e) => setCaseTlp(e.target.value as TlpLevel)}
                      className="md:col-span-2 px-2.5 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                    >
                      {TLP_OPTIONS.map((t) => (
                        <option key={t} value={t}>
                          {t}
                        </option>
                      ))}
                    </select>
                    <button
                      type="submit"
                      disabled={busy || !caseTitle.trim()}
                      className="md:col-span-2 py-2 px-3 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap"
                    >
                      New Case
                    </button>
                    <input
                      type="text"
                      value={caseSummary}
                      onChange={(e) => setCaseSummary(e.target.value)}
                      placeholder="Initial scope / briefing note (optional)"
                      className="md:col-span-12 px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                    />
                  </form>
                )}

                {cases.length === 0 ? (
                  <p className="text-xs text-slate-500 dark:text-slate-400 py-4 text-center">
                    No shared cases yet. Open the first case above to start collaborating.
                  </p>
                ) : (
                  <div className="divide-y divide-slate-200 dark:divide-slate-800">
                    {cases.map((c) => (
                      <button
                        key={c.id}
                        type="button"
                        onClick={() => setSelectedCaseId(c.id)}
                        className={`w-full text-left py-3 px-2.5 -mx-2.5 rounded-lg flex flex-wrap items-center justify-between gap-2 transition-colors ${
                          selectedCaseId === c.id
                            ? 'bg-blue-50 dark:bg-blue-950/40'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                            {c.title}
                          </div>
                          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono">
                            {c.tlp} · {c.status} · {c.primaryTarget || 'No primary target'} · by {c.createdByName}
                          </div>
                        </div>
                        <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                          {formatUtc(c.updatedAt)}
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </section>

              {activeCase && (
                <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 space-y-4">
                  <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
                    <div className="space-y-1">
                      <h3 className="text-base font-bold text-slate-900 dark:text-slate-100">
                        {activeCase.title}
                      </h3>
                      <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                        {activeCase.tlp} · Status: {activeCase.status} · Lead: {activeCase.createdByName}
                      </div>
                      {activeCase.summaryNotes && (
                        <p className="text-xs text-slate-600 dark:text-slate-300 pt-1">
                          {activeCase.summaryNotes}
                        </p>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      {activeCase.primaryTarget && onPivotTarget && (
                        <button
                          type="button"
                          onClick={() => onPivotTarget(activeCase.primaryTarget)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                        >
                          <Crosshair className="w-3.5 h-3.5" />
                          <span>Investigate Target</span>
                        </button>
                      )}
                      {canEdit && (isOwner || activeCase.status !== 'archived') && (
                        <select
                          value={activeCase.status}
                          onChange={(e) => void handleStatusChange(e.target.value as SharedCaseStatus)}
                          aria-label="Case status"
                          className="px-2.5 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                        >
                          {STATUS_OPTIONS.map((s) => (
                            <option key={s} value={s}>
                              {s}
                            </option>
                          ))}
                        </select>
                      )}
                    </div>
                  </div>

                  {/* Live Timeline Notes */}
                  <div className="space-y-3">
                    <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                      Live Findings Timeline ({notes.length})
                    </div>
                    {notes.length === 0 ? (
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        No notes recorded on this case yet.
                      </p>
                    ) : (
                      <div className="divide-y divide-slate-200 dark:divide-slate-800">
                        {notes.map((n) => (
                          <div key={n.id} className="py-3 flex items-start justify-between gap-3">
                            <div className="space-y-1 min-w-0">
                              <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                                {n.authorName} · {n.noteType} · {formatUtc(n.createdAt)}
                              </div>
                              <p className="text-xs text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-words leading-relaxed">
                                {n.body}
                              </p>
                            </div>
                            {(isOwner || n.authorUid === user.uid) && (
                              <button
                                type="button"
                                onClick={() => void deleteCaseNote(selectedWsId!, activeCase.id, n.id)}
                                title="Delete note"
                                className="p-1 text-slate-400 hover:text-red-500 shrink-0"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            )}
                          </div>
                        ))}
                      </div>
                    )}

                    {canEdit && activeCase.status !== 'archived' && (
                      <form onSubmit={handleAddNote} className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
                        <div className="flex flex-wrap items-center gap-2">
                          {NOTE_TYPES.map((t) => (
                            <button
                              key={t}
                              type="button"
                              onClick={() => setNoteType(t)}
                              className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                                noteType === t
                                  ? 'bg-slate-900 dark:bg-blue-600 text-white'
                                  : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                              }`}
                            >
                              {t}
                            </button>
                          ))}
                        </div>
                        <div className="flex gap-2">
                          <input
                            type="text"
                            value={noteBody}
                            onChange={(e) => setNoteBody(e.target.value)}
                            placeholder="Record a finding, corroborating source, or IOC lead…"
                            className="flex-1 min-w-0 px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                          />
                          <button
                            type="submit"
                            disabled={busy || !noteBody.trim()}
                            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap"
                          >
                            <MessageSquarePlus className="w-3.5 h-3.5" />
                            <span>Post Note</span>
                          </button>
                        </div>
                      </form>
                    )}
                  </div>
                </section>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
