import type {User} from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  increment,
  limit,
  onSnapshot,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  writeBatch,
  type Timestamp,
  type Unsubscribe,
} from 'firebase/firestore';
import {db, handleFirestoreError, OperationType} from '../firebase';

export type TeamRole = 'owner' | 'analyst' | 'viewer';
export type SharedCaseStatus = 'open' | 'investigating' | 'resolved' | 'archived';
export type CaseNoteType = 'finding' | 'lead' | 'verification' | 'ioc';
export type TlpLevel = 'TLP:CLEAR' | 'TLP:GREEN' | 'TLP:AMBER' | 'TLP:RED';

export interface WorkspaceRefItem {
  uid: string;
  workspaceId: string;
  workspaceName: string;
  role: TeamRole;
  joinedAt: string;
}

export interface TeamWorkspaceRecord {
  id: string;
  ownerId: string;
  name: string;
  description: string;
  memberCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface TeamMemberRecord {
  uid: string;
  workspaceId: string;
  displayName: string;
  role: TeamRole;
  joinedAt: string;
}

export interface SharedCaseRecord {
  id: string;
  workspaceId: string;
  title: string;
  tlp: TlpLevel;
  primaryTarget: string;
  status: SharedCaseStatus;
  summaryNotes: string;
  createdByUid: string;
  createdByName: string;
  createdAt: string;
  updatedAt: string;
}

export interface CaseNoteRecord {
  id: string;
  workspaceId: string;
  caseId: string;
  authorUid: string;
  authorName: string;
  noteType: CaseNoteType;
  body: string;
  createdAt: string;
}

const SAFE_ID_REGEX = /^[a-zA-Z0-9_-]+$/;

function sanitizeId(raw: string, prefix: string): string {
  const cleaned = raw.trim().replace(/[^a-zA-Z0-9_-]/g, '-').replace(/-+/g, '-').slice(0, 100);
  return cleaned && SAFE_ID_REGEX.test(cleaned)
    ? cleaned
    : `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
}

function clamp(v: string | undefined | null, max: number): string {
  return (v ?? '').trim().slice(0, max);
}

function toIso(v: unknown): string {
  if (v && typeof v === 'object' && 'toDate' in v && typeof (v as Timestamp).toDate === 'function') {
    return (v as Timestamp).toDate().toISOString();
  }
  return typeof v === 'string' && v ? v : new Date().toISOString();
}

export function subscribeUserWorkspaceRefs(
  uid: string,
  onData: (refs: WorkspaceRefItem[]) => void,
  onError: (err: unknown) => void
): Unsubscribe {
  const path = `users/${uid}/workspaceRefs`;
  const q = query(collection(db, path), where('uid', '==', uid), limit(30));
  return onSnapshot(
    q,
    (snap) => {
      const items = snap.docs
        .map((d) => {
          const data = d.data();
          return {
            uid: String(data.uid || uid),
            workspaceId: String(data.workspaceId || d.id),
            workspaceName: String(data.workspaceName || 'Workspace'),
            role: (data.role || 'viewer') as TeamRole,
            joinedAt: toIso(data.joinedAt),
          };
        })
        .sort((a, b) => b.joinedAt.localeCompare(a.joinedAt));
      onData(items);
    },
    (err) => {
      onError(err);
      handleFirestoreError(err, OperationType.LIST, path);
    }
  );
}

export async function createTeamWorkspace(
  user: User,
  name: string,
  description: string
): Promise<string> {
  const wsId = `ws-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
  const safeName = clamp(name, 100) || 'Team Investigation Unit';
  const safeDesc = clamp(description, 500);
  const displayName = clamp(user.displayName || user.email?.split('@')[0] || 'Lead Analyst', 100);

  try {
    const batch = writeBatch(db);
    batch.set(doc(db, 'workspaces', wsId), {
      ownerId: user.uid,
      name: safeName,
      description: safeDesc,
      memberCount: 1,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    batch.set(doc(db, 'workspaces', wsId, 'members', user.uid), {
      uid: user.uid,
      workspaceId: wsId,
      displayName,
      role: 'owner',
      joinedAt: serverTimestamp(),
    });
    batch.set(doc(db, 'users', user.uid, 'workspaceRefs', wsId), {
      uid: user.uid,
      workspaceId: wsId,
      workspaceName: safeName,
      role: 'owner',
      joinedAt: serverTimestamp(),
    });
    await batch.commit();
    return wsId;
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, `workspaces/${wsId}`);
  }
}

export async function joinWorkspaceById(user: User, rawWorkspaceId: string): Promise<string> {
  const wsId = rawWorkspaceId.trim();
  if (!SAFE_ID_REGEX.test(wsId)) {
    throw new Error('Invalid workspace ID format.');
  }
  const memberPath = `workspaces/${wsId}/members/${user.uid}`;
  try {
    const memberSnap = await getDoc(doc(db, 'workspaces', wsId, 'members', user.uid));
    if (!memberSnap.exists()) {
      throw new Error('You have not been added to this workspace yet. Ask the workspace owner to add your User ID.');
    }
    const wsSnap = await getDoc(doc(db, 'workspaces', wsId));
    const wsName = wsSnap.exists() ? clamp(String(wsSnap.data().name || 'Workspace'), 100) : 'Shared Workspace';
    const role = (memberSnap.data().role || 'viewer') as TeamRole;

    await setDoc(doc(db, 'users', user.uid, 'workspaceRefs', wsId), {
      uid: user.uid,
      workspaceId: wsId,
      workspaceName: wsName,
      role,
      joinedAt: serverTimestamp(),
    });
    return wsId;
  } catch (err) {
    if (err instanceof Error && (err.message.includes('not been added') || err.message.includes('Invalid'))) {
      throw err;
    }
    handleFirestoreError(err, OperationType.WRITE, memberPath);
  }
}

export async function addWorkspaceMember(
  workspaceId: string,
  memberUidRaw: string,
  displayNameRaw: string,
  role: 'analyst' | 'viewer'
): Promise<void> {
  const memberUid = memberUidRaw.trim();
  if (!SAFE_ID_REGEX.test(memberUid) || memberUid.length > 128) {
    throw new Error('Enter a valid member User ID (letters, numbers, hyphens, underscores).');
  }
  const displayName = clamp(displayNameRaw, 100) || 'Team Analyst';
  try {
    const batch = writeBatch(db);
    batch.set(doc(db, 'workspaces', workspaceId, 'members', memberUid), {
      uid: memberUid,
      workspaceId,
      displayName,
      role,
      joinedAt: serverTimestamp(),
    });
    batch.update(doc(db, 'workspaces', workspaceId), {
      memberCount: increment(1),
      updatedAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, `workspaces/${workspaceId}/members/${memberUid}`);
  }
}

export async function removeWorkspaceMember(workspaceId: string, memberUid: string): Promise<void> {
  try {
    const batch = writeBatch(db);
    batch.delete(doc(db, 'workspaces', workspaceId, 'members', memberUid));
    batch.update(doc(db, 'workspaces', workspaceId), {
      memberCount: increment(-1),
      updatedAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `workspaces/${workspaceId}/members/${memberUid}`);
  }
}

export async function fetchWorkspaceDetailsAndMembers(workspaceId: string): Promise<{
  workspace: TeamWorkspaceRecord | null;
  members: TeamMemberRecord[];
}> {
  const wsPath = `workspaces/${workspaceId}`;
  try {
    const wsSnap = await getDoc(doc(db, 'workspaces', workspaceId));
    const workspace: TeamWorkspaceRecord | null = wsSnap.exists()
      ? {
          id: wsSnap.id,
          ownerId: String(wsSnap.data().ownerId || ''),
          name: String(wsSnap.data().name || 'Workspace'),
          description: String(wsSnap.data().description || ''),
          memberCount: Number(wsSnap.data().memberCount || 1),
          createdAt: toIso(wsSnap.data().createdAt),
          updatedAt: toIso(wsSnap.data().updatedAt),
        }
      : null;

    const memQ = query(
      collection(db, 'workspaces', workspaceId, 'members'),
      where('workspaceId', '==', workspaceId),
      limit(50)
    );
    const memSnap = await getDocs(memQ);
    const members: TeamMemberRecord[] = memSnap.docs.map((d) => ({
      uid: String(d.data().uid || d.id),
      workspaceId: String(d.data().workspaceId || workspaceId),
      displayName: String(d.data().displayName || 'Member'),
      role: (d.data().role || 'viewer') as TeamRole,
      joinedAt: toIso(d.data().joinedAt),
    }));
    return {workspace, members};
  } catch (err) {
    handleFirestoreError(err, OperationType.GET, wsPath);
  }
}

export function subscribeWorkspaceCases(
  workspaceId: string,
  onData: (cases: SharedCaseRecord[]) => void,
  onError: (err: unknown) => void
): Unsubscribe {
  const path = `workspaces/${workspaceId}/cases`;
  const q = query(collection(db, path), where('workspaceId', '==', workspaceId), limit(50));
  return onSnapshot(
    q,
    (snap) => {
      const items = snap.docs
        .map((d) => {
          const data = d.data();
          return {
            id: d.id,
            workspaceId: String(data.workspaceId || workspaceId),
            title: String(data.title || 'Untitled Case'),
            tlp: (data.tlp || 'TLP:AMBER') as TlpLevel,
            primaryTarget: String(data.primaryTarget || ''),
            status: (data.status || 'open') as SharedCaseStatus,
            summaryNotes: String(data.summaryNotes || ''),
            createdByUid: String(data.createdByUid || ''),
            createdByName: String(data.createdByName || 'Analyst'),
            createdAt: toIso(data.createdAt),
            updatedAt: toIso(data.updatedAt),
          };
        })
        .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
      onData(items);
    },
    (err) => {
      onError(err);
      handleFirestoreError(err, OperationType.LIST, path);
    }
  );
}

export async function createSharedCase(
  user: User,
  workspaceId: string,
  payload: {title: string; tlp: TlpLevel; primaryTarget: string; summaryNotes: string}
): Promise<string> {
  const caseId = sanitizeId(`case-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`, 'case');
  const path = `workspaces/${workspaceId}/cases/${caseId}`;
  try {
    await setDoc(doc(db, 'workspaces', workspaceId, 'cases', caseId), {
      workspaceId,
      title: clamp(payload.title, 160) || 'Untitled Shared Case',
      tlp: payload.tlp,
      primaryTarget: clamp(payload.primaryTarget, 256),
      status: 'open',
      summaryNotes: clamp(payload.summaryNotes, 10000),
      createdByUid: user.uid,
      createdByName: clamp(user.displayName || user.email?.split('@')[0] || 'Analyst', 100),
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    return caseId;
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function updateSharedCaseStatus(
  workspaceId: string,
  caseId: string,
  status: SharedCaseStatus
): Promise<void> {
  const path = `workspaces/${workspaceId}/cases/${caseId}`;
  try {
    await updateDoc(doc(db, 'workspaces', workspaceId, 'cases', caseId), {
      status,
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, path);
  }
}

export function subscribeCaseNotes(
  workspaceId: string,
  caseId: string,
  onData: (notes: CaseNoteRecord[]) => void,
  onError: (err: unknown) => void
): Unsubscribe {
  const path = `workspaces/${workspaceId}/cases/${caseId}/notes`;
  const q = query(
    collection(db, path),
    where('workspaceId', '==', workspaceId),
    where('caseId', '==', caseId),
    limit(100)
  );
  return onSnapshot(
    q,
    (snap) => {
      const items = snap.docs
        .map((d) => {
          const data = d.data();
          return {
            id: d.id,
            workspaceId: String(data.workspaceId || workspaceId),
            caseId: String(data.caseId || caseId),
            authorUid: String(data.authorUid || ''),
            authorName: String(data.authorName || 'Analyst'),
            noteType: (data.noteType || 'finding') as CaseNoteType,
            body: String(data.body || ''),
            createdAt: toIso(data.createdAt),
          };
        })
        .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
      onData(items);
    },
    (err) => {
      onError(err);
      handleFirestoreError(err, OperationType.LIST, path);
    }
  );
}

export async function addCaseNote(
  user: User,
  workspaceId: string,
  caseId: string,
  noteType: CaseNoteType,
  body: string
): Promise<void> {
  const noteId = sanitizeId(`note-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`, 'note');
  const path = `workspaces/${workspaceId}/cases/${caseId}/notes/${noteId}`;
  try {
    await setDoc(doc(db, 'workspaces', workspaceId, 'cases', caseId, 'notes', noteId), {
      workspaceId,
      caseId,
      authorUid: user.uid,
      authorName: clamp(user.displayName || user.email?.split('@')[0] || 'Analyst', 100),
      noteType,
      body: clamp(body, 2000),
      createdAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function deleteCaseNote(
  workspaceId: string,
  caseId: string,
  noteId: string
): Promise<void> {
  const path = `workspaces/${workspaceId}/cases/${caseId}/notes/${noteId}`;
  try {
    await deleteDoc(doc(db, 'workspaces', workspaceId, 'cases', caseId, 'notes', noteId));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, path);
  }
}
