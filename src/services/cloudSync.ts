import type {User} from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  writeBatch,
  type Timestamp,
} from 'firebase/firestore';
import {db, handleFirestoreError, OperationType} from '../firebase';
import type {IntelligenceDossier, PinnedObservable, TargetType} from '../types/osint';

export const POLICY_VERSION = 'v1.0';
const GENESIS_HASH = '0'.repeat(64);
const SAFE_ID_REGEX = /^[a-zA-Z0-9_-]+$/;
const VALID_TLP = new Set(['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:RED']);
const VALID_TARGET_TYPES = new Set<TargetType>([
  'domain',
  'ip',
  'email',
  'username',
  'hash',
  'url',
  'phone',
  'mpesa',
  'mac',
]);
const VALID_OBS_TYPES = new Set([
  'domain',
  'ip',
  'email',
  'username',
  'hash',
  'url',
  'phone',
  'mpesa',
  'mac',
  'note',
  'entity',
  'financial',
]);
const VALID_TIERS = new Set(['A1', 'B2', 'C3', 'D4']);

function clampStr(value: string | undefined | null, maxLen: number): string {
  return (value ?? '').trim().slice(0, maxLen);
}

function sanitizeDocId(raw: string, fallbackPrefix: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '-').replace(/-+/g, '-').slice(0, 100);
  if (cleaned && SAFE_ID_REGEX.test(cleaned)) {
    return cleaned;
  }
  return `${fallbackPrefix}-${Date.now().toString(36)}`;
}

async function sha256Hex(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function toIsoString(val: unknown): string {
  if (val && typeof val === 'object' && 'toDate' in val && typeof (val as Timestamp).toDate === 'function') {
    return (val as Timestamp).toDate().toISOString();
  }
  if (typeof val === 'string' && val) return val;
  return new Date().toISOString();
}

export interface CloudDossierSummary {
  id: string;
  title: string;
  tlp: IntelligenceDossier['tlp'];
  primaryTarget: string;
  primaryType: TargetType;
  summaryNotes: string;
  status: 'active' | 'archived';
  observableCount: number;
  integrityDigest?: string;
  createdAt: string;
  updatedAt: string;
}

export interface CloudAuditRecord {
  id: string;
  ownerId: string;
  action: string;
  targetSummary: string;
  outcome: 'success' | 'denied' | 'rate_limited' | 'error';
  entryHash: string;
  prevHash: string;
  createdAt: string;
}

export async function ensureUserCloudProfile(user: User): Promise<void> {
  const uid = sanitizeDocId(user.uid, 'user');
  const userPath = `users/${uid}`;
  const privatePath = `users/${uid}/private/profile`;

  try {
    const profileRef = doc(db, 'users', uid);
    const snap = await getDoc(profileRef);
    const displayName = clampStr(user.displayName || user.email?.split('@')[0] || 'Investigator', 100) || 'Investigator';
    if (!snap.exists()) {
      await setDoc(profileRef, {
        uid,
        displayName,
        policyAccepted: false,
        policyVersion: POLICY_VERSION,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(profileRef, {
        displayName,
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, userPath);
  }

  try {
    const piiRef = doc(db, 'users', uid, 'private', 'profile');
    const piiSnap = await getDoc(piiRef);
    const email = clampStr(user.email, 254);
    const providerId = clampStr(user.providerData?.[0]?.providerId || 'google.com', 64);
    const photoUrl = clampStr(user.photoURL, 512);
    if (!email) return;

    const payload: Record<string, unknown> = {
      uid,
      email,
      providerId,
      updatedAt: serverTimestamp(),
    };
    if (photoUrl) {
      payload.photoUrl = photoUrl;
    }

    if (!piiSnap.exists()) {
      await setDoc(piiRef, {
        ...payload,
        createdAt: serverTimestamp(),
      });
    } else {
      await updateDoc(piiRef, {
        email,
        providerId,
        ...(photoUrl ? {photoUrl} : {}),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, privatePath);
  }
}

export async function acceptCloudPolicy(userId: string): Promise<void> {
  const uid = sanitizeDocId(userId, 'user');
  const path = `users/${uid}`;
  try {
    await updateDoc(doc(db, 'users', uid), {
      policyAccepted: true,
      policyVersion: POLICY_VERSION,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function syncDossierToCloud(
  userId: string,
  dossier: IntelligenceDossier
): Promise<string> {
  const uid = sanitizeDocId(userId, 'user');
  const dossierId = sanitizeDocId(dossier.id, 'dos');
  const dossierPath = `users/${uid}/dossiers/${dossierId}`;

  const safeTlp = VALID_TLP.has(dossier.tlp) ? dossier.tlp : 'TLP:AMBER';
  const safeType = VALID_TARGET_TYPES.has(dossier.primaryType) ? dossier.primaryType : 'domain';
  const safeTitle = clampStr(dossier.title, 160) || 'Untitled Dossier';
  const safeTarget = clampStr(dossier.primaryTarget, 256);
  const safeNotes = clampStr(dossier.summaryNotes, 10000);
  const boundedObs = dossier.observables.slice(0, 50);

  const dossierPayload: Record<string, unknown> = {
    ownerId: uid,
    title: safeTitle,
    tlp: safeTlp,
    primaryTarget: safeTarget,
    primaryType: safeType,
    summaryNotes: safeNotes,
    status: 'active',
    observableCount: boundedObs.length,
    updatedAt: serverTimestamp(),
  };
  if (dossier.integrityDigest) {
    dossierPayload.integrityDigest = clampStr(dossier.integrityDigest, 128);
  }

  try {
    const dossierRef = doc(db, 'users', uid, 'dossiers', dossierId);
    const existingSnap = await getDoc(dossierRef);
    if (!existingSnap.exists()) {
      await setDoc(dossierRef, {
        ...dossierPayload,
        createdAt: serverTimestamp(),
      });
    } else {
      await updateDoc(dossierRef, dossierPayload);
    }

    if (boundedObs.length > 0) {
      const batch = writeBatch(db);
      for (const obs of boundedObs) {
        const obsId = sanitizeDocId(obs.id, 'obs');
        const obsRef = doc(db, 'users', uid, 'dossiers', dossierId, 'observables', obsId);
        const obsPayload: Record<string, unknown> = {
          ownerId: uid,
          dossierId,
          value: clampStr(obs.value, 512) || 'unknown',
          obsType: VALID_OBS_TYPES.has(obs.type) ? obs.type : 'note',
          relation: clampStr(obs.relation, 160) || 'related',
          sourceTarget: clampStr(obs.sourceTarget, 256),
          createdAt: serverTimestamp(),
        };
        if (obs.note) obsPayload.note = clampStr(obs.note, 2000);
        if (obs.sourceAttribution) obsPayload.sourceAttribution = clampStr(obs.sourceAttribution, 256);
        if (obs.reliabilityTier && VALID_TIERS.has(obs.reliabilityTier)) {
          obsPayload.reliabilityTier = obs.reliabilityTier;
        }
        if (obs.sha256Integrity) obsPayload.sha256Integrity = clampStr(obs.sha256Integrity, 128);
        batch.set(obsRef, obsPayload);
      }
      await batch.commit();
    }
    return dossierId;
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, dossierPath);
  }
}

export async function fetchCloudDossiers(userId: string): Promise<CloudDossierSummary[]> {
  const uid = sanitizeDocId(userId, 'user');
  const path = `users/${uid}/dossiers`;
  try {
    const q = query(collection(db, path), where('ownerId', '==', uid), limit(50));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        return {
          id: d.id,
          title: String(data.title || 'Untitled Dossier'),
          tlp: (VALID_TLP.has(String(data.tlp)) ? data.tlp : 'TLP:AMBER') as IntelligenceDossier['tlp'],
          primaryTarget: String(data.primaryTarget || ''),
          primaryType: (VALID_TARGET_TYPES.has(data.primaryType) ? data.primaryType : 'domain') as TargetType,
          summaryNotes: String(data.summaryNotes || ''),
          status: (data.status === 'archived' ? 'archived' : 'active') as 'active' | 'archived',
          observableCount: Number(data.observableCount || 0),
          integrityDigest: data.integrityDigest ? String(data.integrityDigest) : undefined,
          createdAt: toIsoString(data.createdAt),
          updatedAt: toIsoString(data.updatedAt),
        };
      })
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function fetchCloudObservables(
  userId: string,
  dossierId: string
): Promise<PinnedObservable[]> {
  const uid = sanitizeDocId(userId, 'user');
  const dId = sanitizeDocId(dossierId, 'dos');
  const path = `users/${uid}/dossiers/${dId}/observables`;
  try {
    const q = query(collection(db, path), where('ownerId', '==', uid), limit(100));
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        value: String(data.value || ''),
        type: (VALID_OBS_TYPES.has(String(data.obsType))
          ? data.obsType
          : 'note') as PinnedObservable['type'],
        relation: String(data.relation || 'related'),
        sourceTarget: String(data.sourceTarget || ''),
        addedAt: toIsoString(data.createdAt),
        note: data.note ? String(data.note) : undefined,
        sourceAttribution: data.sourceAttribution ? String(data.sourceAttribution) : undefined,
        reliabilityTier: data.reliabilityTier as PinnedObservable['reliabilityTier'],
        sha256Integrity: data.sha256Integrity ? String(data.sha256Integrity) : undefined,
      };
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function deleteCloudDossier(userId: string, dossierId: string): Promise<void> {
  const uid = sanitizeDocId(userId, 'user');
  const dId = sanitizeDocId(dossierId, 'dos');
  const path = `users/${uid}/dossiers/${dId}`;
  try {
    await deleteDoc(doc(db, 'users', uid, 'dossiers', dId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function appendCloudAuditEntry(
  userId: string,
  params: {
    action: string;
    targetSummary?: string;
    outcome: CloudAuditRecord['outcome'];
    prevHash?: string;
  }
): Promise<CloudAuditRecord> {
  const uid = sanitizeDocId(userId, 'user');
  const logId = `aud-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
  const path = `users/${uid}/auditLogs/${logId}`;
  const action = clampStr(params.action, 64) || 'event';
  const targetSummary = clampStr(params.targetSummary, 160);
  const prevHash = params.prevHash && /^[a-f0-9]{64}$/.test(params.prevHash) ? params.prevHash : GENESIS_HASH;
  const entryHash = await sha256Hex(`${uid}|${logId}|${action}|${targetSummary}|${params.outcome}|${prevHash}`);

  try {
    await setDoc(doc(db, 'users', uid, 'auditLogs', logId), {
      ownerId: uid,
      action,
      targetSummary,
      outcome: params.outcome,
      entryHash,
      prevHash,
      createdAt: serverTimestamp(),
    });
    return {
      id: logId,
      ownerId: uid,
      action,
      targetSummary,
      outcome: params.outcome,
      entryHash,
      prevHash,
      createdAt: new Date().toISOString(),
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function fetchCloudAuditLogs(userId: string): Promise<CloudAuditRecord[]> {
  const uid = sanitizeDocId(userId, 'user');
  const path = `users/${uid}/auditLogs`;
  try {
    const q = query(collection(db, path), where('ownerId', '==', uid), limit(50));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        return {
          id: d.id,
          ownerId: String(data.ownerId || uid),
          action: String(data.action || ''),
          targetSummary: String(data.targetSummary || ''),
          outcome: (data.outcome || 'success') as CloudAuditRecord['outcome'],
          entryHash: String(data.entryHash || ''),
          prevHash: String(data.prevHash || ''),
          createdAt: toIsoString(data.createdAt),
        };
      })
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}
