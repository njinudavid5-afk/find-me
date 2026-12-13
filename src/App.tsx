/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, {useCallback, useEffect, useMemo, useRef, useState} from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Bookmark,
  Building2,
  Camera,
  Check,
  CheckCircle2,
  Clock,
  Compass,
  Cpu,
  CreditCard,
  Crosshair,
  FileText,
  Globe,
  Lock,
  Mail,
  MapPin,
  Menu,
  Moon,
  Phone,
  Scale,
  Scan,
  Search,
  Share2,
  Shield,
  Sparkles,
  Sun,
  Trash2,
  Upload,
  UserCheck,
  X,
} from 'lucide-react';
import {BurnerAuthScreen} from './components/BurnerAuthScreen';
import {DossiersView} from './components/DossiersView';
import {EntityGraphView} from './components/EntityGraphView';
import {FrameworkMatrixView} from './components/FrameworkMatrixView';
import {GlobalIntelView} from './components/GlobalIntelView';
import type {LabHelperTab} from './components/LabView';
import {OsintGoogleMap, type OsintMapMarker} from './components/OsintGoogleMap';
import {ProfilerView} from './components/ProfilerView';
import {detectTargetTypeClient} from './data/osintFramework';
import type {
  CustomGraphLink,
  ExtractedFileTarget,
  FaceRecognitionIntel,
  FaceWebMatch,
  FileAnalysisResult,
  FrameworkCheckStatus,
  HeaderTraceResponse,
  IntelligenceDossier,
  InvestigationResult,
  MyIpTelemetry,
  PinnedObservable,
  ProfilerCategory,
  TargetType,
  WorkspaceView,
} from './types/osint';
import {
  decryptTransportAes256,
  loadEncryptedBurnerVault,
  saveEncryptedBurnerVault,
  type SealedAesPayload,
  terminateAllLocalRecords,
} from './utils/cryptoVault';
import {
  exportDossierHtmlReport,
  exportDossierMarkdown,
  inspectImageFileClient,
} from './utils/forensics';
import {
  computeObservableIntegrityHash,
  computeSha256HexClient,
  type ParsedOpencoreImport,
} from './utils/opencore';

const STORAGE_KEY_THEME = 'findme_osint_theme_v1';

interface BurnerAuthSession {
  handle: string;
  token: string;
  transportKeyBase64: string;
  passphrase: string;
}

type UploadedEvidenceItem = FileAnalysisResult & {
  id: string;
  previewUrl?: string;
};

const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

function readFileAsDataBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        const commaIdx = reader.result.indexOf(',');
        resolve(commaIdx >= 0 ? reader.result.slice(commaIdx + 1) : reader.result);
      } else {
        reject(new Error(`Could not read ${file.name}.`));
      }
    };
    reader.onerror = () => reject(new Error(`Failed to read ${file.name}.`));
    reader.readAsDataURL(file);
  });
}

function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function computeHashSimilarity(hashA?: string, hashB?: string): number {
  if (!hashA || !hashB || hashA.length !== hashB.length) return 0;
  let matches = 0;
  for (let i = 0; i < hashA.length; i++) {
    if (hashA[i] === hashB[i]) matches++;
  }
  return Math.round((matches / hashA.length) * 100);
}

function createDefaultDossier(authorizedInvestigator = 'burner-session'): IntelligenceDossier {
  const now = new Date().toISOString();
  return {
    id: `case-${Date.now()}`,
    title: 'My Search Notes',
    tlp: 'TLP:GREEN',
    primaryTarget: '',
    primaryType: 'domain',
    summaryNotes: '',
    createdAt: now,
    updatedAt: now,
    observables: [],
    customLinks: [],
    frameworkChecks: {},
    pivotHistory: [],
    revisions: [],
    accessControl: {
      accessMode: 'open_session',
      authorizedInvestigator,
      isLocked: false,
    },
  };
}

const CORE_CATEGORIES: Array<{
  id: ProfilerCategory;
  label: string;
  icon: React.ComponentType<{className?: string}>;
}> = [
  {id: 'overview', label: 'Summary', icon: Compass},
  {id: 'username', label: 'Username Checks', icon: UserCheck},
  {id: 'domain_ip', label: 'Website & IP', icon: Globe},
  {id: 'social', label: 'Social Media', icon: Share2},
  {id: 'email', label: 'Email Search', icon: Mail},
  {id: 'financial', label: 'Financial & Payments', icon: CreditCard},
];

const FRIENDLY_DETECTED: Record<TargetType, string> = {
  domain: 'Website',
  ip: 'IP Address',
  email: 'Email Address',
  username: 'Username',
  hash: 'File Hash',
  url: 'Web Link',
  phone: 'Phone Number',
  mpesa: 'Financial Transaction',
  mac: 'MAC Address',
};

const SEARCH_TYPE_OPTIONS: Array<{
  id: 'auto' | TargetType;
  label: string;
  placeholder: string;
}> = [
  {
    id: 'auto',
    label: 'Auto',
    placeholder: 'Type anything: website, @username, email, IP, payment message, or hash...',
  },
  {
    id: 'mpesa',
    label: 'Payment / Receipt',
    placeholder: 'Paste SMS / receipt (e.g. PayPal, M-Pesa, Cash App, Venmo, Stripe, Zelle, TxID)...',
  },
  {
    id: 'phone',
    label: 'Phone Number',
    placeholder: 'Enter phone number with country code (e.g. +1 555-0199 or 0712345678)...',
  },
  {
    id: 'username',
    label: 'Name / Username',
    placeholder: 'Enter any person name, gaming tag, or @username (e.g. mrbeast, Linus Torvalds)...',
  },
  {
    id: 'domain',
    label: 'Website',
    placeholder: 'Enter any website (e.g. cloudflare.com, wikipedia.org)...',
  },
  {
    id: 'email',
    label: 'Email',
    placeholder: 'Enter any email address (e.g. name@company.com)...',
  },
  {
    id: 'ip',
    label: 'IP Address',
    placeholder: 'Enter a public IP address (e.g. 1.1.1.1, 8.8.8.8)...',
  },
  {
    id: 'mac',
    label: 'MAC Address',
    placeholder: 'Enter device or router MAC / BSSID (e.g. AA:BB:CC:DD:EE:FF, 00-14-22-01-23-45)...',
  },
  {
    id: 'url',
    label: 'Web Link',
    placeholder: 'Paste a full web link (e.g. https://example.com/page)...',
  },
  {
    id: 'hash',
    label: 'File Hash',
    placeholder: 'Paste an MD5, SHA-1, or SHA-256 fingerprint...',
  },
];

export default function App() {
  const [isDark, setIsDark] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY_THEME);
      return saved ? saved === 'dark' : true;
    } catch {
      return true;
    }
  });

  const [authSession, setAuthSession] = useState<BurnerAuthSession | null>(null);
  const [terminatedNotice, setTerminatedNotice] = useState(false);
  const [showTerminateModal, setShowTerminateModal] = useState(false);
  const [terminateFromDownload, setTerminateFromDownload] = useState(false);
  const [terminating, setTerminating] = useState(false);

  const [activeView, setActiveView] = useState<WorkspaceView>('profiler');
  const [activeCategory, setActiveCategory] = useState<ProfilerCategory>('overview');
  const [toolsSection, setToolsSection] = useState<'directory' | 'helpers'>('directory');
  const [helperTab, setHelperTab] = useState<LabHelperTab>('ipcheck');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [gmpQuotaExceeded, setGmpQuotaExceeded] = useState(false);

  const [targetInput, setTargetInput] = useState('');
  const [selectedType, setSelectedType] = useState<'auto' | TargetType>('auto');
  const [showAdvancedParams, setShowAdvancedParams] = useState(false);
  const [advTargetName, setAdvTargetName] = useState('');
  const [advPreferredSite, setAdvPreferredSite] = useState('');
  const [advLocationHint, setAdvLocationHint] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<InvestigationResult | null>(null);
  const [resultsHistory, setResultsHistory] = useState<InvestigationResult[]>([]);

  const [dossiers, setDossiers] = useState<IntelligenceDossier[]>(() => [createDefaultDossier()]);
  const [activeDossierId, setActiveDossierId] = useState<string>(() => dossiers[0].id);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const scanAbortControllerRef = useRef<AbortController | null>(null);
  const [uploadedFiles, setUploadedFiles] = useState<UploadedEvidenceItem[]>([]);
  const uploadedFilesRef = useRef<UploadedEvidenceItem[]>([]);
  const [uploadingFiles, setUploadingFiles] = useState(false);
  const [scanningProgress, setScanningProgress] = useState<{
    current: number;
    total: number;
    fileName: string;
  } | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadNotice, setUploadNotice] = useState<string | null>(null);
  const [isDragOver, setIsDragOver] = useState(false);

  const [myIpTelemetry, setMyIpTelemetry] = useState<MyIpTelemetry | null>(null);
  const [loadingMyIp, setLoadingMyIp] = useState(false);
  const [headerTraces, setHeaderTraces] = useState<HeaderTraceResponse[]>([]);
  const [faceSearchQueries, setFaceSearchQueries] = useState<Record<string, string>>({});
  const [faceSearchingFileId, setFaceSearchingFileId] = useState<string | null>(null);
  const [faceSearchErrors, setFaceSearchErrors] = useState<Record<string, string>>({});

  const handleLabInvestigationCaptured = useCallback((data: InvestigationResult) => {
    setResultsHistory((prev) => {
      const key = `${data.detectedType}:${data.target.toLowerCase()}`;
      const filtered = prev.filter((r) => `${r.detectedType}:${r.target.toLowerCase()}` !== key);
      return [data, ...filtered].slice(0, 25);
    });
  }, []);

  const handleHeaderTraceCaptured = useCallback((trace: HeaderTraceResponse) => {
    setHeaderTraces((prev) => {
      const key = `${trace.from ?? ''}|${trace.hops.map((h) => h.ip).join(',')}`;
      const filtered = prev.filter(
        (t) => `${t.from ?? ''}|${t.hops.map((h) => h.ip).join(',')}` !== key
      );
      return [trace, ...filtered].slice(0, 15);
    });
  }, []);

  useEffect(() => {
    const onQuotaExceeded = () => setGmpQuotaExceeded(true);
    window.addEventListener('gmp-quota-exceeded', onQuotaExceeded);
    return () => window.removeEventListener('gmp-quota-exceeded', onQuotaExceeded);
  }, []);

  useEffect(() => {
    uploadedFilesRef.current = uploadedFiles;
  }, [uploadedFiles]);

  useEffect(() => {
    return () => {
      scanAbortControllerRef.current?.abort();
      for (const item of uploadedFilesRef.current) {
        if (item.previewUrl) URL.revokeObjectURL(item.previewUrl);
      }
    };
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', isDark);
    try {
      localStorage.setItem(STORAGE_KEY_THEME, isDark ? 'dark' : 'light');
    } catch {
      // ignore
    }
  }, [isDark]);

  // Persist dossiers strictly encrypted with AES-256-GCM while burner session is active
  useEffect(() => {
    if (!authSession) return;
    saveEncryptedBurnerVault(authSession.handle, dossiers, authSession.passphrase);
  }, [dossiers, authSession]);

  const handleAuthenticated = async (session: BurnerAuthSession) => {
    setTerminatedNotice(false);
    const loaded = await loadEncryptedBurnerVault<IntelligenceDossier[]>(
      session.handle,
      session.passphrase
    );
    if (loaded.found && loaded.data && Array.isArray(loaded.data) && loaded.data.length > 0) {
      setDossiers(loaded.data);
      setActiveDossierId(loaded.data[0].id);
    } else {
      const fresh = createDefaultDossier(session.handle);
      setDossiers([fresh]);
      setActiveDossierId(fresh.id);
    }
    setAuthSession(session);
  };

  const activeDossier = useMemo(
    () => dossiers.find((d) => d.id === activeDossierId) ?? dossiers[0],
    [dossiers, activeDossierId]
  );

  const autoDetectedType = useMemo(() => detectTargetTypeClient(targetInput), [targetInput]);

  const pinnedValues = useMemo(
    () => new Set(activeDossier.observables.map((o) => o.value)),
    [activeDossier.observables]
  );

  const updateActiveDossier = useCallback(
    (updater: (prev: IntelligenceDossier) => IntelligenceDossier) => {
      setDossiers((prevList) =>
        prevList.map((d) =>
          d.id === activeDossier.id
            ? {...updater(d), updatedAt: new Date().toISOString()}
            : d
        )
      );
    },
    [activeDossier.id]
  );

  const recordRevision = useCallback(
    (action: string, summary: string) => {
      const timestamp = new Date().toISOString();
      const actor = authSession?.handle ?? 'analyst';
      const revId = `rev-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      void computeSha256HexClient(`${revId}|${timestamp}|${actor}|${action}|${summary}`).then(
        (integrityHash) => {
          updateActiveDossier((prev) => ({
            ...prev,
            revisions: [
              {
                id: revId,
                timestamp,
                actor,
                action,
                summary,
                integrityHash,
              },
              ...(prev.revisions ?? []),
            ].slice(0, 100),
          }));
        }
      );
    },
    [authSession?.handle, updateActiveDossier]
  );

  const handleCheckMyIp = useCallback(async () => {
    if (!authSession) return;
    setLoadingMyIp(true);
    try {
      const res = await fetch('/api/osint/my-ip', {
        headers: {
          Authorization: `Bearer ${authSession.token}`,
        },
      });
      const raw = (await res.json()) as {
        sealed?: SealedAesPayload;
        error?: string;
      };
      if (res.status === 401) {
        setAuthSession(null);
        return;
      }
      if (!res.ok || !raw.sealed) {
        throw new Error(raw.error || 'Could not retrieve public IP telemetry.');
      }
      const data = await decryptTransportAes256<MyIpTelemetry>(
        raw.sealed,
        authSession.transportKeyBase64
      );
      setMyIpTelemetry(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to retrieve public IP.');
    } finally {
      setLoadingMyIp(false);
    }
  }, [authSession]);

  const runInvestigation = useCallback(
    async (target: string, explicitType?: TargetType) => {
      if (!authSession) return;
      const clean = target.trim();
      if (!clean) return;
      setTargetInput(clean);
      if (explicitType) setSelectedType(explicitType);
      setLoading(true);
      setError(null);
      setActiveView('profiler');

      const effectiveType = explicitType ?? detectTargetTypeClient(clean);
      let correlatedIps: string[] = [];
      if (effectiveType === 'mac') {
        const macHex = clean.toLowerCase().replace(/[^0-9a-f]/g, '');
        correlatedIps = Array.from(
          new Set(
            uploadedFilesRef.current
              .filter(
                (f) =>
                  f.targets.some(
                    (t) =>
                      t.type === 'mac' &&
                      t.value.toLowerCase().replace(/[^0-9a-f]/g, '') === macHex
                  ) || f.summary.toLowerCase().replace(/[^0-9a-f]/g, '').includes(macHex)
              )
              .flatMap((f) => f.targets.filter((t) => t.type === 'ip').map((t) => t.value))
          )
        ).slice(0, 5);
        if (!myIpTelemetry && !loadingMyIp) {
          void handleCheckMyIp();
        }
      }

      try {
        const res = await fetch('/api/osint/investigate', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authSession.token}`,
          },
          body: JSON.stringify({
            target: clean,
            ...(explicitType ? {type: explicitType} : {}),
            ...(correlatedIps.length > 0 ? {correlatedIps} : {}),
          }),
        });
        const raw = (await res.json()) as {
          sealed?: SealedAesPayload;
          error?: string;
        };
        if (res.status === 401) {
          setAuthSession(null);
          return;
        }
        if (!res.ok || !raw.sealed) {
          throw new Error(raw.error || 'Could not look up that target.');
        }

        const data = await decryptTransportAes256<InvestigationResult>(
          raw.sealed,
          authSession.transportKeyBase64
        );
        setResult(data);
        setResultsHistory((prev) => {
          const key = `${data.detectedType}:${data.target.toLowerCase()}`;
          return [
            data,
            ...prev.filter((r) => `${r.detectedType}:${r.target.toLowerCase()}` !== key),
          ].slice(0, 25);
        });
        setActiveCategory((prevCat) => {
          if (prevCat === 'overview') return prevCat;
          if (
            (data.detectedType === 'username' && (prevCat === 'username' || prevCat === 'social')) ||
            ((data.detectedType === 'domain' || data.detectedType === 'url' || data.detectedType === 'ip' || data.detectedType === 'mac') &&
              prevCat === 'domain_ip') ||
            (data.detectedType === 'email' && prevCat === 'email')
          ) {
            return prevCat;
          }
          return 'overview';
        });

        updateActiveDossier((prev) => ({
          ...prev,
          primaryTarget: data.target,
          primaryType: data.detectedType,
          pivotHistory: [
            {target: data.target, type: data.detectedType, timestamp: data.timestamp},
            ...prev.pivotHistory.filter((p) => p.target !== data.target),
          ].slice(0, 25),
        }));
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to run search.');
      } finally {
        setLoading(false);
      }
    },
    [authSession, updateActiveDossier, handleCheckMyIp, myIpTelemetry, loadingMyIp]
  );

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    let query = targetInput.trim();
    if (advTargetName.trim()) {
      query = `${advTargetName.trim()} ${query}`.trim();
    }
    if (advPreferredSite.trim()) {
      const siteClean = advPreferredSite.trim().replace(/^https?:\/\//, '').replace(/\/$/, '');
      query = `${query} site:${siteClean}`.trim();
    }
    if (advLocationHint.trim()) {
      query = `${query} (${advLocationHint.trim()})`;
    }
    if (!query) return;
    runInvestigation(query, selectedType === 'auto' ? undefined : selectedType);
  };

  const dedupedFileTargets = useMemo(() => {
    const map = new Map<string, ExtractedFileTarget>();
    const rank = {high: 0, medium: 1, low: 2};
    for (const file of uploadedFiles) {
      for (const target of file.targets) {
        const key = `${target.type}:${target.value.toLowerCase()}`;
        const existing = map.get(key);
        if (!existing || rank[target.confidence] < rank[existing.confidence]) {
          map.set(key, target);
        }
      }
    }
    return Array.from(map.values()).sort((a, b) => {
      const aHash = a.type === 'hash' ? 1 : 0;
      const bHash = b.type === 'hash' ? 1 : 0;
      if (aHash !== bHash) return aHash - bHash;
      return rank[a.confidence] - rank[b.confidence];
    });
  }, [uploadedFiles]);

  const handleCancelFileScan = useCallback(() => {
    if (scanAbortControllerRef.current) {
      scanAbortControllerRef.current.abort();
      scanAbortControllerRef.current = null;
    }
    setUploadingFiles(false);
    setScanningProgress(null);
    setUploadNotice('File scan cancelled.');
  }, []);

  const processUploadedFiles = useCallback(
    async (filesInput: FileList | File[]) => {
      if (!authSession) return;
      const files = Array.from(filesInput);
      if (files.length === 0) return;

      scanAbortControllerRef.current?.abort();
      const controller = new AbortController();
      scanAbortControllerRef.current = controller;

      setUploadingFiles(true);
      setUploadError(null);
      setUploadNotice(null);

      const newlyAdded: UploadedEvidenceItem[] = [];
      const errors: string[] = [];
      const batchTargets: ExtractedFileTarget[] = [];
      const pulledFaceTargets: Array<{target: string; type?: TargetType}> = [];

      for (let idx = 0; idx < files.length; idx += 1) {
        if (controller.signal.aborted) break;
        const file = files[idx];
        setScanningProgress({
          current: idx + 1,
          total: files.length,
          fileName: file.name || 'screenshot.png',
        });

        if (file.size === 0 || file.size > MAX_UPLOAD_BYTES) {
          errors.push(`${file.name}: file must be between 1 byte and 10 MB.`);
          continue;
        }
        try {
          const dataBase64 = await readFileAsDataBase64(file);
          if (controller.signal.aborted) break;

          const res = await fetch('/api/osint/analyze-file', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${authSession.token}`,
            },
            signal: controller.signal,
            body: JSON.stringify({
              fileName: file.name || 'screenshot.png',
              mimeType: file.type || 'application/octet-stream',
              dataBase64,
            }),
          });
          if (controller.signal.aborted) break;

          const raw = (await res.json()) as {
            sealed?: SealedAesPayload;
            error?: string;
          };
          if (res.status === 401) {
            setAuthSession(null);
            setUploadingFiles(false);
            setScanningProgress(null);
            return;
          }
          if (!res.ok || !raw.sealed) {
            let errMsg = raw.error || `Could not scan ${file.name}.`;
            if (errMsg.includes('429') || errMsg.includes('Quota exceeded') || errMsg.includes('RESOURCE_EXHAUSTED')) {
              errMsg = 'Gemini AI free tier daily limit reached (20 requests/day). Upgrading to a billing-enabled key in Settings > Secrets unlocks higher quotas. Local offline forensics remain active.';
            }
            throw new Error(errMsg);
          }

          let analysis = await decryptTransportAes256<FileAnalysisResult>(
            raw.sealed,
            authSession.transportKeyBase64
          );
          if (controller.signal.aborted) break;

          if (
            file.type.startsWith('image/') ||
            /\.(jpe?g|png|webp|tiff?)$/i.test(file.name)
          ) {
            try {
              const localMeta = await inspectImageFileClient(file);
              const existingLocations = [...(analysis.locationClues ?? [])];
              if (
                localMeta.gps &&
                !existingLocations.some(
                  (l) => typeof l.lat === 'number' && typeof l.lng === 'number'
                )
              ) {
                existingLocations.unshift({
                  label: `Extracted EXIF GPS: ${localMeta.gps.lat.toFixed(6)}, ${localMeta.gps.lng.toFixed(6)}${
                    localMeta.gps.altitude !== undefined ? ` (${localMeta.gps.altitude}m alt)` : ''
                  }`,
                  source: `Image EXIF Metadata (${file.name})`,
                  lat: localMeta.gps.lat,
                  lng: localMeta.gps.lng,
                });
              }
              const mergedExifTags = [...(analysis.exifTags ?? [])];
              for (const tag of localMeta.exifTags) {
                if (!mergedExifTags.some((t) => t.tag === tag.tag)) {
                  mergedExifTags.push(tag);
                }
              }
              analysis = {
                ...analysis,
                ...(mergedExifTags.length > 0 ? {exifTags: mergedExifTags} : {}),
                ...(existingLocations.length > 0 ? {locationClues: existingLocations} : {}),
              };
            } catch {
              // ignore client metadata parse error; server analysis still applies
            }
          }
          if (controller.signal.aborted) break;

          const previewUrl =
            file.type.startsWith('image/') || analysis.mimeType.startsWith('image/')
              ? URL.createObjectURL(file)
              : undefined;
          newlyAdded.push({
            ...analysis,
            id: `file-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
            previewUrl,
          });
          batchTargets.push(...analysis.targets);
          for (const face of analysis.faceRecognition?.faces ?? []) {
            for (const match of face.pulledResults ?? []) {
              if (match.pivotTarget) {
                pulledFaceTargets.push({target: match.pivotTarget, type: match.pivotType});
              }
            }
          }
        } catch (err) {
          if (
            controller.signal.aborted ||
            (err instanceof Error && err.name === 'AbortError')
          ) {
            break;
          }
          errors.push(
            err instanceof Error ? err.message : `Failed to analyze ${file.name}.`
          );
        }
      }

      if (scanAbortControllerRef.current === controller) {
        scanAbortControllerRef.current = null;
      }

      if (newlyAdded.length > 0) {
        setUploadedFiles((prev) => [...newlyAdded, ...prev]);
      }
      if (errors.length > 0 && !controller.signal.aborted) {
        setUploadError(errors.join(' '));
      }
      setUploadingFiles(false);
      setScanningProgress(null);

      if (!controller.signal.aborted && (batchTargets.length > 0 || pulledFaceTargets.length > 0)) {
        const rank = {high: 0, medium: 1, low: 2};
        const nonHash = batchTargets
          .filter((t) => t.type !== 'hash')
          .sort((a, b) => rank[a.confidence] - rank[b.confidence]);
        if (nonHash[0]) {
          runInvestigation(nonHash[0].value, nonHash[0].type);
        } else if (pulledFaceTargets[0]) {
          runInvestigation(pulledFaceTargets[0].target, pulledFaceTargets[0].type);
        } else if (batchTargets[0]) {
          runInvestigation(batchTargets[0].value, batchTargets[0].type);
        }
      }
    },
    [authSession, runInvestigation]
  );

  useEffect(() => {
    if (!authSession) return;
    const handlePaste = (e: ClipboardEvent) => {
      const items = e.clipboardData?.items;
      const pastedFiles: File[] = [];
      if (items) {
        for (let i = 0; i < items.length; i += 1) {
          const item = items[i];
          if (item.kind === 'file') {
            const f = item.getAsFile();
            if (f) pastedFiles.push(f);
          }
        }
      }
      if (pastedFiles.length === 0 && e.clipboardData?.files?.length) {
        for (let i = 0; i < e.clipboardData.files.length; i += 1) {
          pastedFiles.push(e.clipboardData.files[i]);
        }
      }
      if (pastedFiles.length > 0) {
        e.preventDefault();
        void processUploadedFiles(pastedFiles);
      }
    };
    window.addEventListener('paste', handlePaste);
    return () => window.removeEventListener('paste', handlePaste);
  }, [authSession, processUploadedFiles]);

  const handleRemoveUploadedFile = (id: string) => {
    setUploadedFiles((prev) => {
      const target = prev.find((f) => f.id === id);
      if (target?.previewUrl) URL.revokeObjectURL(target.previewUrl);
      return prev.filter((f) => f.id !== id);
    });
  };

  const handleClearUploadedFiles = () => {
    scanAbortControllerRef.current?.abort();
    scanAbortControllerRef.current = null;
    setUploadingFiles(false);
    setScanningProgress(null);
    setUploadedFiles((prev) => {
      for (const f of prev) {
        if (f.previewUrl) URL.revokeObjectURL(f.previewUrl);
      }
      return [];
    });
    setUploadError(null);
    setUploadNotice(null);
  };

  const isVaultFrozen = Boolean(
    activeDossier.accessControl?.isLocked ||
      activeDossier.accessControl?.accessMode === 'read_only'
  );

  const handlePinObservable = (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => {
    if (isVaultFrozen) {
      setError('Active Intel Vault case is locked or read-only. Unlock or switch access mode in Intel Vault to modify observables.');
      return;
    }
    const alreadyExists = activeDossier.observables.some((o) => o.value === obs.value);
    if (alreadyExists) {
      updateActiveDossier((prev) => ({
        ...prev,
        observables: prev.observables.filter((o) => o.value !== obs.value),
      }));
      recordRevision('OBSERVABLE_REMOVED', `Removed ${obs.type}: ${obs.value}`);
      return;
    }

    const newId = `obs-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const addedAt = new Date().toISOString();
    const newObs: PinnedObservable = {
      ...obs,
      id: newId,
      addedAt,
      sourceAttribution: obs.sourceAttribution ?? obs.sourceTarget,
      reliabilityTier: obs.reliabilityTier ?? 'B2',
    };

    updateActiveDossier((prev) => ({
      ...prev,
      observables: [newObs, ...prev.observables],
    }));

    void computeObservableIntegrityHash(newObs).then((sha256Integrity) => {
      updateActiveDossier((prev) => ({
        ...prev,
        observables: prev.observables.map((o) =>
          o.id === newId ? {...o, sha256Integrity} : o
        ),
      }));
    });
    recordRevision('OBSERVABLE_PINNED', `Pinned ${obs.type}: ${obs.value} (${obs.relation})`);
  };

  const handleAddCustomLink = (link: Omit<CustomGraphLink, 'id'>) => {
    if (isVaultFrozen) {
      setError('Active Intel Vault case is locked or read-only. Unlock or switch access mode in Intel Vault to add Nexus links.');
      return;
    }
    updateActiveDossier((prev) => ({
      ...prev,
      customLinks: [...prev.customLinks, {...link, id: `lnk-${Date.now()}`}],
    }));
    recordRevision(
      'NEXUS_LINK_ADDED',
      `Linked "${link.sourceLabel}" —[${link.relation}]→ "${link.targetLabel}"`
    );
  };

  const handleUpdateCheck = (toolId: string, status: FrameworkCheckStatus, note?: string) => {
    if (isVaultFrozen) return;
    updateActiveDossier((prev) => ({
      ...prev,
      frameworkChecks: {
        ...prev.frameworkChecks,
        [toolId]: {status, note},
      },
    }));
  };

  const handleImportOpencore = useCallback(
    (parsed: ParsedOpencoreImport) => {
      if (isVaultFrozen) {
        setError('Active Intel Vault case is locked or read-only. Unlock before importing OpenCore records.');
        return;
      }
      const now = new Date().toISOString();
      const existingValues = new Set(
        activeDossier.observables.map((o) => o.value.toLowerCase())
      );
      const freshItems: PinnedObservable[] = [];

      for (const item of parsed.observables) {
        if (existingValues.has(item.value.toLowerCase())) continue;
        existingValues.add(item.value.toLowerCase());
        freshItems.push({
          id: `obs-imp-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          value: item.value,
          type: item.type,
          relation: item.relation,
          sourceTarget: parsed.format,
          addedAt: now,
          sourceAttribution: item.sourceAttribution,
          reliabilityTier: item.reliabilityTier,
        });
      }

      if (freshItems.length > 0 || parsed.importedTitle || parsed.importedNotes) {
        updateActiveDossier((prev) => ({
          ...prev,
          title:
            prev.title === 'My Search Notes' && parsed.importedTitle
              ? parsed.importedTitle
              : prev.title,
          summaryNotes:
            !prev.summaryNotes.trim() && parsed.importedNotes
              ? parsed.importedNotes
              : prev.summaryNotes,
          observables: [...freshItems, ...prev.observables],
        }));

        for (const obs of freshItems) {
          void computeObservableIntegrityHash(obs).then((sha256Integrity) => {
            updateActiveDossier((prev) => ({
              ...prev,
              observables: prev.observables.map((o) =>
                o.id === obs.id ? {...o, sha256Integrity} : o
              ),
            }));
          });
        }
        recordRevision(
          'OPENCORE_IMPORTED',
          `Imported ${freshItems.length} observable(s) via ${parsed.format}`
        );
      }
    },
    [activeDossier.observables, isVaultFrozen, recordRevision, updateActiveDossier]
  );

  const handleCustomFaceSearch = useCallback(
    async (fileId: string, queryText: string, fileName: string) => {
      if (!authSession) return;
      const clean = queryText.trim();
      if (clean.length < 2) return;

      setFaceSearchingFileId(fileId);
      setFaceSearchErrors((prev) => {
        const next = {...prev};
        delete next[fileId];
        return next;
      });

      try {
        const res = await fetch('/api/osint/face-search', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authSession.token}`,
          },
          body: JSON.stringify({query: clean, fileName}),
        });
        const raw = (await res.json()) as {
          sealed?: SealedAesPayload;
          error?: string;
        };
        if (res.status === 401) {
          setAuthSession(null);
          return;
        }
        if (!res.ok || !raw.sealed) {
          throw new Error(raw.error || 'Face search failed.');
        }

        const data = await decryptTransportAes256<{
          pulledResults: FaceWebMatch[];
          searchQueriesUsed: string[];
        }>(raw.sealed, authSession.transportKeyBase64);

        setUploadedFiles((prev) =>
          prev.map((item) => {
            if (item.id !== fileId) return item;
            const existingRec: FaceRecognitionIntel = item.faceRecognition ?? {
              facesDetected: 1,
              visualPerceptualHash: item.sha256.slice(0, 16),
              faces: [
                {
                  id: 'manual-face-1',
                  label: clean,
                  confidence: 'medium',
                  reverseSearchLinks: [],
                },
              ],
            };
            const firstFace = existingRec.faces[0];
            const existingMatches = firstFace?.pulledResults ?? [];
            const seenUrls = new Set(existingMatches.map((m) => m.url));
            const mergedMatches = [
              ...data.pulledResults.filter((m) => !seenUrls.has(m.url)),
              ...existingMatches,
            ].slice(0, 24);
            const mergedQueries = Array.from(
              new Set([
                ...(data.searchQueriesUsed ?? []),
                ...(firstFace?.searchQueriesUsed ?? []),
              ])
            ).slice(0, 6);

            return {
              ...item,
              faceRecognition: {
                ...existingRec,
                autoSearchedAt: new Date().toISOString(),
                faces: existingRec.faces.map((f, idx) =>
                  idx === 0
                    ? {
                        ...f,
                        pulledResults: mergedMatches,
                        searchQueriesUsed: mergedQueries,
                      }
                    : f
                ),
              },
            };
          })
        );
      } catch (err) {
        setFaceSearchErrors((prev) => ({
          ...prev,
          [fileId]: err instanceof Error ? err.message : 'Face search failed.',
        }));
      } finally {
        setFaceSearchingFileId((current) => (current === fileId ? null : current));
      }
    },
    [authSession]
  );

  const handleDownloadReport = () => {
    const md = exportDossierMarkdown(activeDossier, {
      activeResult: result,
      resultsHistory,
      uploadedFiles,
      headerTraces,
      myIpTelemetry,
    });
    const slug = activeDossier.title.toLowerCase().replace(/[^a-z0-9]+/g, '-') || 'report';
    const blob = new Blob([md], {type: 'text/markdown'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${slug}.md`;
    a.click();
    URL.revokeObjectURL(url);

    setTerminateFromDownload(true);
    setShowTerminateModal(true);
  };

  const handleDownloadHtmlReport = () => {
    const html = exportDossierHtmlReport(activeDossier, {
      activeResult: result,
      resultsHistory,
      uploadedFiles,
      headerTraces,
      myIpTelemetry,
    });
    const slug = activeDossier.title.toLowerCase().replace(/[^a-z0-9]+/g, '-') || 'case-file';
    const blob = new Blob([html], {type: 'text/html'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${slug}-case-file.html`;
    a.click();
    URL.revokeObjectURL(url);

    setTerminateFromDownload(true);
    setShowTerminateModal(true);
  };

  const handleTerminateAllRecords = async () => {
    setTerminating(true);
    if (authSession) {
      try {
        await fetch('/api/auth/burner/terminate', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${authSession.token}`,
          },
        });
      } catch {
        // Proceed with full local memory/vault wipe even if network already disconnected
      }
    }

    scanAbortControllerRef.current?.abort();
    scanAbortControllerRef.current = null;
    terminateAllLocalRecords();
    for (const item of uploadedFilesRef.current) {
      if (item.previewUrl) URL.revokeObjectURL(item.previewUrl);
    }
    setUploadedFiles([]);
    setUploadError(null);
    setUploadNotice(null);
    setUploadingFiles(false);
    setScanningProgress(null);
    setMyIpTelemetry(null);
    setLoadingMyIp(false);
    setHeaderTraces([]);
    setFaceSearchQueries({});
    setFaceSearchingFileId(null);
    setFaceSearchErrors({});
    const cleanDossier = createDefaultDossier();
    setDossiers([cleanDossier]);
    setActiveDossierId(cleanDossier.id);
    setResult(null);
    setResultsHistory([]);
    setTargetInput('');
    setError(null);
    setActiveCategory('overview');
    setActiveView('profiler');
    setShowTerminateModal(false);
    setTerminating(false);
    setTerminatedNotice(true);
    setAuthSession(null);
  };

  const handleCreateDossier = (title: string) => {
    const now = new Date().toISOString();
    const created: IntelligenceDossier = {
      id: `case-${Date.now()}`,
      title,
      tlp: 'TLP:GREEN',
      primaryTarget: result?.target ?? targetInput,
      primaryType: result?.detectedType ?? autoDetectedType,
      summaryNotes: '',
      createdAt: now,
      updatedAt: now,
      observables: [],
      customLinks: [],
      frameworkChecks: {},
      pivotHistory: [],
      revisions: [],
      accessControl: {
        accessMode: 'open_session',
        authorizedInvestigator: authSession?.handle ?? 'burner-session',
        isLocked: false,
      },
    };
    setDossiers((prev) => [created, ...prev]);
    setActiveDossierId(created.id);
  };

  const handleDeleteDossier = (id: string) => {
    setDossiers((prev) => {
      const next = prev.filter((d) => d.id !== id);
      if (next.length === 0) {
        const fallback = createDefaultDossier();
        setActiveDossierId(fallback.id);
        return [fallback];
      }
      if (activeDossierId === id) {
        setActiveDossierId(next[0].id);
      }
      return next;
    });
  };

  const uploadedLocationMarkers = useMemo<OsintMapMarker[]>(() => {
    const markers: OsintMapMarker[] = [];
    for (const file of uploadedFiles) {
      for (const loc of file.locationClues ?? []) {
        if (typeof loc.lat === 'number' && typeof loc.lng === 'number') {
          markers.push({
            id: `${file.id}-${loc.lat}-${loc.lng}`,
            title: file.fileName,
            subtitle: [loc.label, ...(file.deviceClues?.slice(0, 1) ?? [])].join(' · '),
            kind: 'exif',
            lat: loc.lat,
            lng: loc.lng,
          });
        }
      }
    }
    return markers;
  }, [uploadedFiles]);

  if (!authSession) {
    return (
      <BurnerAuthScreen
        isDark={isDark}
        terminatedNotice={terminatedNotice}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#0B0F17] text-slate-900 dark:text-slate-100 flex flex-col">
      {gmpQuotaExceeded && (
        <div className="bg-amber-50 border-b border-amber-200 text-amber-900 px-4 py-2.5 text-xs md:text-sm text-center sticky top-0 z-50 shadow-sm">
          <span>
            Google Maps Platform quota reached. If you are the app owner, visit{' '}
            <a
              href="https://developers.google.com/maps/ai/ai-studio?utm_campaign=gmp_mcp_codeassist_v1_aistudio#quota_exceeded_errors"
              target="_blank"
              rel="noopener noreferrer"
              className="underline font-semibold text-amber-950 hover:text-amber-800"
            >
              maps developer site
            </a>{' '}
            for instructions to update your account.
          </span>
        </div>
      )}
      {/* Top Bar: 3 clean zones */}
      <header className="sticky top-0 z-30 h-14 px-4 lg:px-6 bg-white/95 dark:bg-[#0B0F17]/95 backdrop-blur border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-6">
        <div className="flex items-center gap-3 shrink-0">
          <button
            onClick={() => setMobileNavOpen((o) => !o)}
            aria-label="Toggle categories menu"
            className="lg:hidden p-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300"
          >
            {mobileNavOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
          </button>
          <a
            href="#search"
            onClick={(e) => {
              e.preventDefault();
              setActiveView('profiler');
              setActiveCategory('overview');
            }}
            className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0"
          >
            FindMe
          </a>
        </div>

        <nav className="hidden md:flex items-center gap-6 text-sm font-medium">
          {(
            [
              ['profiler', 'Executive Dossier (All-In-One)'],
              ['graph', 'Nexus Graph'],
              ['global', 'Global Intel'],
              ['dossiers', 'Intel Vault'],
              ['framework', 'OSINT Lab'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              onClick={() => setActiveView(id)}
              className={`py-4 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                activeView === id
                  ? 'border-blue-600 dark:border-blue-400 text-slate-900 dark:text-slate-100'
                  : 'border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </nav>

        <div className="flex items-center gap-3 shrink-0">
          <span className="hidden lg:inline-flex items-center gap-1.5 text-xs font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
            <Lock className="w-3.5 h-3.5 text-emerald-500" />
            <span>{authSession.handle}</span>
          </span>
          <button
            onClick={handleDownloadHtmlReport}
            className="px-4 py-2 text-xs font-semibold rounded-lg bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0"
          >
            Download Full Report
          </button>
          <button
            onClick={() => {
              setTerminateFromDownload(false);
              setShowTerminateModal(true);
            }}
            title="Terminate session & wipe all records"
            className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:text-red-600 dark:hover:text-red-400 hover:border-red-300 dark:hover:border-red-800 transition-colors shrink-0"
            aria-label="Terminate all records"
          >
            <Trash2 className="w-4 h-4" />
          </button>
        </div>
      </header>

      {/* Main Workspace */}
      <div className="flex-1 flex max-w-[1320px] w-full mx-auto">
        {/* Master Outline Sidebar: Continuous Single Product Sections */}
        <aside
          className={`${
            mobileNavOpen ? 'fixed inset-y-14 left-0 z-20 block' : 'hidden'
          } lg:block w-64 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D121C] p-4`}
        >
          {result && activeView === 'profiler' ? (
            <div className="space-y-4">
              <div className="p-2.5 rounded-lg bg-blue-50/80 dark:bg-blue-950/40 border border-blue-200/80 dark:border-blue-900/50">
                <div className="text-[11px] font-mono font-semibold uppercase tracking-wider text-blue-700 dark:text-blue-300">
                  Master Outline
                </div>
                <div className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                  1-Page Unified Case File
                </div>
              </div>

              <div className="space-y-1 text-xs">
                {[
                  { id: 'fact-sheet', label: 'Executive Fact Sheet', icon: UserCheck },
                  { id: 'holdings-assets', label: 'Holdings & Net Worth', icon: CreditCard },
                  { id: 'verified-footprint', label: 'Verified Accounts', icon: Globe },
                  { id: 'location-hq', label: 'Base Location & Geo', icon: MapPin },
                  { id: 'threat-telemetry', label: 'Trust & Threat Telemetry', icon: Shield },
                  { id: 'verity-facts', label: 'Facts vs Assumptions', icon: Scale },
                  { id: 'oracle-assets', label: 'Corporate & Asset Links', icon: Building2 },
                  { id: 'chronos-timeline', label: 'Milestone Timeline', icon: Clock },
                  { id: 'web-mentions', label: 'Open Web Mentions', icon: Search },
                ].map((sec) => {
                  const Icon = sec.icon;
                  return (
                    <button
                      key={sec.id}
                      type="button"
                      onClick={() => {
                        setMobileNavOpen(false);
                        const el = document.getElementById(sec.id);
                        if (el) {
                          el.scrollIntoView({ behavior: 'smooth', block: 'start' });
                        }
                      }}
                      className="w-full text-left px-3 py-2 rounded-lg flex items-center gap-2.5 font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/60 transition-colors"
                    >
                      <Icon className="w-3.5 h-3.5 text-blue-500 shrink-0" />
                      <span className="truncate">{sec.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ) : (
            <div>
              <div className="px-3 mb-2 text-xs font-medium text-slate-500 dark:text-slate-400">
                Target Categories
              </div>
              <div className="space-y-1">
                {CORE_CATEGORIES.map((cat) => {
                  const Icon = cat.icon;
                  const isActive = activeView === 'profiler' && activeCategory === cat.id;
                  return (
                    <button
                      key={cat.id}
                      onClick={() => {
                        setActiveCategory(cat.id);
                        setActiveView('profiler');
                        setMobileNavOpen(false);
                        if (cat.id === 'username' && result?.detectedType !== 'username') {
                          setSelectedType('username');
                        } else if (cat.id === 'email' && result?.detectedType !== 'email') {
                          setSelectedType('email');
                        } else if (
                          cat.id === 'domain_ip' &&
                          result?.detectedType !== 'domain' &&
                          result?.detectedType !== 'ip'
                        ) {
                          setSelectedType('domain');
                        }
                      }}
                      className={`w-full text-left px-3 py-2.5 rounded-lg flex items-center gap-2.5 text-sm font-medium transition-colors ${
                        isActive
                          ? 'bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300'
                          : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/60'
                      }`}
                    >
                      <Icon className="w-4 h-4 shrink-0" />
                      <span className="truncate">{cat.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </aside>

        {/* Main Content Area */}
        <main className="flex-1 min-w-0 p-5 lg:p-8 space-y-6">
          {/* Mobile View Switcher */}
          <div className="flex md:hidden items-center gap-1 p-1 rounded-xl bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-x-auto">
            {(
              [
                ['profiler', 'Executive Dossier'],
                ['graph', 'Nexus'],
                ['global', 'Global'],
                ['dossiers', 'Intel Vault'],
                ['framework', 'OSINT Lab'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                onClick={() => setActiveView(id)}
                className={`px-3 py-1.5 text-xs font-semibold rounded-lg whitespace-nowrap shrink-0 ${
                  activeView === id
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {/* One Big Friendly Search Box + Clear Type Chooser + Device File/Screenshot Upload */}
          <section
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragOver(true);
            }}
            onDragLeave={(e) => {
              if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
                setIsDragOver(false);
              }
            }}
            onDrop={(e) => {
              e.preventDefault();
              setIsDragOver(false);
              if (e.dataTransfer.files?.length) {
                void processUploadedFiles(e.dataTransfer.files);
              }
            }}
            className={`rounded-xl border transition-colors bg-white dark:bg-slate-900/60 p-5 space-y-4 ${
              isDragOver
                ? 'border-blue-500 ring-2 ring-blue-500/20'
                : 'border-slate-200 dark:border-slate-800'
            }`}
          >
            <div className="flex items-center justify-between gap-3">
              <h1 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                1. Type what you know, or upload screenshots &amp; files from your device
              </h1>
              <button
                onClick={() => setIsDark((d) => !d)}
                aria-label={isDark ? 'Switch to light theme' : 'Switch to dark theme'}
                className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                title={isDark ? 'Light mode' : 'Dark mode'}
              >
                {isDark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
              </button>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-1.5 p-1 rounded-xl bg-slate-100 dark:bg-slate-950/70 w-fit">
                {SEARCH_TYPE_OPTIONS.map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setSelectedType(opt.id)}
                    className={`px-3 py-1.5 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 ${
                      selectedType === opt.id
                        ? 'bg-white dark:bg-slate-800 text-blue-600 dark:text-blue-400 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => setShowAdvancedParams((s) => !s)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              >
                <span>{showAdvancedParams ? 'Hide Advanced Filters' : '+ Advanced Target Filters (Name, Site, Location)'}</span>
              </button>
            </div>

            {showAdvancedParams && (
              <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                <div>
                  <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Target Real Name / Alias
                  </label>
                  <input
                    type="text"
                    value={advTargetName}
                    onChange={(e) => setAdvTargetName(e.target.value)}
                    placeholder="e.g. Elon Musk, John Doe"
                    className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Preferred Site / Platform
                  </label>
                  <input
                    type="text"
                    value={advPreferredSite}
                    onChange={(e) => setAdvPreferredSite(e.target.value)}
                    placeholder="e.g. instagram.com, github.com, x.com"
                    className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Location / Context Hint
                  </label>
                  <input
                    type="text"
                    value={advLocationHint}
                    onChange={(e) => setAdvLocationHint(e.target.value)}
                    placeholder="e.g. Austin TX, Developer, Creator"
                    className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                  />
                </div>
              </div>
            )}

            <form onSubmit={handleFormSubmit} className="flex flex-col sm:flex-row gap-3">
              <div className="relative flex-1">
                <Search className="w-5 h-5 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={targetInput}
                  onChange={(e) => setTargetInput(e.target.value)}
                  placeholder={
                    SEARCH_TYPE_OPTIONS.find((o) => o.id === selectedType)?.placeholder ??
                    'Type anything...'
                  }
                  className="w-full pl-11 pr-4 py-3 text-sm rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/70 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                />
              </div>

              <input
                ref={fileInputRef}
                type="file"
                multiple
                accept="image/*,.pdf,.txt,.log,.eml,.csv,.json,.xml,.html,.htm,.md,.yaml,.yml,.conf"
                onChange={(e) => {
                  if (e.target.files?.length) {
                    void processUploadedFiles(e.target.files);
                  }
                  e.target.value = '';
                }}
                className="hidden"
              />

              <div className="flex items-center gap-2.5 shrink-0">
                {uploadingFiles ? (
                  <button
                    type="button"
                    onClick={handleCancelFileScan}
                    className="px-4 py-3 text-sm font-semibold rounded-xl border border-red-300 dark:border-red-800 bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300 hover:bg-red-100 dark:hover:bg-red-900/50 transition-colors flex items-center gap-2 whitespace-nowrap shrink-0"
                  >
                    <X className="w-4 h-4" />
                    <span>Cancel Scan</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="px-4 py-3 text-sm font-semibold rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/80 text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors flex items-center gap-2 whitespace-nowrap shrink-0"
                  >
                    <Upload className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                    <span>Upload File / Screenshot</span>
                  </button>
                )}

                <button
                  type="submit"
                  disabled={loading || !targetInput.trim()}
                  className="px-7 py-3 text-sm font-semibold rounded-xl bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
                >
                  {loading ? 'Searching…' : 'Search'}
                </button>
              </div>
            </form>

            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <Camera className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                <span>
                  Drag &amp; drop screenshots, PDFs, emails, or logs here — or press Ctrl+V (Cmd+V on Mac) to paste a screenshot. Keep adding files until you find the target.
                </span>
              </span>
              {targetInput.trim() && (
                <span>
                  {selectedType === 'auto'
                    ? `Auto-detected ${FRIENDLY_DETECTED[autoDetectedType].toLowerCase()}: `
                    : `Searching as ${FRIENDLY_DETECTED[selectedType].toLowerCase()}: `}
                  <span className="font-mono text-slate-800 dark:text-slate-200">
                    {targetInput.trim()}
                  </span>
                </span>
              )}
            </div>
          </section>

          {/* Uploaded Evidence & Clues Found Across Files */}
          {(uploadedFiles.length > 0 || uploadingFiles || uploadError || uploadNotice) && (
            <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Uploaded Files &amp; Clues Found ({uploadedFiles.length} file{uploadedFiles.length === 1 ? '' : 's'}, {dedupedFileTargets.length} clue{dedupedFileTargets.length === 1 ? '' : 's'})
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Click Hunt Target on any clue below, or keep uploading more screenshots and files until FindMe locks onto the target.
                  </p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {uploadingFiles ? (
                    <button
                      type="button"
                      onClick={handleCancelFileScan}
                      className="px-3 py-1.5 text-xs font-semibold rounded-lg border border-red-300 dark:border-red-800 bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300 hover:bg-red-100 dark:hover:bg-red-900/50 inline-flex items-center gap-1"
                    >
                      <X className="w-3.5 h-3.5" />
                      <span>Cancel Scan</span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      + Add More Files
                    </button>
                  )}
                  {uploadedFiles.length > 0 && (
                    <button
                      type="button"
                      onClick={handleClearUploadedFiles}
                      className="px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:text-red-600 dark:hover:text-red-400 hover:border-red-300 dark:hover:border-red-800"
                    >
                      Clear Files
                    </button>
                  )}
                </div>
              </div>

              {uploadingFiles && (
                <div className="p-3 rounded-lg border border-blue-200 dark:border-blue-900/50 bg-blue-50/70 dark:bg-blue-950/30 text-xs text-blue-700 dark:text-blue-300 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <div className="w-4 h-4 rounded-full border-2 border-blue-500 border-t-transparent animate-spin shrink-0" />
                    <span className="truncate">
                      {scanningProgress
                        ? `Scanning file ${scanningProgress.current} of ${scanningProgress.total} (${scanningProgress.fileName})…`
                        : 'Scanning uploaded file(s) for usernames, domains, emails, IP addresses, and links…'}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={handleCancelFileScan}
                    className="px-2.5 py-1 text-[11px] font-semibold rounded-md border border-red-300 dark:border-red-800 bg-white/80 dark:bg-slate-900 text-red-700 dark:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/50 shrink-0"
                  >
                    Cancel Scan
                  </button>
                </div>
              )}

              {uploadNotice && !uploadingFiles && (
                <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/40 text-xs text-slate-600 dark:text-slate-300 flex items-center justify-between gap-2">
                  <span>{uploadNotice}</span>
                  <button
                    type="button"
                    onClick={() => setUploadNotice(null)}
                    aria-label="Dismiss notice"
                    className="p-0.5 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}

              {uploadError && (
                <div className="p-3 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300 flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{uploadError}</span>
                </div>
              )}

              {uploadedFiles.length > 0 && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {uploadedFiles.map((file) => {
                    const crossMatches = file.faceRecognition?.visualPerceptualHash
                      ? uploadedFiles
                          .filter(
                            (other) =>
                              other.id !== file.id &&
                              other.faceRecognition?.visualPerceptualHash
                          )
                          .map((other) => ({
                            matchedFileName: other.fileName,
                            similarityScore: computeHashSimilarity(
                              file.faceRecognition?.visualPerceptualHash,
                              other.faceRecognition?.visualPerceptualHash
                            ),
                          }))
                          .filter((m) => m.similarityScore >= 75)
                      : [];

                    return (
                      <div
                        key={file.id}
                        className="p-3.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white/70 dark:bg-slate-900/60 shadow-sm flex flex-col gap-3"
                      >
                        <div className="flex items-start gap-3">
                          {file.previewUrl ? (
                            <img
                              src={file.previewUrl}
                              alt={file.fileName}
                              className="w-14 h-14 rounded-lg object-cover border border-slate-200 dark:border-slate-700 shrink-0"
                            />
                          ) : (
                            <div className="w-14 h-14 rounded-lg bg-slate-200/70 dark:bg-slate-800 flex items-center justify-center shrink-0">
                              <FileText className="w-6 h-6 text-slate-500 dark:text-slate-400" />
                            </div>
                          )}
                          <div className="min-w-0 flex-1">
                            <div className="flex items-start justify-between gap-2">
                              <div className="min-w-0">
                                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                                  {file.fileName}
                                </div>
                                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                                  {formatFileSize(file.sizeBytes)} · {file.targets.length} clue{file.targets.length === 1 ? '' : 's'}
                                </div>
                              </div>
                              <button
                                type="button"
                                onClick={() => handleRemoveUploadedFile(file.id)}
                                aria-label={`Remove ${file.fileName}`}
                                className="p-1 rounded-md text-slate-400 hover:text-red-500 hover:bg-slate-200/60 dark:hover:bg-slate-800 shrink-0"
                              >
                                <X className="w-3.5 h-3.5" />
                              </button>
                            </div>
                            <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                              {file.summary}
                            </p>
                            {((file.deviceClues && file.deviceClues.length > 0) ||
                              (file.locationClues && file.locationClues.length > 0) ||
                              (file.exifTags && file.exifTags.length > 0)) && (
                              <div className="mt-2 pt-2 border-t border-slate-200 dark:border-slate-800 space-y-1 text-[11px] text-slate-600 dark:text-slate-300">
                                {file.deviceClues && file.deviceClues.length > 0 && (
                                  <div className="flex items-start gap-1.5">
                                    <Cpu className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
                                    <span>{file.deviceClues.join(' · ')}</span>
                                  </div>
                                )}
                                {file.locationClues && file.locationClues.length > 0 && (
                                  <div className="flex items-start gap-1.5">
                                    <MapPin className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                                    <span>{file.locationClues.map((l) => l.label).join(' · ')}</span>
                                  </div>
                                )}
                                {file.exifTags && file.exifTags.length > 0 && (
                                  <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                                    EXIF: {file.exifTags.slice(0, 4).map((t) => `${t.tag}=${t.value}`).join(' · ')}
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        </div>

                        {/* Facial Recognition & Cross-Web Visual Search */}
                        {file.faceRecognition && (
                          <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200">
                                <Scan className="w-3.5 h-3.5 text-purple-600 dark:text-purple-400" />
                                <span>Face Recognition &amp; Auto Web Search</span>
                              </div>
                              <span className="text-[11px] font-mono font-medium text-purple-700 dark:text-purple-300 tabular-nums">
                                {file.faceRecognition.facesDetected} Subject{file.faceRecognition.facesDetected === 1 ? '' : 's'}
                                {file.faceRecognition.autoSearchedAt ? ' · Auto-searched' : ''}
                              </span>
                            </div>

                            <div className="space-y-2.5">
                              {file.faceRecognition.faces.map((face) => (
                                <div
                                  key={face.id}
                                  className="p-2.5 rounded-lg bg-slate-50 dark:bg-slate-950/60 border border-slate-200/80 dark:border-slate-800/80 text-[11px] space-y-2"
                                >
                                  <div className="flex items-center justify-between gap-1">
                                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                                      {face.label}
                                    </span>
                                    <span className="text-[10px] text-slate-500 capitalize">
                                      {face.confidence} confidence
                                    </span>
                                  </div>

                                  {face.attributes && (
                                    <div className="flex flex-wrap gap-1 text-[10px] text-slate-600 dark:text-slate-300">
                                      {face.attributes.genderExpression && (
                                        <span className="px-1.5 py-0.5 rounded bg-slate-200/60 dark:bg-slate-800 font-medium">
                                          {face.attributes.genderExpression}
                                        </span>
                                      )}
                                      {face.attributes.estimatedAge && (
                                        <span className="px-1.5 py-0.5 rounded bg-slate-200/60 dark:bg-slate-800">
                                          Age ~{face.attributes.estimatedAge}
                                        </span>
                                      )}
                                      {face.attributes.hairColor && (
                                        <span className="px-1.5 py-0.5 rounded bg-slate-200/60 dark:bg-slate-800">
                                          Hair: {face.attributes.hairColor}
                                        </span>
                                      )}
                                      {face.attributes.facialHair && face.attributes.facialHair !== 'None' && (
                                        <span className="px-1.5 py-0.5 rounded bg-slate-200/60 dark:bg-slate-800">
                                          {face.attributes.facialHair}
                                        </span>
                                      )}
                                      {face.attributes.glasses && face.attributes.glasses !== 'None' && (
                                        <span className="px-1.5 py-0.5 rounded bg-slate-200/60 dark:bg-slate-800">
                                          Glasses: {face.attributes.glasses}
                                        </span>
                                      )}
                                      {face.attributes.features?.map((feat, fIdx) => (
                                        <span
                                          key={fIdx}
                                          className="px-1.5 py-0.5 rounded bg-purple-50 dark:bg-purple-950/40 text-purple-700 dark:text-purple-300"
                                        >
                                          {feat}
                                        </span>
                                      ))}
                                    </div>
                                  )}

                                  {face.searchQueriesUsed && face.searchQueriesUsed.length > 0 && (
                                    <div className="text-[10px] text-slate-500 dark:text-slate-400 font-mono truncate">
                                      Queries: {face.searchQueriesUsed.join(' · ')}
                                    </div>
                                  )}

                                  {/* Auto-pulled live web & profile matches */}
                                  {face.pulledResults && face.pulledResults.length > 0 && (
                                    <div className="pt-1.5 border-t border-slate-200/60 dark:border-slate-800/60 space-y-1.5">
                                      <div className="text-[10px] font-semibold text-slate-700 dark:text-slate-200 tabular-nums">
                                        Pulled Web &amp; Identity Matches ({face.pulledResults.length})
                                      </div>
                                      <div className="space-y-1.5 max-h-56 overflow-y-auto pr-0.5">
                                        {face.pulledResults.map((match, mIdx) => (
                                          <div
                                            key={`${match.url}-${mIdx}`}
                                            className="p-2 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex items-start gap-2"
                                          >
                                            {match.thumbnailUrl && (
                                              <img
                                                src={match.thumbnailUrl}
                                                alt={match.title}
                                                referrerPolicy="no-referrer"
                                                className="w-9 h-9 rounded object-cover border border-slate-200 dark:border-slate-700 shrink-0"
                                              />
                                            )}
                                            <div className="min-w-0 flex-1 space-y-0.5">
                                              <div className="flex items-start justify-between gap-2">
                                                <a
                                                  href={match.url}
                                                  target="_blank"
                                                  rel="noopener noreferrer"
                                                  className="font-semibold text-[11px] text-blue-600 dark:text-blue-400 hover:underline line-clamp-1 inline-flex items-center gap-1"
                                                >
                                                  <span>{match.title}</span>
                                                  <ArrowUpRight className="w-3 h-3 shrink-0" />
                                                </a>
                                                <span className="text-[10px] font-mono text-slate-500 dark:text-slate-400 shrink-0">
                                                  {match.source}
                                                </span>
                                              </div>
                                              {match.snippet && (
                                                <p className="text-[10px] text-slate-600 dark:text-slate-300 line-clamp-2">
                                                  {match.snippet}
                                                </p>
                                              )}
                                              {match.pivotTarget && (
                                                <div className="pt-0.5">
                                                  <button
                                                    type="button"
                                                    onClick={() =>
                                                      runInvestigation(
                                                        match.pivotTarget!,
                                                        match.pivotType
                                                      )
                                                    }
                                                    className="inline-flex items-center gap-1 text-[10px] font-semibold text-blue-600 dark:text-blue-400 hover:underline"
                                                  >
                                                    <Crosshair className="w-3 h-3" />
                                                    <span>Investigate {match.pivotTarget}</span>
                                                  </button>
                                                </div>
                                              )}
                                            </div>
                                          </div>
                                        ))}
                                      </div>
                                    </div>
                                  )}

                                  <div className="pt-1.5 border-t border-slate-200/60 dark:border-slate-800/60">
                                    <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400 mb-1">
                                      Compare Face Across Any Web Site:
                                    </div>
                                    <div className="flex flex-wrap gap-1.5">
                                      {face.reverseSearchLinks.map((link, lkIdx) => (
                                        <a
                                          key={lkIdx}
                                          href={link.url}
                                          target="_blank"
                                          rel="noopener noreferrer"
                                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-[10px] font-medium text-slate-700 dark:text-slate-300 hover:text-blue-600 dark:hover:text-blue-400 hover:border-blue-400 dark:hover:border-blue-500 transition-colors"
                                          title={link.description}
                                        >
                                          <span>{link.engine}</span>
                                          <ArrowUpRight className="w-2.5 h-2.5 text-slate-400" />
                                        </a>
                                      ))}
                                    </div>
                                  </div>
                                </div>
                              ))}
                            </div>

                            {/* Manual Face / Subject Follow-up Search */}
                            <form
                              onSubmit={(e) => {
                                e.preventDefault();
                                void handleCustomFaceSearch(
                                  file.id,
                                  faceSearchQueries[file.id] ?? '',
                                  file.fileName
                                );
                              }}
                              className="flex items-center gap-1.5 pt-1"
                            >
                              <input
                                type="text"
                                value={faceSearchQueries[file.id] ?? ''}
                                onChange={(e) =>
                                  setFaceSearchQueries((prev) => ({
                                    ...prev,
                                    [file.id]: e.target.value,
                                  }))
                                }
                                placeholder="Search detected face by name, @handle, or location clue..."
                                className="flex-1 min-w-0 px-2.5 py-1.5 text-[11px] rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                              />
                              <button
                                type="submit"
                                disabled={
                                  faceSearchingFileId === file.id ||
                                  (faceSearchQueries[file.id] ?? '').trim().length < 2
                                }
                                className="px-2.5 py-1.5 text-[11px] font-semibold rounded-md bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50 shrink-0"
                              >
                                {faceSearchingFileId === file.id ? 'Searching…' : 'Pull Matches'}
                              </button>
                            </form>
                            {faceSearchErrors[file.id] && (
                              <div className="text-[11px] text-red-600 dark:text-red-400">
                                {faceSearchErrors[file.id]}
                              </div>
                            )}

                            {/* Cross-Evidence Face & Image Comparison Match */}
                            {crossMatches.length > 0 && (
                              <div className="p-2.5 rounded-lg bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-800 text-[11px] space-y-1">
                                <div className="font-semibold text-emerald-800 dark:text-emerald-300 flex items-center gap-1.5">
                                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                                  <span>Cross-Evidence Visual Face Match</span>
                                </div>
                                {crossMatches.map((m, mIdx) => (
                                  <div
                                    key={mIdx}
                                    className="text-[10px] text-emerald-700 dark:text-emerald-300 flex items-center justify-between"
                                  >
                                    <span>
                                      Subject similarity with <span className="font-mono font-medium">{m.matchedFileName}</span>
                                    </span>
                                    <span className="font-mono font-bold tabular-nums">{m.similarityScore}%</span>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}

              {uploadedLocationMarkers.length > 0 && (
                <OsintGoogleMap
                  isDark={isDark}
                  zoom={13}
                  caption={`Location Metadata Extracted From Uploaded File(s) (${uploadedLocationMarkers.length})`}
                  markers={uploadedLocationMarkers}
                />
              )}

              {dedupedFileTargets.length > 0 && (
                <div className="space-y-2 pt-1">
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    Clues Extracted Across Your Files
                  </div>
                  <div className="divide-y divide-slate-100 dark:divide-slate-800/80 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40">
                    {dedupedFileTargets.map((clue) => {
                      const isSaved = pinnedValues.has(clue.value);
                      return (
                        <div
                          key={`${clue.type}:${clue.value}`}
                          className="p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100 break-all">
                                {clue.value}
                              </span>
                              <span className="text-[11px] font-medium text-blue-600 dark:text-blue-400">
                                {FRIENDLY_DETECTED[clue.type]}
                              </span>
                            </div>
                            <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                              {clue.reason} · From {clue.sourceFile}
                            </div>
                          </div>
                          <div className="flex items-center gap-2 shrink-0">
                            <button
                              type="button"
                              onClick={() => runInvestigation(clue.value, clue.type)}
                              className="px-3 py-1.5 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 transition-colors flex items-center gap-1.5 whitespace-nowrap"
                            >
                              <Crosshair className="w-3.5 h-3.5" />
                              <span>Hunt Target</span>
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                handlePinObservable({
                                  value: clue.value,
                                  type: clue.type,
                                  relation: `Found in ${clue.sourceFile}`,
                                  sourceTarget: clue.sourceFile,
                                  note: clue.reason,
                                })
                              }
                              className={`px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors flex items-center gap-1 whitespace-nowrap ${
                                isSaved
                                  ? 'border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300'
                                  : 'border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                              }`}
                            >
                              {isSaved ? (
                                <>
                                  <Check className="w-3.5 h-3.5" />
                                  <span>Saved</span>
                                </>
                              ) : (
                                <>
                                  <Bookmark className="w-3.5 h-3.5" />
                                  <span>Save</span>
                                </>
                              )}
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </section>
          )}

          {/* Active View */}
          {activeView === 'profiler' && (
            <ProfilerView
              result={result}
              loading={loading}
              error={error}
              activeCategory={activeCategory}
              onPivot={runInvestigation}
              onPinObservable={handlePinObservable}
              pinnedValues={pinnedValues}
              onOpenToolsTab={() => {
                setToolsSection('directory');
                setActiveView('framework');
              }}
              onOpenHelperTab={(tab) => {
                setToolsSection('helpers');
                setHelperTab(tab);
                setActiveView('framework');
              }}
              isDark={isDark}
              uploadedFiles={uploadedFiles}
              resultsHistory={resultsHistory}
              headerTraces={headerTraces}
              myIpTelemetry={myIpTelemetry}
              loadingMyIp={loadingMyIp}
              onCheckMyIp={handleCheckMyIp}
              onDownloadHtmlReport={handleDownloadHtmlReport}
              onDownloadMarkdownReport={handleDownloadReport}
            />
          )}

          {activeView === 'graph' && (
            <EntityGraphView
              result={result}
              resultsHistory={resultsHistory}
              uploadedFiles={uploadedFiles}
              myIpTelemetry={myIpTelemetry}
              customLinks={activeDossier.customLinks}
              onAddCustomLink={handleAddCustomLink}
              onPivot={runInvestigation}
              onPinObservable={handlePinObservable}
              pinnedValues={pinnedValues}
            />
          )}

          {activeView === 'global' && (
            <GlobalIntelView
              authSession={authSession}
              isDark={isDark}
              initialQuery={result?.target ?? targetInput}
              onPivot={runInvestigation}
              onPinObservable={handlePinObservable}
              pinnedValues={pinnedValues}
            />
          )}

          {activeView === 'framework' && (
            <FrameworkMatrixView
              activeTarget={result?.target ?? targetInput}
              activeTargetType={result?.detectedType ?? autoDetectedType}
              resolvedIp={result?.geoIp?.ip ?? result?.emailIntel?.mxIps?.[0]?.ip}
              checks={activeDossier.frameworkChecks}
              onUpdateCheck={handleUpdateCheck}
              onPivotIp={(ip) => runInvestigation(ip, 'ip')}
              onPivotTarget={runInvestigation}
              isDark={isDark}
              initialSection={toolsSection}
              initialHelperTab={helperTab}
              onMyIpTelemetry={setMyIpTelemetry}
              onInvestigationCaptured={handleLabInvestigationCaptured}
              onHeaderTraceCaptured={handleHeaderTraceCaptured}
              authSession={authSession}
            />
          )}

          {activeView === 'dossiers' && (
            <DossiersView
              dossiers={dossiers}
              activeDossier={activeDossier}
              onSelectDossier={setActiveDossierId}
              onCreateDossier={handleCreateDossier}
              onDeleteDossier={handleDeleteDossier}
              onUpdateDossier={(patch) =>
                updateActiveDossier((prev) => ({...prev, ...patch}))
              }
              onRemoveObservable={(obsId) => {
                if (isVaultFrozen) {
                  setError('Active Intel Vault case is locked or read-only. Unlock before removing observables.');
                  return;
                }
                const targetObs = activeDossier.observables.find((o) => o.id === obsId);
                updateActiveDossier((prev) => ({
                  ...prev,
                  observables: prev.observables.filter((o) => o.id !== obsId),
                }));
                if (targetObs) {
                  recordRevision(
                    'OBSERVABLE_REMOVED',
                    `Removed ${targetObs.type}: ${targetObs.value}`
                  );
                }
              }}
              onPivot={runInvestigation}
              onDownloadReport={handleDownloadReport}
              onDownloadHtmlReport={handleDownloadHtmlReport}
              resultsHistory={resultsHistory}
              activeResult={result}
              authHandle={authSession.handle}
              onRecordRevision={recordRevision}
              onImportOpencore={handleImportOpencore}
            />
          )}
        </main>
      </div>

      {/* Permission Modal to Terminate All Records After Downloading Report */}
      {showTerminateModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/70 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4 shadow-xl">
            <div className="flex items-start gap-3">
              <div className="p-2.5 rounded-lg bg-red-500/10 text-red-600 dark:text-red-400 shrink-0">
                <AlertTriangle className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  {terminateFromDownload
                    ? 'Report Downloaded — Terminate All Records?'
                    : 'Terminate All Records & Burner Account?'}
                </h2>
                <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-300">
                  {terminateFromDownload
                    ? 'Your report has been saved to your device. Do you want to permanently delete all search history, saved notes, and your active burner account now?'
                    : 'This will permanently erase all search history, saved notes, and sign out your burner account.'}
                </p>
              </div>
            </div>

            <div className="pt-2 flex flex-col sm:flex-row sm:justify-end gap-2.5">
              <button
                type="button"
                disabled={terminating}
                onClick={() => setShowTerminateModal(false)}
                className="px-4 py-2 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                No, Keep Working
              </button>
              <button
                type="button"
                disabled={terminating}
                onClick={handleTerminateAllRecords}
                className="px-4 py-2 text-xs font-semibold rounded-lg bg-red-600 text-white hover:bg-red-700 disabled:opacity-50"
              >
                {terminating ? 'Terminating…' : 'Yes, Terminate All Records'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
