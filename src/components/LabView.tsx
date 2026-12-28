import React, {useCallback, useEffect, useMemo, useState} from 'react';
import {
  ArrowUpRight,
  Check,
  Copy,
  Crosshair,
  FileImage,
  Film,
  Globe,
  KeyRound,
  Lock,
  MailSearch,
  SearchCode,
  ShieldCheck,
  Unlock,
  Upload,
} from 'lucide-react';
import type {
  DecryptedFileResult,
  HeaderTraceResponse,
  InvestigationResult,
  MapFocusRequest,
  MyIpTelemetry,
  PinnedObservable,
  TargetType,
} from '../types/osint';
import {decryptTransportAes256, type SealedAesPayload} from '../utils/cryptoVault';
import {
  buildTargetDorks,
  computeHashesClient,
  decodeJwt,
  defangIoc,
  type ImageForensicsResult,
  inspectImageFileClient,
  parseRawEmailHeaders,
  refangIoc,
} from '../utils/forensics';
import {OpenSourceMap, type OpenSourceMapMarker} from './OpenSourceMap';
import type {UnifiedMapMarker} from './UnifiedGeospatialMap';
import {VisualGeoWorkbench} from './VisualGeoWorkbench';

export type LabHelperTab = 'visual_geo' | 'ipcheck' | 'headers' | 'exif' | 'dorks' | 'crypto';

interface LabViewProps {
  activeTarget: string;
  activeTargetType: TargetType;
  initialTab: LabHelperTab;
  onPivotIp: (ip: string) => void;
  onPivotTarget?: (target: string, type?: TargetType) => void;
  isDark?: boolean;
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

const SAMPLE_HEADERS = `Delivered-To: analyst@example.org
Return-Path: <bounce-4412@mail-relay.example.com>
Authentication-Results: mx.google.com; dkim=pass header.i=@example.com; spf=pass smtp.mailfrom=mail-relay.example.com; dmarc=pass
Received: from mail-sor-f41.google.com (mail-sor-f41.google.com [209.85.220.41]) by mx.example.org with ESMTPS; Mon, 09 Dec 2026 10:14:22 +0000
Received: from edge-gw02.example.com (edge-gw02.example.com [93.184.216.34]) by mx.example.org with ESMTP; Mon, 09 Dec 2026 10:14:19 +0000
From: Sender <sender@gmail.com>
To: analyst@example.org
Subject: Sample Relay Trace
Message-ID: <20261209101419.9912@mail.gmail.com>`;

export const LabView: React.FC<LabViewProps> = ({
  activeTarget,
  activeTargetType,
  initialTab,
  onPivotIp,
  onPivotTarget,
  isDark = false,
  onMyIpTelemetry,
  onInvestigationCaptured,
  onHeaderTraceCaptured,
  onPinObservable,
  pinnedValues,
  onSendToOpenMap,
  authSession,
}) => {
  const [tab, setTab] = useState<LabHelperTab>(initialTab);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Live IP Checker & Gmail Relay Scanner state
  const [ipQuery, setIpQuery] = useState(activeTarget || '1.1.1.1');
  const [ipScanning, setIpScanning] = useState(false);
  const [myIpLoading, setMyIpLoading] = useState(false);
  const [myIpInfo, setMyIpInfo] = useState<MyIpTelemetry | null>(null);
  const [ipScanError, setIpScanError] = useState<string | null>(null);
  const [ipScanResult, setIpScanResult] = useState<InvestigationResult | null>(null);

  // Crypto / Decoder state
  const [cryptoInput, setCryptoInput] = useState('https://example.com/login?token=abc');
  const [cryptoMode, setCryptoMode] = useState<
    'b64enc' | 'b64dec' | 'urlenc' | 'urldec' | 'hexenc' | 'hexdec' | 'defang' | 'refang'
  >('defang');
  const [hashes, setHashes] = useState<{md5: string; sha1: string; sha256: string; sha512: string} | null>(null);
  const [jwtInput, setJwtInput] = useState(
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6Ik1lcmlkaWFuIEFuYWx5c3QiLCJyb2xlIjoicmVzZWFyY2hlciJ9.signature'
  );

  // Email headers & live server trace state
  const [rawHeaders, setRawHeaders] = useState(SAMPLE_HEADERS);
  const [headerTracing, setHeaderTracing] = useState(false);
  const [headerTraceError, setHeaderTraceError] = useState<string | null>(null);
  const [headerTraceResult, setHeaderTraceResult] = useState<HeaderTraceResponse | null>(null);

  // EXIF state
  const [imageForensics, setImageForensics] = useState<ImageForensicsResult | null>(null);

  // Oracle Encrypted File & Payload Decoder state
  const [encFileName, setEncFileName] = useState<string>('payload.txt');
  const [encFileBase64, setEncFileBase64] = useState<string>('');
  const [encTextPayload, setEncTextPayload] = useState<string>('');
  const [encPassphrase, setEncPassphrase] = useState<string>('');
  const [encKeyHex, setEncKeyHex] = useState<string>('');
  const [encIvHex, setEncIvHex] = useState<string>('');
  const [encDecoding, setEncDecoding] = useState<boolean>(false);
  const [encDecodeError, setEncDecodeError] = useState<string | null>(null);
  const [encDecodeResult, setEncDecodeResult] = useState<DecryptedFileResult | null>(null);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    if (activeTarget) {
      setIpQuery(activeTarget);
    }
  }, [activeTarget]);

  const runLiveIpOrEmailScan = useCallback(
    async (rawInput: string) => {
      const clean = rawInput.trim();
      if (!clean || !authSession) return;
      setIpScanning(true);
      setIpScanError(null);

      try {
        const res = await fetch('/api/osint/investigate', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authSession.token}`,
          },
          body: JSON.stringify({target: clean}),
        });
        const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
        if (!res.ok || !raw.sealed) {
          throw new Error(raw.error || 'Could not scan that IP, domain, or email.');
        }
        const data = await decryptTransportAes256<InvestigationResult>(
          raw.sealed,
          authSession.transportKeyBase64
        );
        setIpScanResult(data);
        onInvestigationCaptured?.(data);
      } catch (err) {
        setIpScanError(err instanceof Error ? err.message : 'Scan failed.');
      } finally {
        setIpScanning(false);
      }
    },
    [authSession, onInvestigationCaptured]
  );

  const runCheckMyIp = useCallback(async () => {
    if (!authSession) return;
    setMyIpLoading(true);
    setIpScanError(null);
    try {
      const res = await fetch('/api/osint/my-ip', {
        headers: {Authorization: `Bearer ${authSession.token}`},
      });
      const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
      if (!res.ok || !raw.sealed) {
        throw new Error(raw.error || 'Could not detect public IP telemetry.');
      }
      const data = await decryptTransportAes256<MyIpTelemetry>(
        raw.sealed,
        authSession.transportKeyBase64
      );
      setMyIpInfo(data);
      setIpQuery(data.ip);
      onMyIpTelemetry?.(data);
      await runLiveIpOrEmailScan(data.ip);
    } catch (err) {
      setIpScanError(err instanceof Error ? err.message : 'Failed to inspect your IP.');
    } finally {
      setMyIpLoading(false);
    }
  }, [authSession, onMyIpTelemetry, runLiveIpOrEmailScan]);

  // Automatically scan the active target when the user opens IP Checker
  useEffect(() => {
    if (tab === 'ipcheck' && authSession && activeTarget) {
      void runLiveIpOrEmailScan(activeTarget);
    }
  }, [tab, activeTarget, authSession, runLiveIpOrEmailScan]);

  const runLiveHeaderTrace = useCallback(
    async (headersText: string) => {
      if (!headersText.trim() || !authSession) return;
      setHeaderTracing(true);
      setHeaderTraceError(null);
      try {
        const res = await fetch('/api/osint/trace-headers', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authSession.token}`,
          },
          body: JSON.stringify({rawHeaders: headersText}),
        });
        const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
        if (!res.ok || !raw.sealed) {
          throw new Error(raw.error || 'Could not trace email headers.');
        }
        const data = await decryptTransportAes256<HeaderTraceResponse>(
          raw.sealed,
          authSession.transportKeyBase64
        );
        setHeaderTraceResult(data);
        onHeaderTraceCaptured?.(data);
      } catch (err) {
        setHeaderTraceError(err instanceof Error ? err.message : 'Header trace failed.');
      } finally {
        setHeaderTracing(false);
      }
    },
    [authSession, onHeaderTraceCaptured]
  );

  // Auto-trace headers whenever user switches to Email Header Tracer
  useEffect(() => {
    if (tab === 'headers' && authSession && rawHeaders.trim() && !headerTraceResult) {
      void runLiveHeaderTrace(rawHeaders);
    }
  }, [tab, authSession, rawHeaders, headerTraceResult, runLiveHeaderTrace]);

  useEffect(() => {
    let active = true;
    computeHashesClient(cryptoInput).then((res) => {
      if (active) setHashes(res);
    });
    return () => {
      active = false;
    };
  }, [cryptoInput]);

  const dorks = useMemo(
    () => buildTargetDorks(activeTarget || 'example.com', activeTargetType),
    [activeTarget, activeTargetType]
  );

  const cryptoOutput = useMemo(() => {
    try {
      switch (cryptoMode) {
        case 'b64enc':
          return btoa(unescape(encodeURIComponent(cryptoInput)));
        case 'b64dec':
          return decodeURIComponent(escape(atob(cryptoInput.trim())));
        case 'urlenc':
          return encodeURIComponent(cryptoInput);
        case 'urldec':
          return decodeURIComponent(cryptoInput);
        case 'hexenc':
          return Array.from(new TextEncoder().encode(cryptoInput))
            .map((b) => b.toString(16).padStart(2, '0'))
            .join(' ');
        case 'hexdec': {
          const clean = cryptoInput.replace(/[^0-9a-fA-F]/g, '');
          const bytes = new Uint8Array(clean.match(/.{1,2}/g)?.map((h) => parseInt(h, 16)) ?? []);
          return new TextDecoder().decode(bytes);
        }
        case 'defang':
          return defangIoc(cryptoInput);
        case 'refang':
          return refangIoc(cryptoInput);
      }
    } catch {
      return 'Invalid input for selected transformation.';
    }
  }, [cryptoInput, cryptoMode]);

  const parsedJwt = useMemo(() => decodeJwt(jwtInput), [jwtInput]);
  const parsedHeaders = useMemo(() => parseRawEmailHeaders(rawHeaders), [rawHeaders]);

  const ipScanMapMarkers = useMemo<OpenSourceMapMarker[]>(() => {
    if (!ipScanResult) return [];
    const markers: OpenSourceMapMarker[] = [];
    const seen = new Set<string>();

    if (ipScanResult.emailIntel?.mxIps) {
      for (const mx of ipScanResult.emailIntel.mxIps) {
        if (typeof mx.latitude === 'number' && typeof mx.longitude === 'number' && !seen.has(mx.ip)) {
          seen.add(mx.ip);
          markers.push({
            id: `mx-${mx.ip}`,
            title: `${mx.ip} (${mx.mxHost})`,
            subtitle: [mx.city, mx.region, mx.country, mx.org].filter(Boolean).join(' · ') || 'Mail Server Relay',
            kind: 'ip',
            lat: mx.latitude,
            lng: mx.longitude,
          });
        }
      }
    }

    if (
      ipScanResult.geoIp &&
      typeof ipScanResult.geoIp.latitude === 'number' &&
      typeof ipScanResult.geoIp.longitude === 'number' &&
      !seen.has(ipScanResult.geoIp.ip)
    ) {
      markers.push({
        id: `geo-${ipScanResult.geoIp.ip}`,
        title: ipScanResult.geoIp.ip,
        subtitle:
          [ipScanResult.geoIp.city, ipScanResult.geoIp.country, ipScanResult.geoIp.org]
            .filter(Boolean)
            .join(' · ') || 'Public Server Location',
        kind: 'ip',
        lat: ipScanResult.geoIp.latitude,
        lng: ipScanResult.geoIp.longitude,
      });
    }
    return markers;
  }, [ipScanResult]);

  const headerMapMarkers = useMemo<OpenSourceMapMarker[]>(() => {
    if (!headerTraceResult) return [];
    return headerTraceResult.hops
      .filter((h) => typeof h.geoIp?.latitude === 'number' && typeof h.geoIp?.longitude === 'number')
      .map((h, idx) => ({
        id: `hop-${idx}-${h.ip}`,
        title: `${h.ip} · ${h.role}`,
        subtitle:
          [h.geoIp?.city, h.geoIp?.country, h.geoIp?.org ?? h.geoIp?.isp]
            .filter(Boolean)
            .join(' · ') || 'SMTP Relay IP',
        kind: h.role === 'External / Client Relay' ? 'clue' : 'ip',
        lat: h.geoIp!.latitude!,
        lng: h.geoIp!.longitude!,
      }));
  }, [headerTraceResult]);

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard.writeText(text).catch(() => undefined);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1400);
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const res = await inspectImageFileClient(file);
    setImageForensics(res);
  };

  const handleUploadEmlFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    const headerEnd = text.search(/\r?\n\r?\n/);
    const headerSlice = headerEnd > 0 ? text.slice(0, Math.min(headerEnd, 60000)) : text.slice(0, 60000);
    setRawHeaders(headerSlice);
    e.target.value = '';
    await runLiveHeaderTrace(headerSlice);
  };

  const runOracleEncryptedDecode = useCallback(
    async (overrides?: {fileName?: string; dataBase64?: string; textPayload?: string}) => {
      if (!authSession) return;
      const targetFileName = overrides?.fileName ?? encFileName;
      const targetBase64 = overrides?.dataBase64 !== undefined ? overrides.dataBase64 : encFileBase64;
      const targetText = overrides?.textPayload !== undefined ? overrides.textPayload : encTextPayload;

      if (!targetBase64 && !targetText.trim()) {
        setEncDecodeError('Upload an encrypted/encoded file or paste ciphertext, Base64, Hex, PEM, or JWT payload.');
        return;
      }

      setEncDecoding(true);
      setEncDecodeError(null);
      try {
        const res = await fetch('/api/osint/decode-encrypted', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authSession.token}`,
          },
          body: JSON.stringify({
            fileName: targetFileName || 'payload.bin',
            ...(targetBase64 ? {dataBase64: targetBase64} : {textPayload: targetText}),
            ...(encPassphrase ? {passphrase: encPassphrase} : {}),
            ...(encKeyHex.trim() ? {keyHex: encKeyHex.trim()} : {}),
            ...(encIvHex.trim() ? {ivHex: encIvHex.trim()} : {}),
          }),
        });
        const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
        if (!res.ok || !raw.sealed) {
          throw new Error(raw.error || 'Could not decode encrypted payload.');
        }
        const decoded = await decryptTransportAes256<DecryptedFileResult>(
          raw.sealed,
          authSession.transportKeyBase64
        );
        setEncDecodeResult(decoded);
      } catch (err) {
        setEncDecodeError(err instanceof Error ? err.message : 'Encrypted payload decoding failed.');
      } finally {
        setEncDecoding(false);
      }
    },
    [authSession, encFileName, encFileBase64, encTextPayload, encPassphrase, encKeyHex, encIvHex]
  );

  const handleUploadEncryptedFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size === 0 || file.size > 10 * 1024 * 1024) {
      setEncDecodeError('Encrypted file must be between 1 byte and 10 MB.');
      return;
    }
    try {
      const dataUrl = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => (typeof reader.result === 'string' ? resolve(reader.result) : reject(new Error('Read failed')));
        reader.onerror = () => reject(new Error(`Could not read ${file.name}.`));
        reader.readAsDataURL(file);
      });
      const commaIdx = dataUrl.indexOf(',');
      const b64 = commaIdx >= 0 ? dataUrl.slice(commaIdx + 1) : dataUrl;
      setEncFileName(file.name);
      setEncFileBase64(b64);
      setEncTextPayload('');
      setEncDecodeError(null);
      await runOracleEncryptedDecode({fileName: file.name, dataBase64: b64, textPayload: ''});
    } catch (err) {
      setEncDecodeError(err instanceof Error ? err.message : 'Failed to load encrypted file.');
    }
  };

  return (
    <div className="space-y-6">
      {/* Segmented Navigation */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-x-auto">
          {(
            [
              ['visual_geo', 'Video & Visual Geo', Film],
              ['ipcheck', 'IP Checker & Email Relay', Globe],
              ['headers', 'Email Header Tracer', MailSearch],
              ['exif', 'Image & EXIF Forensics', FileImage],
              ['dorks', 'Search Dork Matrix', SearchCode],
              ['crypto', 'Encoder, Hash & JWT Lab', ShieldCheck],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                tab === id
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{label}</span>
            </button>
          ))}
        </div>
      </div>

      {tab === 'visual_geo' && (
        <VisualGeoWorkbench
          authSession={authSession}
          isDark={isDark}
          onPivotTarget={onPivotTarget}
          onPinObservable={onPinObservable}
          pinnedValues={pinnedValues}
          onSendToOpenMap={onSendToOpenMap}
        />
      )}

      {/* TAB 1: LIVE IP CHECKER & GMAIL / EMAIL RELAY SCANNER */}
      {tab === 'ipcheck' && (
        <div className="space-y-5">
          <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Passive IP Checker &amp; Gmail / Email Infrastructure Scanner
              </h3>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                Follows lawful OSINT guidelines: enters any public IP, website, or email (including Gmail) to resolve live DNS MX servers, SPF authorized netblocks, RDAP ownership, ASN, and GeoIP coordinates on Google Maps.
              </p>
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runLiveIpOrEmailScan(ipQuery);
              }}
              className="flex flex-col sm:flex-row gap-2.5"
            >
              <input
                type="text"
                value={ipQuery}
                onChange={(e) => setIpQuery(e.target.value)}
                placeholder="Enter an email (e.g. user@gmail.com), IP address, or domain..."
                className="flex-1 px-3.5 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/70 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
              />
              <button
                type="submit"
                disabled={ipScanning || !ipQuery.trim() || !authSession}
                className="px-4 py-2 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap"
              >
                {ipScanning ? 'Scanning…' : 'Scan Target'}
              </button>
              <button
                type="button"
                onClick={() => void runCheckMyIp()}
                disabled={myIpLoading || !authSession}
                className="px-3.5 py-2 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
              >
                {myIpLoading ? 'Detecting…' : "What's My IP"}
              </button>
            </form>

            {myIpInfo && (
              <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 text-xs flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="text-slate-500 dark:text-slate-400">Detected ({myIpInfo.observationSource}): </span>
                  <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{myIpInfo.ip}</span>
                  {myIpInfo.geoIp && (
                    <span className="text-slate-600 dark:text-slate-300">
                      {' '}· {[myIpInfo.geoIp.city, myIpInfo.geoIp.country, myIpInfo.geoIp.org].filter(Boolean).join(', ')}
                    </span>
                  )}
                </div>
                <span className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                  Synced to Case File
                </span>
              </div>
            )}

            {ipScanError && (
              <div className="p-3 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300">
                {ipScanError}
              </div>
            )}

            {ipScanResult && (
              <div className="space-y-4 pt-2 border-t border-slate-200 dark:border-slate-800">
                {ipScanResult.emailIntel?.gmailPrivacyNote && (
                  <div className="p-3.5 rounded-lg border border-blue-200 dark:border-blue-900/50 bg-blue-50/70 dark:bg-blue-950/30 text-xs text-slate-700 dark:text-slate-200 space-y-2">
                    <p className="leading-relaxed">{ipScanResult.emailIntel.gmailPrivacyNote}</p>
                    <button
                      type="button"
                      onClick={() => setTab('headers')}
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-blue-600 dark:text-blue-400 hover:underline"
                    >
                      <MailSearch className="w-3.5 h-3.5" />
                      <span>Have an email (.eml / raw headers) from this address? Trace Relay IPs →</span>
                    </button>
                  </div>
                )}

                {ipScanResult.geoIp && (
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                    <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800">
                      <div className="text-slate-500 dark:text-slate-400">
                        {ipScanResult.detectedType === 'email' ? 'Primary Mail Server IP' : 'Resolved Public IP'}
                      </div>
                      <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {ipScanResult.geoIp.ip}
                      </div>
                      {ipScanResult.geoIp.reverseDns && (
                        <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                          PTR: {ipScanResult.geoIp.reverseDns}
                        </div>
                      )}
                    </div>

                    <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800">
                      <div className="text-slate-500 dark:text-slate-400">Location &amp; Timezone</div>
                      <div className="mt-1 font-semibold text-slate-900 dark:text-slate-100">
                        {[ipScanResult.geoIp.city, ipScanResult.geoIp.region, ipScanResult.geoIp.country]
                          .filter(Boolean)
                          .join(', ') || 'Public Network'}
                      </div>
                      {ipScanResult.geoIp.timezone && (
                        <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                          {ipScanResult.geoIp.timezone}
                        </div>
                      )}
                    </div>

                    <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800">
                      <div className="text-slate-500 dark:text-slate-400">Operator &amp; Network Block</div>
                      <div className="mt-1 font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {[ipScanResult.geoIp.asn, ipScanResult.geoIp.org ?? ipScanResult.geoIp.isp]
                          .filter(Boolean)
                          .join(' · ') || 'Public ASN'}
                      </div>
                      {ipScanResult.rdap?.cidr && (
                        <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          CIDR: {ipScanResult.rdap.cidr}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {ipScanResult.emailIntel?.mxIps && ipScanResult.emailIntel.mxIps.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                      Live Mail Exchange Servers Resolved via DNS ({ipScanResult.emailIntel.mxIps.length})
                    </div>
                    <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40">
                      {ipScanResult.emailIntel.mxIps.map((mx) => (
                        <div
                          key={`${mx.mxHost}-${mx.ip}`}
                          className="p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                        >
                          <div className="min-w-0">
                            <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                              {mx.ip} <span className="font-normal text-slate-500">← {mx.mxHost}</span>
                            </div>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                              {[mx.city, mx.country, mx.asn, mx.org].filter(Boolean).join(' · ') || 'Public MX Host'}
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() => onPivotIp(mx.ip)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300 hover:bg-blue-500/20 shrink-0"
                          >
                            <Crosshair className="w-3 h-3" />
                            <span>Inspect Full IP</span>
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {ipScanResult.emailIntel?.spfAuthorizedRanges &&
                  ipScanResult.emailIntel.spfAuthorizedRanges.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                        Authorized Outbound Sender Netblocks (SPF{' '}
                        {ipScanResult.emailIntel.spfIncludes?.join(', ')})
                      </div>
                      <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
                        {ipScanResult.emailIntel.spfAuthorizedRanges.map((cidr) => (
                          <span
                            key={cidr}
                            className="px-2 py-1 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-300"
                          >
                            {cidr}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                {ipScanResult.ipOsint && (
                  <div className="space-y-3 pt-2 border-t border-slate-200 dark:border-slate-800">
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                      <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800">
                        <div className="text-slate-500 dark:text-slate-400">Classification &amp; BGP</div>
                        <div className="mt-1 font-semibold text-slate-900 dark:text-slate-100">
                          {ipScanResult.ipOsint.networkClassification}
                        </div>
                        {ipScanResult.ipOsint.bgpPrefix && (
                          <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            {ipScanResult.ipOsint.bgpPrefix}
                          </div>
                        )}
                      </div>
                      <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800">
                        <div className="text-slate-500 dark:text-slate-400">Open Ports (Shodan InternetDB)</div>
                        <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100">
                          {ipScanResult.ipOsint.openPorts.length > 0
                            ? ipScanResult.ipOsint.openPorts.join(', ')
                            : 'None indexed'}
                        </div>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800">
                        <div className="text-slate-500 dark:text-slate-400">Cross-Verified Locators</div>
                        <div className="mt-1 text-slate-900 dark:text-slate-100 space-y-0.5">
                          {ipScanResult.ipOsint.locatorSources.map((src) => (
                            <div key={src.provider} className="truncate text-[11px]">
                              <span className="font-semibold">{src.provider}:</span>{' '}
                              {[src.city, src.country].filter(Boolean).join(', ') || '—'}
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                        Search {ipScanResult.ipOsint.ip} Across Legal IP Locators &amp; Scanners
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2 text-xs">
                        {ipScanResult.ipOsint.legalToolLinks.map((tool) => (
                          <a
                            key={tool.label}
                            href={tool.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-blue-500/60 bg-slate-50/70 dark:bg-slate-950/40 flex items-center justify-between gap-2 transition-colors"
                          >
                            <div className="min-w-0">
                              <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                                {tool.label}
                              </div>
                              <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate">
                                {tool.category}
                              </div>
                            </div>
                            <ArrowUpRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          </a>
                        ))}
                      </div>
                    </div>
                  </div>
                )}

                {ipScanMapMarkers.length > 0 && (
                  <OpenSourceMap
                    isDark={isDark}
                    zoom={ipScanMapMarkers.length > 1 ? 4 : 9}
                    caption={
                      ipScanResult.detectedType === 'email'
                        ? `Resolved Public Mail Infrastructure (${ipScanResult.emailIntel?.domain})`
                        : `Resolved IP Geolocation (${ipScanResult.geoIp?.ip})`
                    }
                    markers={ipScanMapMarkers}
                  />
                )}
              </div>
            )}
          </section>
        </div>
      )}

      {/* TAB 2: EMAIL HEADER TRACER */}
      {tab === 'headers' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Raw Email Headers / .EML Input
                </h3>
                <label className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer">
                  <Upload className="w-3.5 h-3.5" />
                  <span>Load .eml File</span>
                  <input
                    type="file"
                    accept=".eml,.txt,.msg"
                    onChange={handleUploadEmlFile}
                    className="sr-only"
                  />
                </label>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                In Gmail, open a message → <strong>More (⋮) → Show original</strong> and paste the headers or upload the <code>.eml</code> file to extract and geolocate every public relay IP hop.
              </p>
              <textarea
                rows={12}
                value={rawHeaders}
                onChange={(e) => setRawHeaders(e.target.value)}
                className="w-full p-3 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
              />
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                  {parsedHeaders.originatingIps.length} public IP(s) detected in headers
                </span>
                <button
                  type="button"
                  disabled={headerTracing || !rawHeaders.trim() || !authSession}
                  onClick={() => void runLiveHeaderTrace(rawHeaders)}
                  className="px-4 py-2 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50"
                >
                  {headerTracing ? 'Tracing Hops…' : 'Trace Relay IPs & Map'}
                </button>
              </div>
            </section>

            <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-2 border-b border-slate-200 dark:border-slate-800">
                Extracted Envelope &amp; Geolocated Hops
              </h3>
              <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">From</dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100 break-all">
                    {parsedHeaders.from ?? '—'}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Return-Path</dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100 break-all">
                    {parsedHeaders.returnPath ?? '—'}
                  </dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className="text-slate-500 dark:text-slate-400">Authentication-Results</dt>
                  <dd className="mt-0.5 font-mono text-slate-800 dark:text-slate-200 break-all">
                    {parsedHeaders.authenticationResults ?? 'Not present'}
                  </dd>
                </div>
              </dl>

              {headerTraceError && (
                <div className="p-3 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300">
                  {headerTraceError}
                </div>
              )}

              {headerTraceResult?.gmailStrippedNote && (
                <div className="p-3 rounded-lg border border-amber-200 dark:border-amber-900/50 bg-amber-50/70 dark:bg-amber-950/30 text-xs text-amber-900 dark:text-amber-200 leading-relaxed">
                  {headerTraceResult.gmailStrippedNote}
                </div>
              )}

              {headerTraceResult && headerTraceResult.hops.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Scanned Relay &amp; Originating IPs ({headerTraceResult.hops.length})
                  </div>
                  <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40 max-h-60 overflow-y-auto">
                    {headerTraceResult.hops.map((hop, idx) => (
                      <div key={`${hop.ip}-${idx}`} className="p-3 flex items-start justify-between gap-3 text-xs">
                        <div className="min-w-0">
                          <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                            {hop.ip}{' '}
                            <span className="font-sans font-medium text-blue-600 dark:text-blue-400">
                              · {hop.role}
                            </span>
                          </div>
                          <div className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-300">
                            {[hop.geoIp?.city, hop.geoIp?.country, hop.geoIp?.org ?? hop.geoIp?.isp, hop.cidr]
                              .filter(Boolean)
                              .join(' · ') || 'Public IP'}
                          </div>
                          {hop.geoIp?.reverseDns && (
                            <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                              PTR: {hop.geoIp.reverseDns}
                            </div>
                          )}
                        </div>
                        <button
                          type="button"
                          onClick={() => onPivotIp(hop.ip)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded border border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300 hover:bg-blue-500/20 shrink-0"
                        >
                          <Crosshair className="w-3 h-3" />
                          <span>Inspect</span>
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800 max-h-48 overflow-y-auto">
                {parsedHeaders.hops.map((hop) => (
                  <div
                    key={hop.hop}
                    className="p-2.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/40 text-xs"
                  >
                    <div className="font-semibold text-slate-700 dark:text-slate-200">
                      Hop {hop.hop} {hop.ips.length > 0 ? `· ${hop.ips.join(', ')}` : ''}
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-slate-600 dark:text-slate-400 break-all">
                      {hop.raw}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          </div>

          {headerMapMarkers.length > 0 && (
            <OpenSourceMap
              isDark={isDark}
              zoom={headerMapMarkers.length > 1 ? 3 : 8}
              caption={`Email Header Relay Route on Open-Source Map (${headerMapMarkers.length} Hop IP${headerMapMarkers.length === 1 ? '' : 's'})`}
              markers={headerMapMarkers}
            />
          )}
        </div>
      )}

      {/* TAB 3: IMAGE & EXIF FORENSICS */}
      {tab === 'exif' && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Zero-Upload Client-Side Image &amp; EXIF Inspector
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Files stay strictly in browser memory. Computes SHA-256 file hash, pixel dimensions, and parses embedded EXIF/XMP camera &amp; GPS coordinates (JPEG, PNG, WebP, TIFF).
              </p>
            </div>
            <label className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-blue-600 text-white hover:bg-blue-700 cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              <span>Select Image File</span>
              <input
                type="file"
                accept="image/*"
                onChange={handleFileChange}
                className="sr-only"
              />
            </label>
          </div>

          {imageForensics ? (
            <div className="space-y-5 pt-4 border-t border-slate-200 dark:border-slate-800">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <dl className="space-y-3 text-xs">
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">File Name &amp; Type</dt>
                    <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                      {imageForensics.fileName} · {imageForensics.mimeType}
                    </dd>
                  </div>
                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Size</dt>
                      <dd className="mt-0.5 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                        {imageForensics.sizeBytes.toLocaleString()} bytes
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Dimensions</dt>
                      <dd className="mt-0.5 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                        {imageForensics.width && imageForensics.height
                          ? `${imageForensics.width} × ${imageForensics.height} px`
                          : 'Unknown'}
                      </dd>
                    </div>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">SHA-256 Digest</dt>
                    <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100 break-all">
                      {imageForensics.sha256}
                    </dd>
                  </div>
                </dl>

                <div>
                  <div className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                    Extracted Device, Camera &amp; Location EXIF Tags ({imageForensics.exifTags.length})
                  </div>
                  {imageForensics.exifTags.length === 0 ? (
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      No unstripped EXIF or XMP device/GPS tags found in this image (most social networks strip metadata on upload).
                    </p>
                  ) : (
                    <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md">
                      {imageForensics.exifTags.map((tag) => (
                        <div key={tag.tag} className="px-3 py-2 flex items-center justify-between gap-2 text-xs">
                          <span className="text-slate-500 dark:text-slate-400">{tag.tag}</span>
                          <span className="font-mono text-slate-900 dark:text-slate-100 text-right">{tag.value}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {imageForensics.gps && (
                <OpenSourceMap
                  isDark={isDark}
                  zoom={14}
                  caption={`Photo EXIF GPS Metadata · ${imageForensics.fileName}`}
                  markers={[
                    {
                      id: 'exif-gps',
                      title: imageForensics.fileName,
                      subtitle:
                        [
                          imageForensics.exifTags.find((t) => t.tag.includes('Model'))?.value,
                          imageForensics.gps.altitude !== undefined
                            ? `Altitude ${imageForensics.gps.altitude}m`
                            : null,
                        ]
                          .filter(Boolean)
                          .join(' · ') || 'Embedded photo EXIF GPS tag',
                      kind: 'exif',
                      lat: imageForensics.gps.lat,
                      lng: imageForensics.gps.lng,
                    },
                  ]}
                />
              )}
            </div>
          ) : (
            <div className="py-10 text-center border border-dashed border-slate-300 dark:border-slate-700 rounded-lg text-xs text-slate-500 dark:text-slate-400">
              Select a JPEG, PNG, or WebP image to inspect its cryptographic hash, device model, and embedded GPS metadata.
            </div>
          )}
        </div>
      )}

      {/* TAB 4: SEARCH DORK MATRIX */}
      {tab === 'dorks' && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
          <div className="p-5 border-b border-slate-200 dark:border-slate-800">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Target-Bound Search Dorks ({dorks.length})
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Precision Google, GitHub, Shodan, and Censys operators synthesized for{' '}
              <span className="font-mono text-slate-800 dark:text-slate-200">
                {activeTarget || 'example.com'}
              </span>
            </p>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {dorks.map((dork) => (
              <div
                key={dork.id}
                className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-4 hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 text-sm font-medium text-slate-900 dark:text-slate-100">
                    <span>{dork.title}</span>
                    <span className="text-xs font-normal text-slate-500 dark:text-slate-400">
                      · {dork.engine}
                    </span>
                  </div>
                  <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                    {dork.purpose}
                  </p>
                  <pre className="mt-2 p-2.5 rounded bg-slate-100 dark:bg-slate-950/80 border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-800 dark:text-slate-200 overflow-x-auto">
                    {dork.query}
                  </pre>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    onClick={() => handleCopy(dork.id, dork.query)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    {copiedId === dork.id ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-500" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                  <a
                    href={dork.launchUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded bg-blue-600 text-white hover:bg-blue-700"
                  >
                    <span>Run Query</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </a>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 5: ORACLE ENCRYPTED DECODER / CRYPTO / JWT */}
      {tab === 'crypto' && (
        <div className="space-y-6">
          {/* Oracle Encrypted File & Payload Decoder */}
          <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                  <span>Oracle Encrypted File &amp; Payload Decoder</span>
                </h3>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                  Decodes encrypted or encoded artifacts — OpenSSL salted AES-256-CBC (<code>Salted__</code>), AES-256-GCM envelopes (PBKDF2-SHA256), FindMe Vault JSON exports, Base64/Hex/Gzip/Zlib streams, X.509 PEM certificates, and JWTs — then extracts IPs, domains, emails, MACs, and hashes for immediate investigation.
                </p>
              </div>
              <label className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md bg-blue-600 text-white hover:bg-blue-700 cursor-pointer shrink-0">
                <Upload className="w-3.5 h-3.5" />
                <span>Upload Encrypted File</span>
                <input
                  type="file"
                  accept=".enc,.pem,.crt,.cer,.asc,.pgp,.bin,.txt,.json,.gz,.zip,.log,.b64,.hex"
                  onChange={handleUploadEncryptedFile}
                  className="sr-only"
                />
              </label>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <div className="lg:col-span-2 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <label className="font-medium text-slate-700 dark:text-slate-300">
                    Ciphertext, Base64, Hex, PEM Certificate, or Vault JSON
                  </label>
                  {encFileBase64 && (
                    <button
                      type="button"
                      onClick={() => {
                        setEncFileBase64('');
                        setEncFileName('payload.txt');
                      }}
                      className="text-xs text-blue-600 dark:text-blue-400 hover:underline"
                    >
                      Clear loaded file ({encFileName})
                    </button>
                  )}
                </div>
                <textarea
                  rows={5}
                  value={encTextPayload}
                  onChange={(e) => {
                    setEncTextPayload(e.target.value);
                    if (encFileBase64) setEncFileBase64('');
                  }}
                  placeholder={
                    encFileBase64
                      ? `Binary/file payload loaded: ${encFileName} (ready to decode — add passphrase or key if required)`
                      : 'Paste Salted__ / U2FsdGVkX1... ciphertext, FindMe encrypted vault JSON, PEM certificate, Base64/Hex stream, or JWT...'
                  }
                  className="w-full p-3 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                />
              </div>

              <div className="space-y-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Passphrase (if password-encrypted)
                  </label>
                  <input
                    type="password"
                    value={encPassphrase}
                    onChange={(e) => setEncPassphrase(e.target.value)}
                    placeholder="Optional PBKDF2 / OpenSSL passphrase"
                    className="w-full px-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                  />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">
                      AES Key (Hex)
                    </label>
                    <input
                      type="text"
                      value={encKeyHex}
                      onChange={(e) => setEncKeyHex(e.target.value)}
                      placeholder="32/48/64 hex"
                      className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">
                      IV / Nonce (Hex)
                    </label>
                    <input
                      type="text"
                      value={encIvHex}
                      onChange={(e) => setEncIvHex(e.target.value)}
                      placeholder="24 or 32 hex"
                      className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                </div>
                <button
                  type="button"
                  disabled={encDecoding || !authSession}
                  onClick={() => void runOracleEncryptedDecode()}
                  className="w-full px-4 py-2 text-xs font-semibold rounded-md bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700 disabled:opacity-50"
                >
                  {encDecoding ? 'Decoding Artifact…' : 'Decode & Extract Observables'}
                </button>
              </div>
            </div>

            {encDecodeError && (
              <div className="p-3 rounded-md border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300">
                {encDecodeError}
              </div>
            )}

            {encDecodeResult && (
              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-4">
                <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
                  <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
                    <div className="text-slate-500 dark:text-slate-400">Detected Format</div>
                    <div className="mt-1 font-semibold text-slate-900 dark:text-slate-100">
                      {encDecodeResult.detectedFormat}
                    </div>
                  </div>
                  <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
                    <div className="text-slate-500 dark:text-slate-400">Cipher / Encoding</div>
                    <div className="mt-1 font-mono text-slate-900 dark:text-slate-100">
                      {encDecodeResult.cipherOrEncoding}
                    </div>
                  </div>
                  <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
                    <div className="text-slate-500 dark:text-slate-400">Decryption Status</div>
                    <div
                      className={`mt-1 font-semibold inline-flex items-center gap-1.5 ${
                        encDecodeResult.decrypted
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-amber-600 dark:text-amber-400'
                      }`}
                    >
                      {encDecodeResult.decrypted ? (
                        <>
                          <Unlock className="w-3.5 h-3.5" />
                          <span>Decrypted / Decoded</span>
                        </>
                      ) : (
                        <>
                          <Lock className="w-3.5 h-3.5" />
                          <span>
                            {encDecodeResult.requiresPassphrase
                              ? 'Passphrase or Key Required'
                              : 'Locked / Unverified'}
                          </span>
                        </>
                      )}
                    </div>
                  </div>
                  <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
                    <div className="text-slate-500 dark:text-slate-400">Size &amp; Input SHA-256</div>
                    <div className="mt-1 font-mono tabular-nums text-slate-900 dark:text-slate-100 truncate" title={encDecodeResult.sha256Input}>
                      {encDecodeResult.byteLength.toLocaleString()} B · {encDecodeResult.sha256Input.slice(0, 12)}…
                    </div>
                  </div>
                </div>

                {encDecodeResult.certificateInfo && (
                  <div className="p-3.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 text-xs space-y-1">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      X.509 Certificate Metadata
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                      <div>Subject: {encDecodeResult.certificateInfo.subject}</div>
                      <div>Issuer: {encDecodeResult.certificateInfo.issuer}</div>
                      <div>
                        Validity: {encDecodeResult.certificateInfo.validFrom} → {encDecodeResult.certificateInfo.validTo}
                      </div>
                      <div className="truncate">Fingerprint: {encDecodeResult.certificateInfo.fingerprint256}</div>
                    </div>
                  </div>
                )}

                {encDecodeResult.notes.length > 0 && (
                  <div className="space-y-1 text-xs text-slate-600 dark:text-slate-300">
                    {encDecodeResult.notes.map((note, idx) => (
                      <div key={idx}>• {note}</div>
                    ))}
                  </div>
                )}

                {encDecodeResult.decryptedText && (
                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                        Decrypted Plaintext Output
                        {encDecodeResult.sha256Output
                          ? ` · SHA-256 ${encDecodeResult.sha256Output.slice(0, 16)}…`
                          : ''}
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy('oracle-decrypted', encDecodeResult.decryptedText!)}
                        className="text-xs text-blue-600 dark:text-blue-400 hover:underline"
                      >
                        {copiedId === 'oracle-decrypted' ? 'Copied' : 'Copy Output'}
                      </button>
                    </div>
                    <pre className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-slate-950 text-xs font-mono text-slate-900 dark:text-slate-100 max-h-64 overflow-auto whitespace-pre-wrap break-all">
                      {encDecodeResult.decryptedText}
                    </pre>
                  </div>
                )}

                {!encDecodeResult.decryptedText && encDecodeResult.decryptedHexPreview && (
                  <div>
                    <div className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Binary Output Hex Preview
                    </div>
                    <pre className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-slate-950 text-xs font-mono text-slate-900 dark:text-slate-100 overflow-x-auto">
                      {encDecodeResult.decryptedHexPreview}
                    </pre>
                  </div>
                )}

                {encDecodeResult.extractedTargets.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-slate-700 dark:text-slate-200 tabular-nums">
                      Observables Extracted From Decrypted Output ({encDecodeResult.extractedTargets.length})
                    </div>
                    <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40">
                      {encDecodeResult.extractedTargets.map((item, idx) => (
                        <div
                          key={`${item.type}-${item.value}-${idx}`}
                          className="p-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                        >
                          <div className="min-w-0">
                            <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 break-all">
                              {item.value}
                            </div>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400">
                              {item.type.toUpperCase()} · {item.reason}
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() =>
                              onPivotTarget ? onPivotTarget(item.value, item.type) : onPivotIp(item.value)
                            }
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300 hover:bg-blue-500/20 shrink-0"
                          >
                            <Crosshair className="w-3 h-3" />
                            <span>Hunt Target</span>
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </section>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200 dark:border-slate-800">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  IOC Defanger &amp; String Transformer
                </h3>
                <select
                  value={cryptoMode}
                  onChange={(e) => setCryptoMode(e.target.value as typeof cryptoMode)}
                  className="px-2.5 py-1 text-xs rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                >
                  <option value="defang">Defang IOC (hxxps / [.])</option>
                  <option value="refang">Refang IOC</option>
                  <option value="b64enc">Base64 Encode</option>
                  <option value="b64dec">Base64 Decode</option>
                  <option value="urlenc">URL Encode</option>
                  <option value="urldec">URL Decode</option>
                  <option value="hexenc">Hex Encode</option>
                  <option value="hexdec">Hex Decode</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1">Input</label>
                <textarea
                  rows={4}
                  value={cryptoInput}
                  onChange={(e) => setCryptoInput(e.target.value)}
                  className="w-full p-3 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                />
              </div>
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-xs text-slate-500 dark:text-slate-400">Transformed Output</label>
                  <button
                    onClick={() => handleCopy('crypto-out', cryptoOutput)}
                    className="text-xs text-blue-600 dark:text-blue-400 hover:underline"
                  >
                    {copiedId === 'crypto-out' ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-slate-950 text-xs font-mono text-slate-900 dark:text-slate-100 whitespace-pre-wrap break-all">
                  {cryptoOutput}
                </pre>
              </div>

              {hashes && (
                <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
                  <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Live Input Digests (Gravatar MD5 &amp; SHA)
                  </div>
                  {(
                    [
                      ['MD5', hashes.md5],
                      ['SHA-1', hashes.sha1],
                      ['SHA-256', hashes.sha256],
                    ] as const
                  ).map(([algo, val]) => (
                    <div key={algo} className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono text-slate-500 dark:text-slate-400 w-16 shrink-0">
                        {algo}
                      </span>
                      <span className="font-mono text-slate-800 dark:text-slate-200 truncate flex-1">
                        {val}
                      </span>
                      <button
                        onClick={() => handleCopy(algo, val)}
                        className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 shrink-0"
                      >
                        {copiedId === algo ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-3 border-b border-slate-200 dark:border-slate-800">
                JWT Token Inspector (Client-Side)
              </h3>
              <div>
                <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1">
                  Encoded JSON Web Token
                </label>
                <textarea
                  rows={3}
                  value={jwtInput}
                  onChange={(e) => setJwtInput(e.target.value)}
                  className="w-full p-3 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                />
              </div>
              {'error' in parsedJwt ? (
                <p className="text-xs text-amber-600 dark:text-amber-400">{parsedJwt.error}</p>
              ) : (
                <div className="space-y-3">
                  <div>
                    <div className="text-xs text-slate-500 dark:text-slate-400 mb-1">Header</div>
                    <pre className="p-3 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-xs font-mono text-slate-800 dark:text-slate-200 overflow-x-auto">
                      {parsedJwt.header}
                    </pre>
                  </div>
                  <div>
                    <div className="text-xs text-slate-500 dark:text-slate-400 mb-1">Payload Claims</div>
                    <pre className="p-3 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-xs font-mono text-slate-800 dark:text-slate-200 overflow-x-auto">
                      {parsedJwt.payload}
                    </pre>
                  </div>
                </div>
              )}
            </section>
          </div>
        </div>
      )}
    </div>
  );
};
