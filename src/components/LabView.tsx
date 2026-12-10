import React, {useEffect, useMemo, useState} from 'react';
import {
  ArrowUpRight,
  Check,
  Copy,
  Crosshair,
  FileImage,
  MailSearch,
  SearchCode,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import type {TargetType} from '../types/osint';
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

interface LabViewProps {
  activeTarget: string;
  activeTargetType: TargetType;
  initialTab: 'dorks' | 'crypto' | 'headers' | 'exif';
  onPivotIp: (ip: string) => void;
}

const SAMPLE_HEADERS = `Delivered-To: analyst@example.org
Return-Path: <bounce-4412@mail-relay.example.com>
Authentication-Results: mx.google.com; dkim=pass header.i=@example.com; spf=pass smtp.mailfrom=mail-relay.example.com; dmarc=pass
Received: from edge-gw02.example.com (edge-gw02.example.com [93.184.216.34]) by mx.example.org with ESMTPS; Mon, 09 Dec 2026 10:14:22 +0000
Received: from app-worker-01 (198.51.100.42) by edge-gw02.example.com with ESMTP; Mon, 09 Dec 2026 10:14:19 +0000
From: Security Advisory <security@example.com>
To: analyst@example.org
Subject: Certificate Renewal Notice
Message-ID: <20261209101419.9912@mail-relay.example.com>`;

export const LabView: React.FC<LabViewProps> = ({
  activeTarget,
  activeTargetType,
  initialTab,
  onPivotIp,
}) => {
  const [tab, setTab] = useState<'dorks' | 'crypto' | 'headers' | 'exif'>(initialTab);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Crypto / Decoder state
  const [cryptoInput, setCryptoInput] = useState('https://example.com/login?token=abc');
  const [cryptoMode, setCryptoMode] = useState<'b64enc' | 'b64dec' | 'urlenc' | 'urldec' | 'hexenc' | 'hexdec' | 'defang' | 'refang'>('defang');
  const [hashes, setHashes] = useState<{md5: string; sha1: string; sha256: string; sha512: string} | null>(null);
  const [jwtInput, setJwtInput] = useState(
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6Ik1lcmlkaWFuIEFuYWx5c3QiLCJyb2xlIjoicmVzZWFyY2hlciJ9.signature'
  );

  // Email headers state
  const [rawHeaders, setRawHeaders] = useState(SAMPLE_HEADERS);

  // EXIF state
  const [imageForensics, setImageForensics] = useState<ImageForensicsResult | null>(null);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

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

  return (
    <div className="space-y-6">
      {/* Segmented Navigation */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-x-auto">
          {(
            [
              ['dorks', 'Search Dork Matrix', SearchCode],
              ['crypto', 'Encoder, Hash & JWT Lab', ShieldCheck],
              ['headers', 'Email Header Tracer', MailSearch],
              ['exif', 'Image & EXIF Forensics', FileImage],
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

      {/* TAB 1: SEARCH DORK MATRIX */}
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

      {/* TAB 2: CRYPTO / DECODER / JWT */}
      {tab === 'crypto' && (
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
      )}

      {/* TAB 3: EMAIL HEADER TRACER */}
      {tab === 'headers' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Raw Email Headers Input
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Paste SMTP headers locally in your browser to reconstruct relay hops and extract originating public IPs.
            </p>
            <textarea
              rows={13}
              value={rawHeaders}
              onChange={(e) => setRawHeaders(e.target.value)}
              className="w-full p-3 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </section>

          <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 pb-2 border-b border-slate-200 dark:border-slate-800">
              Extracted Envelope &amp; Relay Hops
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

            {parsedHeaders.originatingIps.length > 0 && (
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400 mb-2">
                  Public Relay IPs Extracted (Click to Pivot in Profiler)
                </div>
                <div className="flex flex-wrap gap-2">
                  {parsedHeaders.originatingIps.map((ip) => (
                    <button
                      key={ip}
                      onClick={() => onPivotIp(ip)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono rounded border border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300 hover:bg-blue-500/20"
                    >
                      <Crosshair className="w-3 h-3" />
                      <span>{ip}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800 max-h-64 overflow-y-auto">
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
      )}

      {/* TAB 4: IMAGE & EXIF FORENSICS */}
      {tab === 'exif' && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Zero-Upload Client-Side Image &amp; EXIF Inspector
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Files stay strictly in browser memory. Computes SHA-256 file hash, pixel dimensions, and parses embedded JPEG EXIF camera &amp; timestamp tags.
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
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-4 border-t border-slate-200 dark:border-slate-800">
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
                  Extracted EXIF Metadata Tags ({imageForensics.exifTags.length})
                </div>
                {imageForensics.exifTags.length === 0 ? (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    No unstripped JPEG EXIF camera/software tags found in this file.
                  </p>
                ) : (
                  <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md">
                    {imageForensics.exifTags.map((tag) => (
                      <div key={tag.tag} className="px-3 py-2 flex items-center justify-between text-xs">
                        <span className="text-slate-500 dark:text-slate-400">{tag.tag}</span>
                        <span className="font-mono text-slate-900 dark:text-slate-100">{tag.value}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="py-10 text-center border border-dashed border-slate-300 dark:border-slate-700 rounded-lg text-xs text-slate-500 dark:text-slate-400">
              Select a JPEG, PNG, or WebP image to inspect its cryptographic hash and embedded metadata.
            </div>
          )}
        </div>
      )}
    </div>
  );
};
