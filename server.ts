import 'dotenv/config';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {GoogleGenAI, ThinkingLevel, Type} from '@google/genai';
import express, {type Request, type Response} from 'express';
import {getApp, getApps, initializeApp as initializeAdminApp} from 'firebase-admin/app';
import {getAuth as getAdminAuth} from 'firebase-admin/auth';
import type {
  ActivitySnapshot,
  ActivityWatchTarget,
  DiscoveredSiteMatch,
  DnsRecordItem,
  EmailHeaderHopTrace,
  EmailIntelSummary,
  ExtractedFileTarget,
  FileAnalysisResult,
  FileLocationClue,
  GeoIpSummary,
  GeoOverwatchReport,
  GlobalSectorId,
  HashIntelSummary,
  HeaderTraceResponse,
  HttpSurfaceSummary,
  ImageLandmarkClue,
  InvestigationEntity,
  InvestigationResult,
  IpLocatorSource,
  IpOsintIntel,
  LinkedPublicIpMatch,
  MacAddressIntel,
  MacLocationMatch,
  DetectedFaceInfo,
  FaceRecognitionIntel,
  FaceWebMatch,
  MyIpTelemetry,
  PublicRecordCheck,
  ReverseFaceSearchLink,
  PlatformPresence,
  RdapSummary,
  ResolvedMailServerIp,
  SearchTargetHints,
  SubdomainRecord,
  SubjectPortrait,
  TargetType,
  ThreatAssessment,
  IpGeolocationLookupResult,
  MultiHopNode,
  TransactionIntel,
  UsernameLocationClue,
  VideoContainerMetadata,
  VisualGeoAnalysisResult,
  VisualGeoCandidate,
  VisualGeoCitation,
  VisualGeoFeatureSignature,
  WaybackSummary,
  WebMentionItem,
  WorkspaceMemberSummary,
  WorkspaceRole,
} from './src/types/osint.ts';
import {parseVideoContainerMetadata} from './server/videoMeta.ts';
import {
  enforceAiCostQuota,
  enforceAuthRateLimit,
  getAuditLogsForActor,
  getClientIpSafe,
  getUsageSummaryForActor,
  globalApiRateLimiter,
  incrementUsageCounter,
  recordAuditEvent,
  securityHeadersMiddleware,
} from './server/security.ts';
import {
  buildChronosTimeline,
  buildExecutiveSubjectProfile,
  buildNexusEdges,
  buildOracleAnalysis,
  buildVerityReport,
  decodeEncryptedPayloadServer,
  fetchWaybackTimelineSnapshots,
  lookupBusinessAndAssetLinks,
  runGlobalSectorResearch,
} from './server/pillars.ts';
import {
  correlateIocsWithThreatFeeds,
  getLiveThreatFeedCatalog,
} from './server/threatIntel.ts';
import {
  appendThreatIntelToEntitiesAndGraph,
  executeAutonomousPivots,
  extractPublicLocationFromProfileHtml,
  extractPublicLocationFromText,
  extractPublicPostLocationSignals,
  extractSocialLinksFromHtml,
  ingestHintFacePhoto,
  type ExtractedSocialAnchor,
  type ParsedMetaHandleSpec,
  type PublicPostRecordInput,
} from './server/nexusEngine.ts';
import {
  fetchNasaEonetHazards,
  fetchNoaaWeatherAlerts,
  fetchOpenMeteoWeather,
  fetchUsgsEarthquakes,
  getPublicEnvironmentBundle,
  resolveTargetAnchorCoordinates,
  runGeoOverwatch,
} from './server/geoSentinel.ts';
import {runActivityWatchCheck} from './server/activitySentinel.ts';
import {geoEngine} from './server/geoEngine.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function readCliFlag(name: string): string | undefined {
  const prefix = `--${name}=`;
  for (let i = 0; i < process.argv.length; i += 1) {
    const arg = process.argv[i];
    if (arg.startsWith(prefix)) {
      return arg.slice(prefix.length);
    }
    if (arg === `--${name}` && i + 1 < process.argv.length) {
      return process.argv[i + 1];
    }
  }
  return undefined;
}

const PORT = Number(readCliFlag('port') || process.env.PORT || 3000);
const HOST = readCliFlag('host') || process.env.HOST || '0.0.0.0';
const FETCH_TIMEOUT_MS = 7500;

const DOMAIN_REGEX = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;
const EMAIL_REGEX = /^[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}$/;
const USERNAME_REGEX = /^[a-zA-Z0-9._-]{2,39}$/;
const HASH_REGEX = /^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$|^[a-fA-F0-9]{128}$|^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/;
const MAC_REGEX = /^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$|^(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}$|^[0-9A-Fa-f]{12}$/;

function normalizeMacAddress(raw: string): {
  macColon: string;
  macHyphen: string;
  macPlain: string;
  ouiPrefix: string;
  firstByte: number;
} | null {
  const cleaned = raw.trim().replace(/^(?:mac|bssid)\s*[:=]?\s*/i, '');
  if (!MAC_REGEX.test(cleaned)) return null;
  const hex = cleaned.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
  if (hex.length !== 12) return null;
  const pairs = hex.match(/.{2}/g)!;
  return {
    macColon: pairs.join(':'),
    macHyphen: pairs.join('-'),
    macPlain: hex,
    ouiPrefix: pairs.slice(0, 3).join(':'),
    firstByte: Number.parseInt(pairs[0], 16),
  };
}

const FREE_EMAIL_PROVIDERS = new Set([
  'gmail.com',
  'yahoo.com',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'icloud.com',
  'proton.me',
  'protonmail.com',
  'aol.com',
  'gmx.com',
  'yandex.com',
  'zoho.com',
  'fastmail.com',
  'tutanota.com',
  'tuta.io',
  'mail.com',
]);

const DISPOSABLE_EMAIL_PROVIDERS = new Set([
  'mailinator.com',
  'guerrillamail.com',
  '10minutemail.com',
  'temp-mail.org',
  'tempmail.com',
  'yopmail.com',
  'sharklasers.com',
  'trashmail.com',
  'getnada.com',
  'dispostable.com',
]);

function isPrivateOrReservedIp(ip: string): boolean {
  const version = net.isIP(ip);
  if (version === 4) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return true;
    }
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (version === 6) {
    const normalized = ip.toLowerCase();
    if (
      normalized === '::' ||
      normalized === '::1' ||
      normalized.startsWith('fc') ||
      normalized.startsWith('fd') ||
      normalized.startsWith('fe80') ||
      normalized.startsWith('::ffff:127.') ||
      normalized.startsWith('::ffff:10.') ||
      normalized.startsWith('::ffff:169.254.') ||
      normalized.startsWith('::ffff:192.168.')
    ) {
      return true;
    }
    return false;
  }
  return true;
}

function isBlockedHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase().trim();
  return (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.arpa')
  );
}

async function ensurePublicHostname(hostname: string): Promise<boolean> {
  if (isBlockedHostname(hostname)) return false;
  if (net.isIP(hostname) !== 0) {
    return !isPrivateOrReservedIp(hostname);
  }
  try {
    const results = await dns.lookup(hostname, {all: true});
    if (results.length === 0) return false;
    return results.every((entry) => !isPrivateOrReservedIp(entry.address));
  } catch {
    return false;
  }
}

export function detectTargetType(raw: string): TargetType {
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (
    lower.includes('confirmed') ||
    lower.includes('shs') ||
    lower.includes('ksh') ||
    lower.includes('sent to') ||
    lower.includes('received from') ||
    lower.includes('paypal') ||
    lower.includes('venmo') ||
    lower.includes('cash app') ||
    lower.includes('cashtag') ||
    lower.includes('$') ||
    lower.includes('stripe') ||
    lower.includes('zelle') ||
    lower.includes('txid') ||
    lower.includes('0x') ||
    /^[a-z0-9]{10}\s+confirmed\.?/i.test(trimmed)
  ) {
    return 'mpesa';
  }
  if (/^\+?\d{7,15}$/.test(trimmed.replace(/[\s()-]/g, ''))) {
    return 'phone';
  }
  if (/^https?:\/\//i.test(trimmed)) return 'url';
  if (normalizeMacAddress(trimmed)) return 'mac';
  if (net.isIP(trimmed) !== 0) return 'ip';
  if (EMAIL_REGEX.test(trimmed)) return 'email';
  if (HASH_REGEX.test(trimmed)) return 'hash';
  if (DOMAIN_REGEX.test(trimmed)) return 'domain';
  return 'username';
}

async function fetchJsonWithTimeout<T>(url: string, headers: Record<string, string> = {}): Promise<T | null> {
  try {
    const res = await fetch(url, {
      headers: {
        'User-Agent': 'FindMe-OSINT-Workbench/1.0 (Passive Security Research)',
        Accept: 'application/json, application/rdap+json',
        ...headers,
      },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  }
}

let ianaRdapTldCache: Map<string, string> | null = null;

async function getRdapBaseForDomain(domain: string): Promise<string> {
  const parts = domain.toLowerCase().split('.');
  const tld = parts[parts.length - 1];
  if (!ianaRdapTldCache) {
    interface IanaBootstrap {
      services?: Array<[string[], string[]]>;
    }
    const data = await fetchJsonWithTimeout<IanaBootstrap>('https://data.iana.org/rdap/dns.json');
    const map = new Map<string, string>();
    if (data?.services) {
      for (const [tlds, urls] of data.services) {
        const base = urls[0];
        if (!base) continue;
        for (const t of tlds) {
          map.set(t.toLowerCase(), base.endsWith('/') ? base : `${base}/`);
        }
      }
    }
    if (map.size > 0) {
      ianaRdapTldCache = map;
    }
  }
  const fromIana = ianaRdapTldCache?.get(tld);
  if (fromIana) return fromIana;
  if (tld === 'com' || tld === 'net') return `https://rdap.verisign.com/${tld}/v1/`;
  if (tld === 'org') return 'https://rdap.publicinterestregistry.org/rdap/';
  return 'https://rdap.org/';
}

async function queryDoh(name: string, recordType: string): Promise<DnsRecordItem[]> {
  interface DohAnswer {
    name: string;
    type: number;
    TTL: number;
    data: string;
  }
  interface DohResponse {
    Answer?: DohAnswer[];
  }
  const encodedName = encodeURIComponent(name);
  const encodedType = encodeURIComponent(recordType);
  const cfData = await fetchJsonWithTimeout<DohResponse>(
    `https://cloudflare-dns.com/dns-query?name=${encodedName}&type=${encodedType}`,
    {Accept: 'application/dns-json'}
  );
  const data =
    cfData ??
    (await fetchJsonWithTimeout<DohResponse>(
      `https://dns.google/resolve?name=${encodedName}&type=${encodedType}`
    ));
  if (!data?.Answer) return [];
  return data.Answer.map((ans) => ({
    type: recordType,
    name: ans.name.replace(/\.$/, ''),
    ttl: ans.TTL,
    data: ans.data.replace(/^"|"$/g, ''),
  }));
}

async function lookupDomainDns(domain: string): Promise<{
  records: DnsRecordItem[];
  spf?: string;
  dmarc?: string;
}> {
  const types = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CAA', 'SOA'];
  const [mainResults, dmarcResults] = await Promise.all([
    Promise.all(types.map((t) => queryDoh(domain, t))),
    queryDoh(`_dmarc.${domain}`, 'TXT'),
  ]);
  const records = [...mainResults.flat(), ...dmarcResults.map((r) => ({...r, type: 'DMARC'}))];
  const spf = records.find((r) => r.type === 'TXT' && r.data.toLowerCase().includes('v=spf1'))?.data;
  const dmarc = records.find((r) => r.type === 'DMARC' && r.data.toLowerCase().includes('v=dmarc1'))?.data;
  return {records, spf, dmarc};
}

async function lookupRdapDomain(domain: string): Promise<RdapSummary | undefined> {
  interface RdapEvent {
    eventAction?: string;
    eventDate?: string;
  }
  interface RdapEntity {
    roles?: string[];
    vcardArray?: [string, Array<[string, Record<string, unknown>, string, string]>];
  }
  interface RdapDomainResponse {
    handle?: string;
    ldhName?: string;
    status?: string[];
    events?: RdapEvent[];
    nameservers?: Array<{ldhName?: string}>;
    entities?: RdapEntity[];
  }
  const base = await getRdapBaseForDomain(domain);
  const url = `${base}domain/${encodeURIComponent(domain)}`;
  const data = await fetchJsonWithTimeout<RdapDomainResponse>(url);
  if (!data) return undefined;

  let registrar: string | undefined;
  const registrarEntity = data.entities?.find((e) => e.roles?.includes('registrar'));
  if (registrarEntity?.vcardArray?.[1]) {
    const fnEntry = registrarEntity.vcardArray[1].find((item) => item[0] === 'fn');
    if (fnEntry && typeof fnEntry[3] === 'string') {
      registrar = fnEntry[3];
    }
  }

  const findEvent = (action: string) =>
    data.events?.find((ev) => ev.eventAction === action)?.eventDate;

  return {
    handle: data.handle,
    name: data.ldhName,
    registrar,
    statuses: data.status ?? [],
    createdAt: findEvent('registration'),
    updatedAt: findEvent('last changed') ?? findEvent('last update of RDAP database'),
    expiresAt: findEvent('expiration'),
    nameservers: (data.nameservers ?? [])
      .map((ns) => ns.ldhName?.toLowerCase())
      .filter((v): v is string => Boolean(v)),
    rawUrl: url,
  };
}

async function lookupRdapIp(ip: string): Promise<RdapSummary | undefined> {
  interface RdapIpResponse {
    handle?: string;
    name?: string;
    startAddress?: string;
    endAddress?: string;
    country?: string;
    status?: string[];
    events?: Array<{eventAction?: string; eventDate?: string}>;
    cidr0_cidrs?: Array<{v4prefix?: string; v6prefix?: string; length?: number}>;
  }
  const rdapOrgUrl = `https://rdap.org/ip/${encodeURIComponent(ip)}`;
  const arinUrl = `https://rdap.arin.net/registry/ip/${encodeURIComponent(ip)}`;
  const data =
    (await fetchJsonWithTimeout<RdapIpResponse>(rdapOrgUrl)) ??
    (await fetchJsonWithTimeout<RdapIpResponse>(arinUrl)) ??
    (await fetchJsonWithTimeout<RdapIpResponse>(`https://rdap.db.ripe.net/ip/${encodeURIComponent(ip)}`));
  if (!data) return undefined;
  const cidrObj = data.cidr0_cidrs?.[0];
  const cidr = cidrObj
    ? `${cidrObj.v4prefix ?? cidrObj.v6prefix}/${cidrObj.length}`
    : data.startAddress && data.endAddress
      ? `${data.startAddress} - ${data.endAddress}`
      : undefined;
  return {
    handle: data.handle,
    name: data.name,
    country: data.country,
    cidr,
    statuses: data.status ?? [],
    createdAt: data.events?.find((e) => e.eventAction === 'registration')?.eventDate,
    updatedAt: data.events?.find((e) => e.eventAction === 'last changed')?.eventDate,
    nameservers: [],
    rawUrl: rdapOrgUrl,
  };
}

async function lookupSubdomains(domain: string): Promise<SubdomainRecord[]> {
  interface CrtEntry {
    name_value?: string;
    issuer_name?: string;
    not_after?: string;
  }
  const seen = new Map<string, SubdomainRecord>();
  const targetLower = domain.toLowerCase();

  const htPromise = (async () => {
    try {
      const res = await fetch(
        `https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`,
        {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(3000),
        }
      );
      if (!res.ok) return;
      const text = await res.text();
      if (text.startsWith('error') || text.includes('API count exceeded')) return;
      for (const line of text.split(/\r?\n/)) {
        const [host, ip] = line.split(',');
        const cleaned = host?.trim().toLowerCase();
        if (cleaned && cleaned.endsWith(targetLower) && !seen.has(cleaned)) {
          seen.set(cleaned, {
            hostname: cleaned,
            issuer: ip ? `DNS A · ${ip.trim()}` : 'DNS Host Index',
          });
        }
        if (seen.size >= 60) break;
      }
    } catch {
      // ignore timeout
    }
  })();

  const crtPromise = (async () => {
    try {
      const res = await fetch(
        `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`,
        {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0', Accept: 'application/json'},
          signal: AbortSignal.timeout(2800),
        }
      );
      if (!res.ok) return;
      const data = (await res.json()) as CrtEntry[];
      if (!Array.isArray(data)) return;
      for (const row of data.slice(0, 300)) {
        const names = (row.name_value ?? '').split('\n');
        for (const rawName of names) {
          const cleaned = rawName.trim().toLowerCase().replace(/^\*\./, '');
          if (!cleaned || !cleaned.endsWith(targetLower) || cleaned.includes('*')) continue;
          if (!seen.has(cleaned)) {
            const issuerMatch = row.issuer_name?.match(/O=([^,]+)/);
            seen.set(cleaned, {
              hostname: cleaned,
              issuer: issuerMatch?.[1]?.trim() ?? row.issuer_name,
              notAfter: row.not_after,
            });
          }
          if (seen.size >= 60) break;
        }
        if (seen.size >= 60) break;
      }
    } catch {
      // crt.sh frequently throttles; HackerTarget covers fast host enumeration
    }
  })();

  await Promise.allSettled([htPromise, crtPromise]);
  return Array.from(seen.values()).sort((a, b) => a.hostname.localeCompare(b.hostname));
}

async function lookupGeoIp(ip: string): Promise<GeoIpSummary | undefined> {
  if (isPrivateOrReservedIp(ip)) return undefined;
  interface IpWhoResponse {
    success?: boolean;
    ip?: string;
    country?: string;
    country_code?: string;
    region?: string;
    city?: string;
    latitude?: number;
    longitude?: number;
    timezone?: {id?: string};
    connection?: {asn?: number; org?: string; isp?: string; domain?: string};
  }

  let reverseDns: string | undefined;
  if (net.isIPv4(ip)) {
    const ptrName = `${ip.split('.').reverse().join('.')}.in-addr.arpa`;
    const ptrRecords = await queryDoh(ptrName, 'PTR');
    reverseDns = ptrRecords[0]?.data?.replace(/\.$/, '');
  }

  const data = await fetchJsonWithTimeout<IpWhoResponse>(
    `https://ipwho.is/${encodeURIComponent(ip)}`
  );
  if (!data || data.success === false) {
    return reverseDns ? {ip, reverseDns} : undefined;
  }
  return {
    ip: data.ip ?? ip,
    country: data.country,
    countryCode: data.country_code,
    region: data.region,
    city: data.city,
    latitude: data.latitude,
    longitude: data.longitude,
    timezone: data.timezone?.id,
    asn: data.connection?.asn ? `AS${data.connection.asn}` : undefined,
    org: data.connection?.org,
    isp: data.connection?.isp,
    reverseDns,
    attribution: 'IPWhois / Public DNS PTR Registry',
    updatedAt: new Date().toISOString(),
  };
}

async function resolveTargetIpGeolocationSecure(rawQuery: string): Promise<IpGeolocationLookupResult> {
  const trimmed = rawQuery.trim();
  if (!trimmed || trimmed.length > 255) {
    throw new Error('Provide a valid public IP address, domain, or URL.');
  }

  let resolvedIp = '';
  let resolvedHost: string | undefined;
  let attribution = 'Direct Public IP Geolocation (IPWhois / IPinfo / RDAP)';

  if (net.isIP(trimmed) !== 0) {
    if (isPrivateOrReservedIp(trimmed)) {
      throw new Error('Private, loopback, or reserved IP ranges cannot be geolocated.');
    }
    resolvedIp = trimmed;
  } else {
    let host = trimmed.toLowerCase();
    if (/^https?:\/\//i.test(trimmed)) {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error('Only HTTP/HTTPS public host URLs are permitted.');
      }
      host = parsed.hostname.toLowerCase();
    } else {
      host = host.replace(/^@+/, '').split('/')[0].split(':')[0];
    }

    if (!DOMAIN_REGEX.test(host) || isBlockedHostname(host)) {
      throw new Error('Hostname is invalid or belongs to a blocked/internal network.');
    }

    resolvedHost = host;
    const [aRecords, aaaaRecords] = await Promise.all([
      queryDoh(host, 'A'),
      queryDoh(host, 'AAAA'),
    ]);
    const candidateIp = [...aRecords, ...aaaaRecords]
      .map((r) => r.data.trim())
      .find((ip) => net.isIP(ip) !== 0 && !isPrivateOrReservedIp(ip));

    if (!candidateIp) {
      throw new Error(`No public routable IP address resolved for ${host}.`);
    }
    resolvedIp = candidateIp;
    attribution = `Public Infrastructure Host IP (${host})`;
  }

  const [geoSettled, rdapSettled] = await Promise.allSettled([
    lookupGeoIp(resolvedIp),
    lookupRdapIp(resolvedIp),
  ]);

  let geoIp: GeoIpSummary =
    geoSettled.status === 'fulfilled' && geoSettled.value
      ? geoSettled.value
      : {ip: resolvedIp, attribution, updatedAt: new Date().toISOString()};

  const rdap = rdapSettled.status === 'fulfilled' ? rdapSettled.value : undefined;
  const ipOsint = await lookupIpOsint(resolvedIp, geoIp);

  const ipinfoLoc = ipOsint?.locatorSources.find(
    (s) => s.provider === 'IPinfo.io' && s.latitude !== undefined && s.longitude !== undefined
  );
  if (ipinfoLoc && (geoIp.latitude === undefined || geoIp.longitude === undefined)) {
    geoIp = {
      ...geoIp,
      city: geoIp.city ?? ipinfoLoc.city,
      region: geoIp.region ?? ipinfoLoc.region,
      country: geoIp.country ?? ipinfoLoc.country,
      latitude: ipinfoLoc.latitude,
      longitude: ipinfoLoc.longitude,
      org: geoIp.org ?? ipinfoLoc.org,
    };
  }

  geoIp = {
    ...geoIp,
    resolvedHost: resolvedHost ?? geoIp.resolvedHost,
    attribution,
    updatedAt: new Date().toISOString(),
  };

  return {
    query: trimmed,
    resolvedIp,
    resolvedHost,
    attribution,
    geoIp,
    ipOsint,
    rdap,
    timestamp: new Date().toISOString(),
  };
}

async function lookupIpOsint(ip: string, primaryGeoIp?: GeoIpSummary): Promise<IpOsintIntel | undefined> {
  if (net.isIP(ip) === 0 || isPrivateOrReservedIp(ip)) return undefined;

  interface IpInfoResp {
    ip?: string;
    hostname?: string;
    city?: string;
    region?: string;
    country?: string;
    loc?: string;
    org?: string;
    postal?: string;
    anycast?: boolean;
  }
  interface ShodanInternetDbResp {
    ip?: string;
    ports?: number[];
    hostnames?: string[];
    cpes?: string[];
    vulns?: string[];
    tags?: string[];
  }
  interface RipeStatNetInfoResp {
    data?: {
      prefix?: string;
      asns?: string[];
    };
  }

  const [ipinfoRes, shodanRes, ripeRes] = await Promise.allSettled([
    fetchJsonWithTimeout<IpInfoResp>(`https://ipinfo.io/${encodeURIComponent(ip)}/json`),
    fetchJsonWithTimeout<ShodanInternetDbResp>(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`),
    fetchJsonWithTimeout<RipeStatNetInfoResp>(
      `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`
    ),
  ]);

  const ipinfo = ipinfoRes.status === 'fulfilled' ? ipinfoRes.value : null;
  const shodan = shodanRes.status === 'fulfilled' ? shodanRes.value : null;
  const ripe = ripeRes.status === 'fulfilled' ? ripeRes.value : null;

  const locatorSources: IpLocatorSource[] = [];
  if (primaryGeoIp && (primaryGeoIp.city || primaryGeoIp.country || primaryGeoIp.latitude !== undefined)) {
    locatorSources.push({
      provider: 'IPWhois GeoIP',
      city: primaryGeoIp.city,
      region: primaryGeoIp.region,
      country: primaryGeoIp.country,
      latitude: primaryGeoIp.latitude,
      longitude: primaryGeoIp.longitude,
      org: primaryGeoIp.org ?? primaryGeoIp.isp,
    });
  }

  if (ipinfo && (ipinfo.city || ipinfo.country || ipinfo.loc)) {
    const [latStr, lngStr] = (ipinfo.loc ?? '').split(',');
    const lat = Number.parseFloat(latStr ?? '');
    const lng = Number.parseFloat(lngStr ?? '');
    locatorSources.push({
      provider: 'IPinfo.io',
      city: ipinfo.city,
      region: ipinfo.region,
      country: ipinfo.country,
      postal: ipinfo.postal,
      latitude: Number.isFinite(lat) ? lat : undefined,
      longitude: Number.isFinite(lng) ? lng : undefined,
      org: ipinfo.org,
    });
  }

  const tags = Array.isArray(shodan?.tags) ? shodan.tags : [];
  const orgHay = `${primaryGeoIp?.org ?? ''} ${primaryGeoIp?.isp ?? ''} ${ipinfo?.org ?? ''}`.toLowerCase();
  const networkClassification: IpOsintIntel['networkClassification'] = tags.includes('tor')
    ? 'Tor / Anonymizer'
    : ipinfo?.anycast
      ? 'Anycast Infrastructure'
      : tags.includes('cloud') ||
          /(amazon|aws|google|cloudflare|microsoft|azure|digitalocean|linode|ovh|hetzner|oracle|fastly)/i.test(orgHay)
        ? 'Cloud / Datacenter'
        : primaryGeoIp?.isp || ipinfo?.org
          ? 'Residential / Business ISP'
          : 'Public Network';

  const encodedIp = encodeURIComponent(ip);
  const hostnames = Array.from(
    new Set([
      ...(Array.isArray(shodan?.hostnames) ? shodan.hostnames : []),
      ...(ipinfo?.hostname ? [ipinfo.hostname] : []),
      ...(primaryGeoIp?.reverseDns ? [primaryGeoIp.reverseDns] : []),
    ])
  ).slice(0, 10);

  return {
    ip,
    networkClassification,
    anycast: ipinfo?.anycast,
    bgpPrefix: ripe?.data?.prefix,
    asns: Array.isArray(ripe?.data?.asns) ? ripe.data.asns.map((a) => `AS${a}`) : undefined,
    openPorts: Array.isArray(shodan?.ports) ? shodan.ports.slice(0, 24) : [],
    hostnames,
    cpes: Array.isArray(shodan?.cpes) ? shodan.cpes.slice(0, 12) : [],
    vulns: Array.isArray(shodan?.vulns) ? shodan.vulns.slice(0, 12) : [],
    tags,
    locatorSources,
    legalToolLinks: [
      {label: 'IPLocation.net', category: 'Multi-DB Locator', url: `https://www.iplocation.net/ip-lookup?query=${encodedIp}`},
      {label: 'IPinfo.io', category: 'GeoIP & ASN', url: `https://ipinfo.io/${encodedIp}`},
      {label: 'WhatIsMyIPAddress', category: 'IP Locator', url: `https://whatismyipaddress.com/ip/${encodedIp}`},
      {label: 'Shodan Host', category: 'Open Ports & Banners', url: `https://www.shodan.io/host/${encodedIp}`},
      {label: 'Censys Hosts', category: 'TLS & Services', url: `https://search.censys.io/hosts/${encodedIp}`},
      {label: 'BGP.he.net', category: 'BGP & Routing', url: `https://bgp.he.net/ip/${encodedIp}`},
      {label: 'AbuseIPDB', category: 'Abuse Reports', url: `https://www.abuseipdb.com/check/${encodedIp}`},
      {label: 'GreyNoise', category: 'Internet Scanner', url: `https://viz.greynoise.io/ip/${encodedIp}`},
      {label: 'Cisco Talos', category: 'Reputation', url: `https://talosintelligence.com/reputation_center/lookup?search=${encodedIp}`},
      {label: 'VirusTotal', category: 'Threat Intel', url: `https://www.virustotal.com/gui/ip-address/${encodedIp}`},
    ],
  };
}

async function probeHttpSurface(
  targetUrl: string,
  outSocialAnchors?: ExtractedSocialAnchor[]
): Promise<HttpSurfaceSummary | undefined> {
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return undefined;
  const isSafe = await ensurePublicHostname(parsed.hostname);
  if (!isSafe) return undefined;

  try {
    const res = await fetch(parsed.toString(), {
      method: 'GET',
      redirect: 'manual',
      headers: {
        'User-Agent': 'FindMe-OSINT-Workbench/1.0',
        Accept: 'text/html,application/xhtml+xml,*/*',
      },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });

    const server = res.headers.get('server') ?? undefined;
    const poweredBy = res.headers.get('x-powered-by') ?? undefined;
    const redirectLocation = res.headers.get('location') ?? undefined;

    const securityHeadersList = [
      'strict-transport-security',
      'content-security-policy',
      'x-frame-options',
      'x-content-type-options',
      'referrer-policy',
      'permissions-policy',
    ];
    const securityHeaders = securityHeadersList.map((name) => {
      const val = res.headers.get(name);
      return {
        name,
        present: Boolean(val),
        value: val ?? undefined,
      };
    });

    let title: string | undefined;
    const tech = new Set<string>();
    if (server) tech.add(server.split('/')[0]);
    if (poweredBy) tech.add(poweredBy.split('/')[0]);
    if (res.headers.get('cf-ray')) tech.add('Cloudflare');
    if (res.headers.get('x-vercel-id')) tech.add('Vercel');
    if (res.headers.get('x-amz-cf-id')) tech.add('AWS CloudFront');
    if (res.headers.get('x-github-request-id')) tech.add('GitHub Pages');

    const contentType = res.headers.get('content-type') ?? '';
    if (contentType.includes('text/html') && res.body) {
      const reader = res.body.getReader();
      let html = '';
      const decoder = new TextDecoder();
      while (html.length < 48000) {
        const chunk = await reader.read();
        if (chunk.done) break;
        html += decoder.decode(chunk.value, {stream: true});
      }
      await reader.cancel().catch(() => undefined);

      const titleMatch = html.match(/<title[^>]*>([^<]{1,200})<\/title>/i);
      if (titleMatch?.[1]) {
        title = titleMatch[1].replace(/\s+/g, ' ').trim();
      }
      if (/wp-content|wp-includes/i.test(html)) tech.add('WordPress');
      if (/__NEXT_DATA__/i.test(html)) tech.add('Next.js');
      if (/__nuxt/i.test(html)) tech.add('Nuxt');
      if (/data-reactroot|react-dom/i.test(html)) tech.add('React');
      if (/ng-version/i.test(html)) tech.add('Angular');
      if (/shopify/i.test(html)) tech.add('Shopify');
      if (/gtag\(|googletagmanager/i.test(html)) tech.add('Google Tag Manager');

      if (outSocialAnchors) {
        outSocialAnchors.push(...extractSocialLinksFromHtml(html));
      }
    }

    return {
      url: parsed.toString(),
      statusCode: res.status,
      server,
      poweredBy,
      title,
      technologies: Array.from(tech),
      securityHeaders,
      redirectLocation,
    };
  } catch {
    return undefined;
  }
}

async function lookupWayback(target: string): Promise<WaybackSummary | undefined> {
  interface WaybackResponse {
    archived_snapshots?: {
      closest?: {
        available?: boolean;
        url?: string;
        timestamp?: string;
        status?: string;
      };
    };
  }
  const data = await fetchJsonWithTimeout<WaybackResponse>(
    `https://archive.org/wayback/available?url=${encodeURIComponent(target)}`
  );
  const closest = data?.archived_snapshots?.closest;
  if (!closest) return {available: false};
  return {
    available: Boolean(closest.available),
    snapshotUrl: closest.url,
    timestamp: closest.timestamp,
    status: closest.status,
  };
}

async function lookupUsernamePlatforms(username: string): Promise<PlatformPresence[]> {
  if (!USERNAME_REGEX.test(username)) return [];
  const encoded = encodeURIComponent(username);
  const crossLinkedAccounts: PlatformPresence[] = [];

  const pushCrossLink = (entry: PlatformPresence) => {
    if (!/^https?:\/\//i.test(entry.url)) return;
    if (!crossLinkedAccounts.some((c) => c.platform.toLowerCase() === entry.platform.toLowerCase())) {
      crossLinkedAccounts.push(entry);
    }
  };

  const checks: Array<Promise<PlatformPresence>> = [
    // GitHub (profile + top updated public repositories + Twitter/website cross-links)
    (async (): Promise<PlatformPresence> => {
      interface GhUser {
        login: string;
        name?: string;
        bio?: string;
        company?: string;
        location?: string;
        blog?: string;
        twitter_username?: string;
        public_repos?: number;
        followers?: number;
        following?: number;
        created_at?: string;
        avatar_url?: string;
        html_url: string;
      }
      interface GhRepo {
        name?: string;
        description?: string;
        language?: string;
        stargazers_count?: number;
      }
      try {
        const [res, reposRes] = await Promise.all([
          fetch(`https://api.github.com/users/${encoded}`, {
            headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0', Accept: 'application/vnd.github+json'},
            signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
          }),
          fetch(`https://api.github.com/users/${encoded}/repos?sort=updated&per_page=3`, {
            headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0', Accept: 'application/vnd.github+json'},
            signal: AbortSignal.timeout(4500),
          }).catch(() => null),
        ]);
        if (res.status === 404) {
          return {platform: 'GitHub', category: 'Developer', status: 'not_found', handle: `@${username}`, url: `https://github.com/${encoded}`, provider: 'Direct API'};
        }
        if (res.status === 403 || res.status === 429) {
          return {platform: 'GitHub', category: 'Developer', status: 'rate_limited', handle: `@${username}`, url: `https://github.com/${encoded}`, provider: 'Direct API'};
        }
        if (!res.ok) {
          return {platform: 'GitHub', category: 'Developer', status: 'error', handle: `@${username}`, url: `https://github.com/${encoded}`, provider: 'Direct API'};
        }
        const data = (await res.json()) as GhUser;
        const highlights: string[] = [];
        if (reposRes && reposRes.ok) {
          const repos = (await reposRes.json()) as GhRepo[];
          if (Array.isArray(repos)) {
            for (const r of repos.slice(0, 3)) {
              if (!r?.name) continue;
              const stats = [r.language, r.stargazers_count ? `${r.stargazers_count} stars` : ''].filter(Boolean).join(' · ');
              highlights.push(stats ? `${r.name} (${stats})` : r.name);
            }
          }
        }
        const verifiedLinks: string[] = [];
        if (data.blog && /^https?:\/\//i.test(data.blog)) verifiedLinks.push(data.blog);
        if (data.twitter_username) {
          const xUrl = `https://x.com/${encodeURIComponent(data.twitter_username)}`;
          verifiedLinks.push(xUrl);
          pushCrossLink({
            platform: 'X',
            category: 'Social',
            status: 'found',
            url: xUrl,
            handle: `@${data.twitter_username}`,
            displayName: data.name || data.twitter_username,
            bio: `Linked directly from verified GitHub profile (@${data.login})`,
            summary: `@${data.twitter_username} (linked on GitHub)`,
            provider: 'GitHub Bio Cross-Link',
            associatedFrom: `GitHub (@${data.login})`,
            metadata: {
              Handle: `@${data.twitter_username}`,
              ...(data.name ? {Name: data.name} : {}),
            },
          });
        }
        for (const anchor of extractSocialLinksFromHtml([data.bio, data.blog].filter(Boolean).join('\n'))) {
          verifiedLinks.push(anchor.url);
          pushCrossLink({
            platform: anchor.platform,
            category: anchor.category,
            status: 'found',
            url: anchor.url,
            handle: anchor.handle,
            displayName: data.name || anchor.handle,
            bio: `Associated social profile linked from GitHub (@${data.login})`,
            summary: `Associated ${anchor.platform} profile (${anchor.handle || anchor.url})`,
            provider: 'GitHub Bio Cross-Link',
            associatedFrom: `GitHub (@${data.login})`,
            metadata: anchor.handle ? {Handle: anchor.handle} : undefined,
          });
        }
        const bioLoc = !data.location?.trim() ? extractPublicLocationFromText(data.bio) : null;
        const ghLocLabel = data.location?.trim() || bioLoc?.locationLabel;
        return {
          platform: 'GitHub',
          category: 'Developer',
          status: 'found',
          url: data.html_url,
          handle: `@${data.login}`,
          displayName: data.name || data.login,
          bio: data.bio || undefined,
          highlights: highlights.length > 0 ? highlights : undefined,
          verifiedLinks: verifiedLinks.length > 0 ? Array.from(new Set(verifiedLinks)).slice(0, 6) : undefined,
          avatarUrl: data.avatar_url,
          summary: [data.name, data.bio, ghLocLabel].filter(Boolean).join(' · ') || 'Active GitHub profile',
          provider: 'Verified API',
          ...(ghLocLabel
            ? {
                locationLabel: ghLocLabel,
                locationSource: data.location?.trim() ? 'Profile Location Field' : bioLoc!.locationSource,
                locationPrecision: 'city_region' as const,
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            Handle: `@${data.login}`,
            ...(data.name ? {Name: data.name} : {}),
            ...(data.company ? {Company: data.company} : {}),
            ...(ghLocLabel ? {Location: ghLocLabel} : {}),
            ...(data.blog ? {Website: data.blog} : {}),
            ...(data.bio ? {Bio: data.bio} : {}),
            Repos: data.public_repos ?? 0,
            Followers: data.followers ?? 0,
            Following: data.following ?? 0,
            ...(data.created_at ? {Joined: data.created_at.slice(0, 10)} : {}),
          },
        };
      } catch {
        return {platform: 'GitHub', category: 'Developer', status: 'error', handle: `@${username}`, url: `https://github.com/${encoded}`, provider: 'Direct API'};
      }
    })(),

    // GitLab
    (async (): Promise<PlatformPresence> => {
      interface GlUser {
        username: string;
        name?: string;
        avatar_url?: string;
        web_url: string;
        state?: string;
      }
      try {
        const res = await fetch(`https://gitlab.com/api/v4/users?username=${encoded}`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (!res.ok) {
          return {platform: 'GitLab', category: 'Developer', status: 'error', handle: `@${username}`, url: `https://gitlab.com/${encoded}`, provider: 'Direct API'};
        }
        const users = (await res.json()) as GlUser[];
        if (!Array.isArray(users) || users.length === 0) {
          return {platform: 'GitLab', category: 'Developer', status: 'not_found', handle: `@${username}`, url: `https://gitlab.com/${encoded}`, provider: 'Direct API'};
        }
        const u = users[0];
        return {
          platform: 'GitLab',
          category: 'Developer',
          status: 'found',
          url: u.web_url,
          handle: `@${u.username}`,
          displayName: u.name || u.username,
          avatarUrl: u.avatar_url,
          summary: u.name ? `${u.name} (${u.state ?? 'active'})` : 'Active GitLab account',
          provider: 'Verified API',
          metadata: {
            Handle: `@${u.username}`,
            ...(u.name ? {Name: u.name} : {}),
          },
        };
      } catch {
        return {platform: 'GitLab', category: 'Developer', status: 'error', handle: `@${username}`, url: `https://gitlab.com/${encoded}`, provider: 'Direct API'};
      }
    })(),

    // Hacker News
    (async (): Promise<PlatformPresence> => {
      interface HnUser {
        id: string;
        karma?: number;
        created?: number;
        about?: string;
      }
      try {
        const res = await fetch(`https://hacker-news.firebaseio.com/v0/user/${encoded}.json`, {
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (!res.ok) {
          return {platform: 'Hacker News', category: 'Community', status: 'error', handle: username, url: `https://news.ycombinator.com/user?id=${encoded}`, provider: 'Direct API'};
        }
        const data = (await res.json()) as HnUser | null;
        if (!data) {
          return {platform: 'Hacker News', category: 'Community', status: 'not_found', handle: username, url: `https://news.ycombinator.com/user?id=${encoded}`, provider: 'Direct API'};
        }
        const cleanAbout = data.about
          ? data.about.replace(/<[^>]+>/g, ' ').replace(/&#x2F;/g, '/').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim()
          : '';
        const hnLoc = extractPublicLocationFromText(cleanAbout);
        return {
          platform: 'Hacker News',
          category: 'Community',
          status: 'found',
          url: `https://news.ycombinator.com/user?id=${encoded}`,
          handle: data.id,
          displayName: data.id,
          bio: cleanAbout || undefined,
          summary: `Karma ${data.karma ?? 0}${data.created ? ` · Joined ${new Date(data.created * 1000).toISOString().slice(0, 10)}` : ''}`,
          provider: 'Verified API',
          ...(hnLoc
            ? {
                locationLabel: hnLoc.locationLabel,
                locationSource: hnLoc.locationSource,
                locationPrecision: hnLoc.locationPrecision,
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            Handle: data.id,
            Karma: data.karma ?? 0,
            ...(hnLoc ? {Location: hnLoc.locationLabel} : {}),
            ...(data.created ? {Joined: new Date(data.created * 1000).toISOString().slice(0, 10)} : {}),
          },
        };
      } catch {
        return {platform: 'Hacker News', category: 'Community', status: 'error', handle: username, url: `https://news.ycombinator.com/user?id=${encoded}`, provider: 'Direct API'};
      }
    })(),

    // Reddit (profile bio + recent public submissions + dated public post location signals)
    (async (): Promise<PlatformPresence> => {
      interface RedditAbout {
        data?: {
          name?: string;
          total_karma?: number;
          created_utc?: number;
          icon_img?: string;
          is_suspended?: boolean;
          subreddit?: {title?: string; public_description?: string};
        };
      }
      interface RedditSubmitted {
        data?: {
          children?: Array<{
            data?: {
              title?: string;
              selftext?: string;
              subreddit_name_prefixed?: string;
              created_utc?: number;
              permalink?: string;
            };
          }>;
        };
      }
      try {
        const [res, subRes] = await Promise.all([
          fetch(`https://www.reddit.com/user/${encoded}/about.json`, {
            headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
            signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
          }),
          fetch(`https://www.reddit.com/user/${encoded}/submitted.json?limit=6`, {
            headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
            signal: AbortSignal.timeout(4500),
          }).catch(() => null),
        ]);
        if (res.status === 404) {
          return {platform: 'Reddit', category: 'Social', status: 'not_found', handle: `u/${username}`, url: `https://www.reddit.com/user/${encoded}`, provider: 'Direct API'};
        }
        if (res.status === 429 || res.status === 403) {
          try {
            const rssRes = await fetch(`https://www.reddit.com/user/${encoded}/.rss`, {
              headers: {'User-Agent': 'web:findme-osint:v1.0.0 (by /u/findme_research)'},
              signal: AbortSignal.timeout(4000),
            });
            if (rssRes.status === 404) {
              return {platform: 'Reddit', category: 'Social', status: 'not_found', handle: `u/${username}`, url: `https://www.reddit.com/user/${encoded}`, provider: 'Direct RSS'};
            }
            if (rssRes.ok) {
              const xml = await rssRes.text();
              const entries = [...xml.matchAll(/<entry>([\s\S]*?)<\/entry>/gi)].slice(0, 3);
              const highlights = entries
                .map((m) => m[1].match(/<title>([^<]+)<\/title>/i)?.[1]?.trim())
                .filter((t): t is string => Boolean(t));
              return {
                platform: 'Reddit',
                category: 'Social',
                status: 'found',
                url: `https://www.reddit.com/user/${encoded}`,
                handle: `u/${username}`,
                displayName: `u/${username}`,
                highlights: highlights.length > 0 ? highlights : undefined,
                summary: highlights[0] || `Active Reddit profile (u/${username})`,
                provider: 'Verified RSS Feed',
                metadata: {Handle: `u/${username}`},
              };
            }
          } catch {
            // fall through to rate_limited
          }
          return {
            platform: 'Reddit',
            category: 'Social',
            status: 'rate_limited',
            handle: `u/${username}`,
            url: `https://www.reddit.com/user/${encoded}`,
            summary: `Reddit gated this check behind rate-limit/login wall — click Open Reddit to view u/${username}`,
            provider: 'Direct API',
          };
        }
        if (!res.ok) {
          return {platform: 'Reddit', category: 'Social', status: 'error', handle: `u/${username}`, url: `https://www.reddit.com/user/${encoded}`, provider: 'Direct API'};
        }
        const body = (await res.json()) as RedditAbout;
        const d = body.data;
        if (!d) {
          return {platform: 'Reddit', category: 'Social', status: 'not_found', handle: `u/${username}`, url: `https://www.reddit.com/user/${encoded}`, provider: 'Direct API'};
        }
        const highlights: string[] = [];
        const redditPosts: PublicPostRecordInput[] = [];
        if (subRes && subRes.ok) {
          const subBody = (await subRes.json()) as RedditSubmitted;
          for (const child of subBody.data?.children?.slice(0, 6) ?? []) {
            const pd = child.data;
            if (!pd?.title) continue;
            const dateStr = pd.created_utc ? new Date(pd.created_utc * 1000).toISOString().slice(0, 10) : undefined;
            if (highlights.length < 3) {
              highlights.push(
                pd.subreddit_name_prefixed
                  ? `[${pd.subreddit_name_prefixed}${dateStr ? ` · ${dateStr}` : ''}] ${pd.title}`
                  : pd.title
              );
            }
            redditPosts.push({
              platform: 'Reddit',
              text: [pd.title, pd.selftext].filter(Boolean).join(' — '),
              publishedAt: pd.created_utc ? new Date(pd.created_utc * 1000).toISOString() : undefined,
              evidenceUrl: pd.permalink ? `https://www.reddit.com${pd.permalink}` : `https://www.reddit.com/user/${encoded}`,
              contextPrefix: pd.subreddit_name_prefixed ? `[${pd.subreddit_name_prefixed}]` : undefined,
            });
          }
        }
        const bio = d.subreddit?.public_description?.trim();
        for (const anchor of extractSocialLinksFromHtml(bio || '')) {
          pushCrossLink({
            platform: anchor.platform,
            category: anchor.category,
            status: 'found',
            url: anchor.url,
            handle: anchor.handle,
            displayName: d.subreddit?.title || anchor.handle,
            bio: `Associated social profile linked in Reddit bio (u/${d.name || username})`,
            summary: `Associated ${anchor.platform} profile (${anchor.handle || anchor.url})`,
            provider: 'Reddit Bio Cross-Link',
            associatedFrom: `Reddit (u/${d.name || username})`,
            metadata: anchor.handle ? {Handle: anchor.handle} : undefined,
          });
        }
        const publicPostClues = extractPublicPostLocationSignals(redditPosts);
        const redditLoc =
          (publicPostClues[0]
            ? {
                locationLabel: publicPostClues[0].locationText,
                locationSource: 'Public Post Disclosure',
                locationPrecision: (publicPostClues[0].latitude !== undefined ? 'exact_venue' : 'city_region') as
                  | 'exact_venue'
                  | 'city_region',
                ...(publicPostClues[0].latitude !== undefined ? {latitude: publicPostClues[0].latitude} : {}),
                ...(publicPostClues[0].longitude !== undefined ? {longitude: publicPostClues[0].longitude} : {}),
              }
            : null) ||
          extractPublicLocationFromText(bio) ||
          extractPublicLocationFromText(highlights.join('\n'));
        return {
          platform: 'Reddit',
          category: 'Social',
          status: 'found',
          url: `https://www.reddit.com/user/${encoded}`,
          handle: `u/${d.name || username}`,
          displayName: d.subreddit?.title || `u/${d.name || username}`,
          bio: bio || undefined,
          highlights: highlights.length > 0 ? highlights : undefined,
          publicPostClues: publicPostClues.length > 0 ? publicPostClues : undefined,
          avatarUrl: d.icon_img?.split('?')[0],
          summary: d.is_suspended
            ? 'Account suspended'
            : bio || `Total Karma ${d.total_karma ?? 0}${d.created_utc ? ` · Created ${new Date(d.created_utc * 1000).toISOString().slice(0, 10)}` : ''}`,
          provider: 'Verified API',
          ...(redditLoc
            ? {
                locationLabel: redditLoc.locationLabel,
                locationSource: redditLoc.locationSource,
                locationPrecision: redditLoc.locationPrecision,
                ...(redditLoc.latitude !== undefined ? {latitude: redditLoc.latitude} : {}),
                ...(redditLoc.longitude !== undefined ? {longitude: redditLoc.longitude} : {}),
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            Handle: `u/${d.name || username}`,
            ...(redditLoc ? {Location: redditLoc.locationLabel} : {}),
            Karma: d.total_karma ?? 0,
            ...(d.created_utc ? {Joined: new Date(d.created_utc * 1000).toISOString().slice(0, 10)} : {}),
          },
        };
      } catch {
        return {platform: 'Reddit', category: 'Social', status: 'error', handle: `u/${username}`, url: `https://www.reddit.com/user/${encoded}`, provider: 'Direct API'};
      }
    })(),

    // Dev.to (resolves associated X/Twitter & GitHub profiles cleanly)
    (async (): Promise<PlatformPresence> => {
      interface DevToUser {
        username?: string;
        name?: string;
        summary?: string;
        location?: string;
        profile_image?: string;
        joined_at?: string;
        website_url?: string;
        twitter_username?: string;
        github_username?: string;
      }
      try {
        const res = await fetch(`https://dev.to/api/users/by_username?url=${encoded}`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'DEV Community', category: 'Community', status: 'not_found', handle: `@${username}`, url: `https://dev.to/${encoded}`, provider: 'Direct API'};
        }
        if (!res.ok) {
          return {platform: 'DEV Community', category: 'Community', status: 'error', handle: `@${username}`, url: `https://dev.to/${encoded}`, provider: 'Direct API'};
        }
        const dev = (await res.json()) as DevToUser;
        const verifiedLinks: string[] = [];
        if (dev.website_url && /^https?:\/\//i.test(dev.website_url)) verifiedLinks.push(dev.website_url);
        if (dev.twitter_username) {
          const xUrl = `https://x.com/${encodeURIComponent(dev.twitter_username)}`;
          verifiedLinks.push(xUrl);
          pushCrossLink({
            platform: 'X',
            category: 'Social',
            status: 'found',
            url: xUrl,
            handle: `@${dev.twitter_username}`,
            displayName: dev.name || dev.twitter_username,
            bio: `Associated X profile linked on DEV Community (@${dev.username || username})`,
            summary: `@${dev.twitter_username} (linked on DEV)`,
            provider: 'DEV Cross-Link',
            associatedFrom: `DEV Community (@${dev.username || username})`,
            metadata: {Handle: `@${dev.twitter_username}`},
          });
        }
        if (dev.github_username) {
          const ghUrl = `https://github.com/${encodeURIComponent(dev.github_username)}`;
          verifiedLinks.push(ghUrl);
          pushCrossLink({
            platform: 'GitHub',
            category: 'Developer',
            status: 'found',
            url: ghUrl,
            handle: `@${dev.github_username}`,
            displayName: dev.name || dev.github_username,
            bio: `Associated GitHub profile linked on DEV Community (@${dev.username || username})`,
            summary: `@${dev.github_username} (linked on DEV)`,
            provider: 'DEV Cross-Link',
            associatedFrom: `DEV Community (@${dev.username || username})`,
            metadata: {Handle: `@${dev.github_username}`},
          });
        }
        const devBioLoc = !dev.location?.trim() ? extractPublicLocationFromText(dev.summary) : null;
        const devLocLabel = dev.location?.trim() || devBioLoc?.locationLabel;
        return {
          platform: 'DEV Community',
          category: 'Community',
          status: 'found',
          url: `https://dev.to/${encoded}`,
          handle: `@${dev.username || username}`,
          displayName: dev.name || dev.username || username,
          bio: dev.summary || undefined,
          verifiedLinks: verifiedLinks.length > 0 ? Array.from(new Set(verifiedLinks)) : undefined,
          avatarUrl: dev.profile_image,
          summary: [dev.name, devLocLabel, dev.summary].filter(Boolean).join(' · ') || 'Active DEV profile',
          provider: 'Verified API',
          ...(devLocLabel
            ? {
                locationLabel: devLocLabel,
                locationSource: dev.location?.trim() ? 'Profile Location Field' : devBioLoc!.locationSource,
                locationPrecision: 'city_region' as const,
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            Handle: `@${dev.username || username}`,
            ...(dev.name ? {Name: dev.name} : {}),
            ...(devLocLabel ? {Location: devLocLabel} : {}),
            ...(dev.website_url ? {Website: dev.website_url} : {}),
            ...(dev.summary ? {Bio: dev.summary} : {}),
            ...(dev.joined_at ? {Joined: dev.joined_at} : {}),
          },
        };
      } catch {
        return {platform: 'DEV Community', category: 'Community', status: 'error', handle: `@${username}`, url: `https://dev.to/${encoded}`, provider: 'Direct API'};
      }
    })(),

    // Keybase (extracts cryptographic social proofs!)
    (async (): Promise<PlatformPresence> => {
      interface KeybaseResp {
        them?: Array<{
          id?: string;
          basics?: {username?: string};
          profile?: {full_name?: string; location?: string; bio?: string};
          pictures?: {primary?: {url?: string}};
          proofs_summary?: {
            all?: Array<{
              proof_type?: string;
              nametag?: string;
              service_url?: string;
              human_url?: string;
            }>;
          };
        } | null>;
      }
      try {
        const res = await fetch(`https://keybase.io/_/api/1.0/user/lookup.json?usernames=${encoded}`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (!res.ok) {
          return {platform: 'Keybase', category: 'Identity', status: 'error', handle: username, url: `https://keybase.io/${encoded}`, provider: 'Direct API'};
        }
        const data = (await res.json()) as KeybaseResp;
        const user = data.them?.[0];
        if (!user) {
          return {platform: 'Keybase', category: 'Identity', status: 'not_found', handle: username, url: `https://keybase.io/${encoded}`, provider: 'Direct API'};
        }
        const proofLinks: string[] = [];
        const highlights: string[] = [];
        for (const proof of user.proofs_summary?.all ?? []) {
          const pType = (proof.proof_type || '').toLowerCase();
          const url = proof.service_url || proof.human_url || '';
          if (url && /^https?:\/\//i.test(url)) proofLinks.push(url);
          if (pType && proof.nametag) {
            highlights.push(`Verified ${pType}: ${proof.nametag}`);
          }
          if (pType === 'twitter' && proof.nametag && url) {
            pushCrossLink({
              platform: 'X',
              category: 'Social',
              status: 'found',
              url,
              handle: `@${proof.nametag}`,
              displayName: user.profile?.full_name || proof.nametag,
              bio: `Cryptographically proven via Keybase (${user.basics?.username || username})`,
              provider: 'Keybase Cryptographic Proof',
              associatedFrom: `Keybase (@${user.basics?.username || username})`,
              metadata: {Handle: `@${proof.nametag}`},
            });
          } else if (pType === 'reddit' && proof.nametag && url) {
            pushCrossLink({
              platform: 'Reddit',
              category: 'Social',
              status: 'found',
              url,
              handle: `u/${proof.nametag}`,
              displayName: proof.nametag,
              bio: `Cryptographically proven via Keybase (${user.basics?.username || username})`,
              provider: 'Keybase Cryptographic Proof',
              associatedFrom: `Keybase (@${user.basics?.username || username})`,
              metadata: {Handle: `u/${proof.nametag}`},
            });
          } else if (pType === 'github' && proof.nametag && url) {
            pushCrossLink({
              platform: 'GitHub',
              category: 'Developer',
              status: 'found',
              url,
              handle: `@${proof.nametag}`,
              displayName: user.profile?.full_name || proof.nametag,
              bio: `Cryptographically proven via Keybase (${user.basics?.username || username})`,
              provider: 'Keybase Cryptographic Proof',
              associatedFrom: `Keybase (@${user.basics?.username || username})`,
              metadata: {Handle: `@${proof.nametag}`},
            });
          } else if (pType === 'mastodon' && proof.nametag && url) {
            pushCrossLink({
              platform: 'Mastodon',
              category: 'Social',
              status: 'found',
              url,
              handle: `@${proof.nametag}`,
              displayName: user.profile?.full_name || proof.nametag,
              bio: `Cryptographically proven via Keybase (${user.basics?.username || username})`,
              provider: 'Keybase Cryptographic Proof',
              associatedFrom: `Keybase (@${user.basics?.username || username})`,
              metadata: {Handle: `@${proof.nametag}`},
            });
          }
        }
        const kbBioLoc = !user.profile?.location?.trim() ? extractPublicLocationFromText(user.profile?.bio) : null;
        const kbLocLabel = user.profile?.location?.trim() || kbBioLoc?.locationLabel;
        return {
          platform: 'Keybase',
          category: 'Identity',
          status: 'found',
          url: `https://keybase.io/${encoded}`,
          handle: user.basics?.username || username,
          displayName: user.profile?.full_name || user.basics?.username || username,
          bio: user.profile?.bio || undefined,
          highlights: highlights.length > 0 ? highlights.slice(0, 4) : undefined,
          verifiedLinks: proofLinks.length > 0 ? proofLinks.slice(0, 5) : undefined,
          avatarUrl: user.pictures?.primary?.url,
          summary: [user.profile?.full_name, kbLocLabel, user.profile?.bio].filter(Boolean).join(' · ') || 'Verified Keybase identity',
          provider: 'Verified API',
          ...(kbLocLabel
            ? {
                locationLabel: kbLocLabel,
                locationSource: user.profile?.location?.trim() ? 'Profile Location Field' : kbBioLoc!.locationSource,
                locationPrecision: 'city_region' as const,
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            Handle: user.basics?.username || username,
            ...(user.profile?.full_name ? {Name: user.profile.full_name} : {}),
            ...(kbLocLabel ? {Location: kbLocLabel} : {}),
            ...(user.profile?.bio ? {Bio: user.profile.bio} : {}),
          },
        };
      } catch {
        return {platform: 'Keybase', category: 'Identity', status: 'error', handle: username, url: `https://keybase.io/${encoded}`, provider: 'Direct API'};
      }
    })(),

    // PyPI
    (async (): Promise<PlatformPresence> => {
      try {
        const res = await fetch(`https://pypi.org/user/${encoded}/`, {
          method: 'GET',
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'PyPI', category: 'Developer', status: 'not_found', handle: username, url: `https://pypi.org/user/${encoded}/`, provider: 'Direct Probe'};
        }
        if (res.status === 200) {
          const html = await res.text();
          if (html.includes(`<title>Profile of ${username}`) || html.includes('author-profile')) {
            return {
              platform: 'PyPI',
              category: 'Developer',
              status: 'found',
              handle: username,
              displayName: username,
              url: `https://pypi.org/user/${encoded}/`,
              summary: 'Maintainer profile exists on Python Package Index',
              provider: 'Direct Probe',
            };
          }
          if (html.includes('Page Not Found')) {
            return {platform: 'PyPI', category: 'Developer', status: 'not_found', handle: username, url: `https://pypi.org/user/${encoded}/`, provider: 'Direct Probe'};
          }
        }
        return {platform: 'PyPI', category: 'Developer', status: 'rate_limited', handle: username, url: `https://pypi.org/user/${encoded}/`, provider: 'Direct Probe'};
      } catch {
        return {platform: 'PyPI', category: 'Developer', status: 'error', handle: username, url: `https://pypi.org/user/${encoded}/`, provider: 'Direct Probe'};
      }
    })(),

    // npm
    (async (): Promise<PlatformPresence> => {
      interface NpmSearch {
        total?: number;
        objects?: Array<{package?: {name?: string; description?: string}}>;
      }
      try {
        const res = await fetch(`https://registry.npmjs.org/-/v1/search?text=maintainer:${encoded}&size=3`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (!res.ok) {
          return {platform: 'npm Registry', category: 'Developer', status: 'error', handle: `~${username}`, url: `https://www.npmjs.com/~${encoded}`, provider: 'Direct API'};
        }
        const data = (await res.json()) as NpmSearch;
        if ((data.total ?? 0) > 0) {
          const highlights = (data.objects ?? [])
            .map((o) => o.package?.name)
            .filter((n): n is string => Boolean(n));
          return {
            platform: 'npm Registry',
            category: 'Developer',
            status: 'found',
            handle: `~${username}`,
            displayName: username,
            highlights: highlights.length > 0 ? highlights : undefined,
            url: `https://www.npmjs.com/~${encoded}`,
            summary: `${data.total} published package(s)`,
            provider: 'Verified API',
            metadata: {Packages: data.total ?? 0},
          };
        }
        return {platform: 'npm Registry', category: 'Developer', status: 'not_found', handle: `~${username}`, url: `https://www.npmjs.com/~${encoded}`, provider: 'Verified API'};
      } catch {
        return {platform: 'npm Registry', category: 'Developer', status: 'error', handle: `~${username}`, url: `https://www.npmjs.com/~${encoded}`, provider: 'Verified API'};
      }
    })(),

    // Codeberg
    (async (): Promise<PlatformPresence> => {
      interface CodebergUser {
        login?: string;
        full_name?: string;
        avatar_url?: string;
        created?: string;
      }
      try {
        const res = await fetch(`https://codeberg.org/api/v1/users/${encoded}`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'Codeberg', category: 'Developer', status: 'not_found', handle: `@${username}`, url: `https://codeberg.org/${encoded}`, provider: 'Direct API'};
        }
        if (!res.ok) {
          return {platform: 'Codeberg', category: 'Developer', status: 'error', handle: `@${username}`, url: `https://codeberg.org/${encoded}`, provider: 'Direct API'};
        }
        const data = (await res.json()) as CodebergUser;
        return {
          platform: 'Codeberg',
          category: 'Developer',
          status: 'found',
          url: `https://codeberg.org/${encoded}`,
          handle: `@${data.login || username}`,
          displayName: data.full_name || data.login || username,
          avatarUrl: data.avatar_url,
          summary: [data.full_name, data.created ? `Joined ${data.created.slice(0, 10)}` : ''].filter(Boolean).join(' · ') || 'Active Codeberg user',
          provider: 'Verified API',
          metadata: {
            ...(data.full_name ? {Name: data.full_name} : {}),
            ...(data.created ? {Joined: data.created.slice(0, 10)} : {}),
          },
        };
      } catch {
        return {platform: 'Codeberg', category: 'Developer', status: 'error', handle: `@${username}`, url: `https://codeberg.org/${encoded}`, provider: 'Direct API'};
      }
    })(),

    // Docker Hub
    (async (): Promise<PlatformPresence> => {
      interface DockerUser {
        username?: string;
        full_name?: string;
        location?: string;
        gravatar_url?: string;
        date_joined?: string;
      }
      try {
        const res = await fetch(`https://hub.docker.com/v2/users/${encoded}/`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'Docker Hub', category: 'Developer', status: 'not_found', handle: username, url: `https://hub.docker.com/u/${encoded}`, provider: 'Direct API'};
        }
        if (!res.ok) {
          return {platform: 'Docker Hub', category: 'Developer', status: 'error', handle: username, url: `https://hub.docker.com/u/${encoded}`, provider: 'Direct API'};
        }
        const data = (await res.json()) as DockerUser;
        return {
          platform: 'Docker Hub',
          category: 'Developer',
          status: 'found',
          url: `https://hub.docker.com/u/${encoded}`,
          handle: data.username || username,
          displayName: data.full_name || data.username || username,
          avatarUrl: data.gravatar_url,
          summary: [data.full_name, data.location, data.date_joined ? `Joined ${data.date_joined.slice(0, 10)}` : ''].filter(Boolean).join(' · ') || 'Active Docker Hub profile',
          provider: 'Verified API',
          ...(data.location?.trim()
            ? {
                locationLabel: data.location.trim(),
                locationSource: 'Profile Location Field',
                locationPrecision: 'city_region' as const,
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            ...(data.full_name ? {Name: data.full_name} : {}),
            ...(data.location ? {Location: data.location} : {}),
            ...(data.date_joined ? {Joined: data.date_joined.slice(0, 10)} : {}),
          },
        };
      } catch {
        return {platform: 'Docker Hub', category: 'Developer', status: 'error', handle: username, url: `https://hub.docker.com/u/${encoded}`, provider: 'Direct API'};
      }
    })(),

    // Mastodon.social (profile fields + recent public statuses + outbound cross-links)
    (async (): Promise<PlatformPresence> => {
      interface MastodonUser {
        id?: string;
        acct?: string;
        display_name?: string;
        url?: string;
        avatar?: string;
        note?: string;
        followers_count?: number;
        statuses_count?: number;
        fields?: Array<{name?: string; value?: string}>;
      }
      interface MastodonStatus {
        created_at?: string;
        url?: string;
        content?: string;
      }
      try {
        const res = await fetch(`https://mastodon.social/api/v1/accounts/lookup?acct=${encoded}`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'Mastodon.social', category: 'Social', status: 'not_found', handle: `@${username}`, url: `https://mastodon.social/@${encoded}`, provider: 'Direct API'};
        }
        if (!res.ok) {
          return {platform: 'Mastodon.social', category: 'Social', status: 'error', handle: `@${username}`, url: `https://mastodon.social/@${encoded}`, provider: 'Direct API'};
        }
        const data = (await res.json()) as MastodonUser;
        const stripHtml = (s?: string) => (s ? s.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim() : '');
        const bioText = stripHtml(data.note);
        let fieldLocation = '';
        let fieldWebsite = '';
        const verifiedLinks: string[] = [];
        for (const f of data.fields ?? []) {
          const fname = (f.name ?? '').toLowerCase();
          const fval = stripHtml(f.value);
          if (!fval) continue;
          if (!fieldLocation && /(location|city|country|based|from|place|where)/i.test(fname)) {
            fieldLocation = fval;
          }
          if (/^https?:\/\//i.test(fval)) {
            if (!fieldWebsite) fieldWebsite = fval;
            verifiedLinks.push(fval);
          }
        }
        for (const anchor of extractSocialLinksFromHtml([data.note, ...verifiedLinks].filter(Boolean).join('\n'))) {
          pushCrossLink({
            platform: anchor.platform,
            category: anchor.category,
            status: 'found',
            url: anchor.url,
            handle: anchor.handle,
            displayName: data.display_name || anchor.handle,
            bio: `Associated social profile linked on Mastodon (@${data.acct || username})`,
            summary: `Associated ${anchor.platform} profile (${anchor.handle || anchor.url})`,
            provider: 'Mastodon Cross-Link',
            associatedFrom: `Mastodon (@${data.acct || username})`,
            metadata: anchor.handle ? {Handle: anchor.handle} : undefined,
          });
        }
        const highlights: string[] = [];
        const mastodonPosts: PublicPostRecordInput[] = [];
        if (data.id) {
          try {
            const stRes = await fetch(
              `https://mastodon.social/api/v1/accounts/${encodeURIComponent(data.id)}/statuses?limit=5&exclude_replies=true`,
              {headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'}, signal: AbortSignal.timeout(4000)}
            );
            if (stRes.ok) {
              const statuses = (await stRes.json()) as MastodonStatus[];
              for (const st of Array.isArray(statuses) ? statuses.slice(0, 5) : []) {
                const txt = stripHtml(st.content);
                if (!txt) continue;
                if (highlights.length < 3) {
                  highlights.push(`${st.created_at ? `[${st.created_at.slice(0, 10)}] ` : ''}${txt.slice(0, 140)}`);
                }
                mastodonPosts.push({
                  platform: 'Mastodon.social',
                  text: txt,
                  publishedAt: st.created_at,
                  evidenceUrl: st.url || data.url || `https://mastodon.social/@${encoded}`,
                });
              }
            }
          } catch {
            // non-fatal status fetch
          }
        }
        const publicPostClues = extractPublicPostLocationSignals(mastodonPosts);
        const mastodonBioLoc = !fieldLocation ? extractPublicLocationFromText(bioText) : null;
        const mastodonLocLabel =
          fieldLocation || mastodonBioLoc?.locationLabel || publicPostClues[0]?.locationText;
        return {
          platform: 'Mastodon.social',
          category: 'Social',
          status: 'found',
          url: data.url ?? `https://mastodon.social/@${encoded}`,
          handle: `@${data.acct || username}`,
          displayName: data.display_name || `@${username}`,
          bio: bioText || undefined,
          highlights: highlights.length > 0 ? highlights : undefined,
          publicPostClues: publicPostClues.length > 0 ? publicPostClues : undefined,
          verifiedLinks: verifiedLinks.length > 0 ? verifiedLinks : undefined,
          avatarUrl: data.avatar,
          summary: [data.display_name, mastodonLocLabel, `${data.followers_count ?? 0} followers`, `${data.statuses_count ?? 0} posts`].filter(Boolean).join(' · '),
          provider: 'Verified API',
          ...(mastodonLocLabel
            ? {
                locationLabel: mastodonLocLabel,
                locationSource: fieldLocation
                  ? 'Profile Metadata Field'
                  : mastodonBioLoc?.locationSource || publicPostClues[0]?.source || 'Public Post',
                locationPrecision: 'city_region' as const,
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            Handle: `@${data.acct || username}`,
            ...(data.display_name ? {Name: data.display_name} : {}),
            ...(mastodonLocLabel ? {Location: mastodonLocLabel} : {}),
            ...(fieldWebsite ? {Website: fieldWebsite} : {}),
            ...(bioText ? {Bio: bioText.slice(0, 220)} : {}),
            Followers: data.followers_count ?? 0,
            Posts: data.statuses_count ?? 0,
          },
        };
      } catch {
        return {platform: 'Mastodon.social', category: 'Social', status: 'error', handle: `@${username}`, url: `https://mastodon.social/@${encoded}`, provider: 'Direct API'};
      }
    })(),

    // Lichess
    (async (): Promise<PlatformPresence> => {
      interface LichessUser {
        username?: string;
        profile?: {country?: string; location?: string; bio?: string};
        count?: {all?: number};
      }
      try {
        const res = await fetch(`https://lichess.org/api/user/${encoded}`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'Lichess', category: 'Community', status: 'not_found', handle: username, url: `https://lichess.org/@/${encoded}`, provider: 'Direct API'};
        }
        if (!res.ok) {
          return {platform: 'Lichess', category: 'Community', status: 'error', handle: username, url: `https://lichess.org/@/${encoded}`, provider: 'Direct API'};
        }
        const data = (await res.json()) as LichessUser;
        const locStr = [data.profile?.location, data.profile?.country].filter(Boolean).join(', ');
        const lichessBioLoc = !locStr ? extractPublicLocationFromText(data.profile?.bio) : null;
        const lichessLocLabel = locStr || lichessBioLoc?.locationLabel;
        return {
          platform: 'Lichess',
          category: 'Community',
          status: 'found',
          url: `https://lichess.org/@/${encoded}`,
          handle: data.username || username,
          displayName: data.username || username,
          bio: data.profile?.bio?.trim() || undefined,
          summary: [lichessLocLabel, data.count?.all !== undefined ? `${data.count.all} games` : 'Active Lichess account'].filter(Boolean).join(' · '),
          provider: 'Verified API',
          ...(lichessLocLabel
            ? {
                locationLabel: lichessLocLabel,
                locationSource: locStr ? 'Profile Location Field' : lichessBioLoc!.locationSource,
                locationPrecision: data.profile?.location ? ('city_region' as const) : ('country' as const),
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            ...(lichessLocLabel ? {Location: lichessLocLabel} : {}),
            ...(data.count?.all !== undefined ? {Games: data.count.all} : {}),
            ...(data.profile?.bio ? {Bio: data.profile.bio.slice(0, 200)} : {}),
          },
        };
      } catch {
        return {platform: 'Lichess', category: 'Community', status: 'error', handle: username, url: `https://lichess.org/@/${encoded}`, provider: 'Direct API'};
      }
    })(),

    // Chess.com
    (async (): Promise<PlatformPresence> => {
      interface ChessUser {
        username?: string;
        name?: string;
        avatar?: string;
        followers?: number;
        url?: string;
      }
      try {
        const res = await fetch(`https://api.chess.com/pub/player/${encoded}`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'Chess.com', category: 'Community', status: 'not_found', handle: username, url: `https://www.chess.com/member/${encoded}`, provider: 'Direct API'};
        }
        if (!res.ok) {
          return {platform: 'Chess.com', category: 'Community', status: 'error', handle: username, url: `https://www.chess.com/member/${encoded}`, provider: 'Direct API'};
        }
        const data = (await res.json()) as ChessUser;
        return {
          platform: 'Chess.com',
          category: 'Community',
          status: 'found',
          url: data.url ?? `https://www.chess.com/member/${encoded}`,
          handle: data.username || username,
          displayName: data.name || data.username || username,
          avatarUrl: data.avatar,
          summary: [data.name, data.followers !== undefined ? `${data.followers} followers` : ''].filter(Boolean).join(' · ') || 'Active Chess.com player',
          provider: 'Verified API',
          metadata: {
            ...(data.name ? {Name: data.name} : {}),
            ...(data.followers !== undefined ? {Followers: data.followers} : {}),
          },
        };
      } catch {
        return {platform: 'Chess.com', category: 'Community', status: 'error', handle: username, url: `https://www.chess.com/member/${encoded}`, provider: 'Direct API'};
      }
    })(),

    // YouTube (parses channel title, description & avatar directly from HTML metadata)
    (async (): Promise<PlatformPresence> => {
      const ytUrl = `https://www.youtube.com/@${encoded}`;
      try {
        const res = await fetch(ytUrl, {
          headers: {
            'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
            'Accept-Language': 'en-US,en;q=0.9',
          },
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'YouTube', category: 'Video', status: 'not_found', handle: `@${username}`, url: ytUrl, provider: 'Direct Probe'};
        }
        if (!res.ok) {
          return {platform: 'YouTube', category: 'Video', status: 'error', handle: `@${username}`, url: ytUrl, provider: 'Direct Probe'};
        }
        const html = (await res.text()).slice(0, 90000);
        const ogTitle = html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']{1,160})["']/i)?.[1]?.trim();
        const ogDesc =
          html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']{2,350})["']/i)?.[1]?.trim() ||
          html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']{2,350})["']/i)?.[1]?.trim();
        const ogImg = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim();
        if (!ogTitle || /^youtube$/i.test(ogTitle)) {
          return {platform: 'YouTube', category: 'Video', status: 'not_found', handle: `@${username}`, url: ytUrl, provider: 'Direct Probe'};
        }
        const ytLoc = extractPublicLocationFromProfileHtml(html, ogDesc);
        return {
          platform: 'YouTube',
          category: 'Video',
          status: 'found',
          url: ytUrl,
          handle: `@${username}`,
          displayName: ogTitle,
          bio: ogDesc || undefined,
          avatarUrl: ogImg && ogImg.startsWith('http') ? ogImg : undefined,
          summary: ogDesc || `Active YouTube channel (${ogTitle})`,
          provider: 'Direct Metadata Probe',
          ...(ytLoc
            ? {
                locationLabel: ytLoc.locationLabel,
                locationSource: ytLoc.locationSource,
                locationPrecision: ytLoc.locationPrecision,
                ...(ytLoc.latitude !== undefined ? {latitude: ytLoc.latitude} : {}),
                ...(ytLoc.longitude !== undefined ? {longitude: ytLoc.longitude} : {}),
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            Handle: `@${username}`,
            Name: ogTitle,
            ...(ytLoc ? {Location: ytLoc.locationLabel} : {}),
            ...(ogDesc ? {Bio: ogDesc.slice(0, 240)} : {}),
          },
        };
      } catch {
        return {platform: 'YouTube', category: 'Video', status: 'error', handle: `@${username}`, url: ytUrl, provider: 'Direct Probe'};
      }
    })(),

    // Telegram (public t.me channel/user profile probe)
    (async (): Promise<PlatformPresence> => {
      const tgUrl = `https://t.me/${encoded}`;
      try {
        const res = await fetch(tgUrl, {
          headers: {'User-Agent': 'Mozilla/5.0 (compatible; FindMeOSINT/1.0)'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (!res.ok) {
          return {platform: 'Telegram', category: 'Chat', status: 'not_found', handle: `@${username}`, url: tgUrl, provider: 'Direct Probe'};
        }
        const html = (await res.text()).slice(0, 48000);
        const tgTitle = html
          .match(/<div class=["']tgme_page_title["'][^>]*>\s*<span[^>]*>([\s\S]*?)<\/span>/i)?.[1]
          ?.replace(/<[^>]+>/g, '')
          .trim();
        const tgExtra = html
          .match(/<div class=["']tgme_page_extra["'][^>]*>([\s\S]*?)<\/div>/i)?.[1]
          ?.replace(/<[^>]+>/g, '')
          .trim();
        const tgDesc = html
          .match(/<div class=["']tgme_page_description["'][^>]*>([\s\S]*?)<\/div>/i)?.[1]
          ?.replace(/<[^>]+>/g, ' ')
          .replace(/\s+/g, ' ')
          .trim();
        const ogImg = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim();

        if (!tgTitle) {
          return {platform: 'Telegram', category: 'Chat', status: 'not_found', handle: `@${username}`, url: tgUrl, provider: 'Direct Probe'};
        }
        const tgLoc = extractPublicLocationFromProfileHtml(html, tgDesc);
        return {
          platform: 'Telegram',
          category: 'Chat',
          status: 'found',
          url: tgUrl,
          handle: `@${username}`,
          displayName: tgTitle,
          bio: tgDesc || undefined,
          avatarUrl: ogImg && ogImg.startsWith('http') ? ogImg : undefined,
          summary: [tgTitle, tgExtra, tgDesc].filter(Boolean).join(' · '),
          provider: 'Direct Probe',
          ...(tgLoc
            ? {
                locationLabel: tgLoc.locationLabel,
                locationSource: tgLoc.locationSource,
                locationPrecision: tgLoc.locationPrecision,
                ...(tgLoc.latitude !== undefined ? {latitude: tgLoc.latitude} : {}),
                ...(tgLoc.longitude !== undefined ? {longitude: tgLoc.longitude} : {}),
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            Handle: `@${username}`,
            Name: tgTitle,
            ...(tgLoc ? {Location: tgLoc.locationLabel} : {}),
            ...(tgExtra ? {Members: tgExtra} : {}),
            ...(tgDesc ? {Bio: tgDesc.slice(0, 240)} : {}),
          },
        };
      } catch {
        return {platform: 'Telegram', category: 'Chat', status: 'error', handle: `@${username}`, url: tgUrl, provider: 'Direct Probe'};
      }
    })(),

    // Linktree (also harvests outbound social links directly into in-app cards!)
    (async (): Promise<PlatformPresence> => {
      try {
        const res = await fetch(`https://linktr.ee/${encoded}`, {
          headers: {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'Linktree', category: 'Social', status: 'not_found', handle: `@${username}`, url: `https://linktr.ee/${encoded}`, provider: 'Direct Probe'};
        }
        if (!res.ok) {
          return {platform: 'Linktree', category: 'Social', status: 'error', handle: `@${username}`, url: `https://linktr.ee/${encoded}`, provider: 'Direct Probe'};
        }
        const html = (await res.text()).slice(0, 80000);
        const titleMatch = html.match(/<title>([^<]{1,120})<\/title>/i)?.[1]?.trim();
        const descMatch =
          html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']{2,260})["']/i)?.[1]?.trim() ||
          html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']{2,260})["']/i)?.[1]?.trim();
        const ogImg = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim();
        const cleanTitle = titleMatch?.replace(/\s*\|\s*Linktree.*$/i, '').trim();

        const extracted = extractSocialLinksFromHtml(html);
        const linkedUrls: string[] = [];
        for (const anchor of extracted) {
          linkedUrls.push(anchor.url);
          pushCrossLink({
            platform: anchor.platform,
            category: anchor.category,
            status: 'found',
            url: anchor.url,
            handle: anchor.handle,
            displayName: cleanTitle || anchor.handle,
            bio: `Linked directly from ${cleanTitle || `@${username}`}'s Linktree hub`,
            summary: `Verified outbound link on Linktree (${anchor.handle || anchor.url})`,
            provider: 'Linktree Cross-Link',
            associatedFrom: `Linktree (@${username})`,
            metadata: anchor.handle ? {Handle: anchor.handle} : undefined,
          });
        }

        const ltLoc = extractPublicLocationFromProfileHtml(html, descMatch);
        return {
          platform: 'Linktree',
          category: 'Social',
          status: 'found',
          url: `https://linktr.ee/${encoded}`,
          handle: `@${username}`,
          displayName: cleanTitle || `@${username}`,
          bio: descMatch || undefined,
          verifiedLinks: linkedUrls.length > 0 ? linkedUrls.slice(0, 6) : undefined,
          avatarUrl: ogImg && ogImg.startsWith('http') ? ogImg : undefined,
          summary: descMatch || cleanTitle || 'Public bio & link hub found',
          provider: 'Direct Metadata Probe',
          ...(ltLoc
            ? {
                locationLabel: ltLoc.locationLabel,
                locationSource: ltLoc.locationSource,
                locationPrecision: ltLoc.locationPrecision,
                ...(ltLoc.latitude !== undefined ? {latitude: ltLoc.latitude} : {}),
                ...(ltLoc.longitude !== undefined ? {longitude: ltLoc.longitude} : {}),
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            Handle: `@${username}`,
            ...(cleanTitle ? {Name: cleanTitle} : {}),
            ...(ltLoc ? {Location: ltLoc.locationLabel} : {}),
            ...(descMatch ? {Bio: descMatch} : {}),
          },
        };
      } catch {
        return {platform: 'Linktree', category: 'Social', status: 'error', handle: `@${username}`, url: `https://linktr.ee/${encoded}`, provider: 'Direct Probe'};
      }
    })(),

    // Threads & Instagram unified Meta public metadata probe
    (async (): Promise<PlatformPresence> => {
      const threadsUrl = `https://www.threads.net/@${encoded}`;
      try {
        const res = await fetch(threadsUrl, {
          headers: {
            'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
            'Accept-Language': 'en-US,en;q=0.9',
          },
          signal: AbortSignal.timeout(5500),
        });
        if (res.status === 404) {
          return {platform: 'Threads', category: 'Social', status: 'not_found', handle: `@${username}`, url: threadsUrl, provider: 'Direct Probe'};
        }
        if (!res.ok) {
          return {platform: 'Threads', category: 'Social', status: 'rate_limited', handle: `@${username}`, url: threadsUrl, provider: 'Direct Probe'};
        }
        const html = (await res.text()).slice(0, 90000);
        const ogTitle = html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']{2,220})["']/i)?.[1]?.trim() || '';
        const ogDesc =
          html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']{2,400})["']/i)?.[1]?.trim() ||
          html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']{2,400})["']/i)?.[1]?.trim() ||
          '';
        const ogImg = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim();
        const decodedTitle = ogTitle.replace(/&#064;/g, '@').replace(/&#x2022;|&bull;/g, '•').replace(/&amp;/g, '&');
        const decodedDesc = ogDesc.replace(/&#064;/g, '@').replace(/&#x2022;|&bull;/g, '•').replace(/&amp;/g, '&');

        if (!decodedTitle || /^threads(\s*[•|·-]\s*log\s*in)?$/i.test(decodedTitle)) {
          return {platform: 'Threads', category: 'Social', status: 'not_found', handle: `@${username}`, url: threadsUrl, provider: 'Direct Probe'};
        }
        const cleanName = decodedTitle.replace(/\s*\(@[^)]+\).*$/i, '').trim();
        const thLoc = extractPublicLocationFromProfileHtml(html, decodedDesc);
        return {
          platform: 'Threads',
          category: 'Social',
          status: 'found',
          url: threadsUrl,
          handle: `@${username}`,
          displayName: cleanName || `@${username}`,
          bio: decodedDesc || undefined,
          avatarUrl: ogImg && ogImg.startsWith('http') ? ogImg : undefined,
          summary: decodedDesc || decodedTitle,
          provider: 'Direct Metadata Probe',
          ...(thLoc
            ? {
                locationLabel: thLoc.locationLabel,
                locationSource: thLoc.locationSource,
                locationPrecision: thLoc.locationPrecision,
                ...(thLoc.latitude !== undefined ? {latitude: thLoc.latitude} : {}),
                ...(thLoc.longitude !== undefined ? {longitude: thLoc.longitude} : {}),
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            Handle: `@${username}`,
            ...(cleanName ? {Name: cleanName} : {}),
            ...(thLoc ? {Location: thLoc.locationLabel} : {}),
            ...(decodedDesc ? {Bio: decodedDesc.slice(0, 240)} : {}),
          },
        };
      } catch {
        return {platform: 'Threads', category: 'Social', status: 'rate_limited', handle: `@${username}`, url: threadsUrl, provider: 'Direct Probe'};
      }
    })(),

    // Instagram public metadata probe (+ Meta Threads unified account cross-verification)
    (async (): Promise<PlatformPresence> => {
      const profileUrl = `https://www.instagram.com/${encoded}/`;
      try {
        const res = await fetch(profileUrl, {
          headers: {
            'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
            'Accept-Language': 'en-US,en;q=0.9',
          },
          signal: AbortSignal.timeout(5500),
        });
        if (res.status === 404) {
          return {platform: 'Instagram', category: 'Social', status: 'not_found', handle: `@${username}`, url: profileUrl, provider: 'Direct Probe'};
        }
        if (res.ok) {
          const html = (await res.text()).slice(0, 60000);
          const ogTitle = html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']{2,180})["']/i)?.[1]?.trim();
          const ogDesc =
            html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']{2,300})["']/i)?.[1]?.trim() ||
            html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']{2,300})["']/i)?.[1]?.trim();
          const ogImg = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim();

          const looksLikeProfile =
            Boolean(ogTitle && ogTitle.toLowerCase().includes(username.toLowerCase())) ||
            Boolean(ogDesc && ogDesc.toLowerCase().includes(`@${username.toLowerCase()}`));
          if (looksLikeProfile) {
            const cleanName = ogTitle?.replace(/\(@[^)]+\).*$/i, '').trim();
            const igLoc = extractPublicLocationFromProfileHtml(html, ogDesc);
            return {
              platform: 'Instagram',
              category: 'Social',
              status: 'found',
              url: profileUrl,
              handle: `@${username}`,
              displayName: cleanName && cleanName.toLowerCase() !== 'instagram' ? cleanName : `@${username}`,
              bio: ogDesc || undefined,
              avatarUrl: ogImg && ogImg.startsWith('http') ? ogImg : undefined,
              summary: ogDesc || ogTitle || `Active Instagram (@${username})`,
              provider: 'Direct Metadata Probe',
              ...(igLoc
                ? {
                    locationLabel: igLoc.locationLabel,
                    locationSource: igLoc.locationSource,
                    locationPrecision: igLoc.locationPrecision,
                    ...(igLoc.latitude !== undefined ? {latitude: igLoc.latitude} : {}),
                    ...(igLoc.longitude !== undefined ? {longitude: igLoc.longitude} : {}),
                  }
                : {locationPrecision: 'private' as const}),
              metadata: {
                Handle: `@${username}`,
                ...(cleanName && cleanName.toLowerCase() !== 'instagram' ? {Name: cleanName} : {}),
                ...(igLoc ? {Location: igLoc.locationLabel} : {}),
                ...(ogDesc ? {Bio: ogDesc} : {}),
              },
            };
          }
        }

        // Fallback: Meta Threads shares Instagram's handle identity directly!
        try {
          const thRes = await fetch(`https://www.threads.net/@${encoded}`, {
            headers: {
              'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
              'Accept-Language': 'en-US,en;q=0.9',
            },
            signal: AbortSignal.timeout(4500),
          });
          if (thRes.ok) {
            const thHtml = (await thRes.text()).slice(0, 80000);
            const thTitle = (thHtml.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']{2,220})["']/i)?.[1] || '')
              .replace(/&#064;/g, '@')
              .replace(/&#x2022;|&bull;/g, '•')
              .replace(/&amp;/g, '&')
              .trim();
            const thDesc = (thHtml.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']{2,350})["']/i)?.[1] || '')
              .replace(/&#064;/g, '@')
              .replace(/&#x2022;|&bull;/g, '•')
              .replace(/&amp;/g, '&')
              .trim();
            const thImg = thHtml.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim();
            if (thTitle && !/^threads(\s*[•|·-]\s*log\s*in)?$/i.test(thTitle)) {
              const cleanName = thTitle.replace(/\s*\(@[^)]+\).*$/i, '').trim();
              return {
                platform: 'Instagram',
                category: 'Social',
                status: 'found',
                url: profileUrl,
                handle: `@${username}`,
                displayName: cleanName || `@${username}`,
                avatarUrl: thImg && thImg.startsWith('http') ? thImg : undefined,
                summary: `Active Meta/Instagram handle verified via linked Threads profile (${cleanName || `@${username}`}). Direct Instagram view is behind login wall.`,
                provider: 'Meta Threads Cross-Verification',
                associatedFrom: `Threads (@${username})`,
                locationPrecision: 'private',
                metadata: {
                  Handle: `@${username}`,
                  ...(cleanName ? {Name: cleanName} : {}),
                  ...(thDesc ? {MetaThreads: thDesc.slice(0, 180)} : {}),
                },
              };
            }
          }
        } catch {
          // ignore
        }

        return {
          platform: 'Instagram',
          category: 'Social',
          status: 'rate_limited',
          handle: `@${username}`,
          url: profileUrl,
          summary: `Instagram gated behind Meta login wall — click Open Instagram to view @${username} directly`,
          provider: 'Direct Probe',
        };
      } catch {
        return {
          platform: 'Instagram',
          category: 'Social',
          status: 'rate_limited',
          handle: `@${username}`,
          url: profileUrl,
          summary: `Instagram gated behind Meta login wall — click Open Instagram to view @${username} directly`,
          provider: 'Direct Probe',
        };
      }
    })(),

    // TikTok public rehydration JSON & metadata probe
    (async (): Promise<PlatformPresence> => {
      const profileUrl = `https://www.tiktok.com/@${encoded}`;
      try {
        const res = await fetch(profileUrl, {
          headers: {
            'User-Agent':
              'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
            'Accept-Language': 'en-US,en;q=0.9',
          },
          signal: AbortSignal.timeout(5500),
        });
        if (res.status === 404) {
          return {platform: 'TikTok', category: 'Video', status: 'not_found', handle: `@${username}`, url: profileUrl, provider: 'Direct Probe'};
        }
        const html = res.ok ? await res.text() : '';
        if (html) {
          const rehydMatch = html.match(
            /<script\s+id=["']__UNIVERSAL_DATA_FOR_REHYDRATION__["'][^>]*>([\s\S]*?)<\/script>/i
          );
          if (rehydMatch?.[1]) {
            try {
              const payload = JSON.parse(rehydMatch[1]) as {
                __DEFAULT_SCOPE__?: {
                  'webapp.user-detail'?: {
                    statusCode?: number;
                    userInfo?: {
                      user?: {
                        uniqueId?: string;
                        nickname?: string;
                        signature?: string;
                        avatarLarger?: string;
                        avatarMedium?: string;
                        region?: string;
                        verified?: boolean;
                      };
                      stats?: {
                        followerCount?: number;
                        followingCount?: number;
                        heartCount?: number;
                        videoCount?: number;
                      };
                    };
                  };
                };
              };
              const detail = payload?.__DEFAULT_SCOPE__?.['webapp.user-detail'];
              const u = detail?.userInfo?.user;
              const stats = detail?.userInfo?.stats;
              if (u?.uniqueId) {
                const bio = u.signature?.trim() || undefined;
                const ttLoc = extractPublicLocationFromProfileHtml(html, bio) || (u.region ? {locationLabel: u.region, locationSource: 'TikTok Account Region', locationPrecision: 'country' as const} : null);
                const statsParts = [
                  stats?.followerCount !== undefined ? `${stats.followerCount.toLocaleString()} followers` : '',
                  stats?.followingCount !== undefined ? `${stats.followingCount.toLocaleString()} following` : '',
                  stats?.videoCount !== undefined ? `${stats.videoCount.toLocaleString()} videos` : '',
                ].filter(Boolean);
                return {
                  platform: 'TikTok',
                  category: 'Video',
                  status: 'found',
                  url: `https://www.tiktok.com/@${encodeURIComponent(u.uniqueId)}`,
                  handle: `@${u.uniqueId}`,
                  displayName: u.nickname || `@${u.uniqueId}`,
                  bio,
                  avatarUrl: u.avatarLarger || u.avatarMedium || undefined,
                  summary: [u.nickname, statsParts.join(' · '), bio].filter(Boolean).join(' · ') || `Active TikTok Profile (@${u.uniqueId})`,
                  provider: 'Direct Profile Telemetry',
                  ...(ttLoc
                    ? {
                        locationLabel: ttLoc.locationLabel,
                        locationSource: ttLoc.locationSource,
                        locationPrecision: ttLoc.locationPrecision,
                        ...('latitude' in ttLoc && ttLoc.latitude !== undefined ? {latitude: ttLoc.latitude} : {}),
                        ...('longitude' in ttLoc && ttLoc.longitude !== undefined ? {longitude: ttLoc.longitude} : {}),
                      }
                    : {locationPrecision: 'private' as const}),
                  metadata: {
                    Handle: `@${u.uniqueId}`,
                    ...(u.nickname ? {Name: u.nickname} : {}),
                    ...(stats?.followerCount !== undefined ? {Followers: stats.followerCount} : {}),
                    ...(stats?.followingCount !== undefined ? {Following: stats.followingCount} : {}),
                    ...(stats?.heartCount !== undefined ? {Likes: stats.heartCount} : {}),
                    ...(stats?.videoCount !== undefined ? {Videos: stats.videoCount} : {}),
                    ...(ttLoc ? {Location: ttLoc.locationLabel} : {}),
                    ...(bio ? {Bio: bio} : {}),
                  },
                };
              }
              if (detail?.statusCode === 10221 || detail?.statusCode === 10202) {
                return {platform: 'TikTok', category: 'Video', status: 'not_found', handle: `@${username}`, url: profileUrl, provider: 'Direct Profile Telemetry'};
              }
            } catch {
              // fall through to OG parser
            }
          }

          const head = html.slice(0, 80000);
          const ogTitle = head.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']{2,180})["']/i)?.[1]?.trim();
          const ogDesc =
            head.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']{2,300})["']/i)?.[1]?.trim() ||
            head.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']{2,300})["']/i)?.[1]?.trim();
          const ogImg = head.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim();

          const looksLikeProfile =
            Boolean(ogTitle && (ogTitle.toLowerCase().includes(username.toLowerCase()) || ogTitle.includes('@'))) ||
            Boolean(ogDesc && ogDesc.toLowerCase().includes(username.toLowerCase()));
          if (looksLikeProfile) {
            const cleanName = ogTitle?.replace(/\s*\(@[^)]+\).*$/i, '')?.replace(/\s*\|\s*TikTok.*$/i, '')?.trim();
            const ttLoc = extractPublicLocationFromProfileHtml(head, ogDesc);
            return {
              platform: 'TikTok',
              category: 'Video',
              status: 'found',
              url: profileUrl,
              handle: `@${username}`,
              displayName: cleanName || `@${username}`,
              bio: ogDesc || undefined,
              avatarUrl: ogImg && ogImg.startsWith('http') ? ogImg : undefined,
              summary: ogDesc || ogTitle || `Active TikTok Profile (@${username})`,
              provider: 'Direct Metadata Probe',
              ...(ttLoc
                ? {
                    locationLabel: ttLoc.locationLabel,
                    locationSource: ttLoc.locationSource,
                    locationPrecision: ttLoc.locationPrecision,
                    ...(ttLoc.latitude !== undefined ? {latitude: ttLoc.latitude} : {}),
                    ...(ttLoc.longitude !== undefined ? {longitude: ttLoc.longitude} : {}),
                  }
                : {locationPrecision: 'private' as const}),
              metadata: {
                Handle: `@${username}`,
                ...(cleanName ? {Name: cleanName} : {}),
                ...(ttLoc ? {Location: ttLoc.locationLabel} : {}),
                ...(ogDesc ? {Bio: ogDesc} : {}),
              },
            };
          }
        }

        return {
          platform: 'TikTok',
          category: 'Video',
          status: 'rate_limited',
          handle: `@${username}`,
          url: profileUrl,
          summary: `TikTok gated automated read — click Open TikTok to view @${username} directly`,
          provider: 'Direct Probe',
        };
      } catch {
        return {
          platform: 'TikTok',
          category: 'Video',
          status: 'rate_limited',
          handle: `@${username}`,
          url: profileUrl,
          summary: `TikTok gated automated read — click Open TikTok to view @${username} directly`,
          provider: 'Direct Probe',
        };
      }
    })(),

    // WhatsApp contact link probe (if phone number or wa handle)
    (async (): Promise<PlatformPresence> => {
      const cleanPhone = username.replace(/[^0-9+]/g, '').replace(/^\+/, '');
      if (cleanPhone.length < 7 || cleanPhone.length > 15) {
        return {platform: 'WhatsApp', category: 'Chat', status: 'not_found', handle: username, url: `https://wa.me/${encodeURIComponent(username)}`, provider: 'Direct Probe'};
      }
      const waUrl = `https://wa.me/${cleanPhone}`;
      try {
        const res = await fetch(waUrl, {
          headers: {
            'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
            'Accept-Language': 'en-US,en;q=0.9',
          },
          signal: AbortSignal.timeout(5000),
        });
        if (!res.ok) {
          return {platform: 'WhatsApp', category: 'Chat', status: 'not_found', handle: `+${cleanPhone}`, url: waUrl, provider: 'Direct Probe'};
        }
        const html = (await res.text()).slice(0, 40000);
        const ogTitle = html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']{2,180})["']/i)?.[1]?.trim();
        const ogDesc = html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']{2,300})["']/i)?.[1]?.trim();
        const ogImg = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim();
        const waLoc = extractPublicLocationFromProfileHtml(html, ogDesc);
        return {
          platform: 'WhatsApp',
          category: 'Chat',
          status: 'found',
          url: waUrl,
          handle: `+${cleanPhone}`,
          displayName: ogTitle?.replace(/Share on WhatsApp/i, '')?.trim() || `WhatsApp (+${cleanPhone})`,
          bio: ogDesc || undefined,
          avatarUrl: ogImg && ogImg.startsWith('http') ? ogImg : undefined,
          summary: ogDesc || `WhatsApp contact link for +${cleanPhone}`,
          provider: 'Direct Metadata Probe',
          ...(waLoc
            ? {
                locationLabel: waLoc.locationLabel,
                locationSource: waLoc.locationSource,
                locationPrecision: waLoc.locationPrecision,
                ...(waLoc.latitude !== undefined ? {latitude: waLoc.latitude} : {}),
                ...(waLoc.longitude !== undefined ? {longitude: waLoc.longitude} : {}),
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            Handle: `+${cleanPhone}`,
            WhatsAppUrl: waUrl,
            ...(waLoc ? {Location: waLoc.locationLabel} : {}),
          },
        };
      } catch {
        return {platform: 'WhatsApp', category: 'Chat', status: 'rate_limited', handle: `+${cleanPhone}`, url: waUrl, provider: 'Direct Probe'};
      }
    })(),

    // Bluesky (profile + recent 6 posts + dated public post location signals)
    (async (): Promise<PlatformPresence> => {
      interface BskyProfile {
        handle?: string;
        displayName?: string;
        description?: string;
        avatar?: string;
        followersCount?: number;
        postsCount?: number;
      }
      interface BskyFeed {
        feed?: Array<{post?: {uri?: string; record?: {text?: string; createdAt?: string}}}>;
      }
      const actor = username.includes('.') ? username : `${username}.bsky.social`;
      try {
        const [res, feedRes] = await Promise.all([
          fetch(
            `https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=${encodeURIComponent(actor)}`,
            {headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'}, signal: AbortSignal.timeout(4500)}
          ),
          fetch(
            `https://public.api.bsky.app/xrpc/app.bsky.feed.getAuthorFeed?actor=${encodeURIComponent(actor)}&limit=6`,
            {headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'}, signal: AbortSignal.timeout(4500)}
          ).catch(() => null),
        ]);
        if (!res.ok) {
          return {platform: 'Bluesky', category: 'Social', status: 'not_found', handle: `@${actor}`, url: `https://bsky.app/profile/${encodeURIComponent(actor)}`, provider: 'Verified API'};
        }
        const data = (await res.json()) as BskyProfile;
        const resolvedHandle = data.handle || actor;
        for (const anchor of extractSocialLinksFromHtml(data.description || '')) {
          pushCrossLink({
            platform: anchor.platform,
            category: anchor.category,
            status: 'found',
            url: anchor.url,
            handle: anchor.handle,
            displayName: data.displayName || anchor.handle,
            bio: `Associated social profile linked on Bluesky (@${resolvedHandle})`,
            summary: `Associated ${anchor.platform} profile (${anchor.handle || anchor.url})`,
            provider: 'Bluesky Bio Cross-Link',
            associatedFrom: `Bluesky (@${resolvedHandle})`,
            metadata: anchor.handle ? {Handle: anchor.handle} : undefined,
          });
        }
        const highlights: string[] = [];
        const bskyPosts: PublicPostRecordInput[] = [];
        if (feedRes && feedRes.ok) {
          const feed = (await feedRes.json()) as BskyFeed;
          for (const item of feed.feed?.slice(0, 6) ?? []) {
            const txt = item.post?.record?.text?.replace(/\s+/g, ' ').trim();
            if (!txt) continue;
            const createdAt = item.post?.record?.createdAt;
            const rkey = item.post?.uri?.split('/').pop();
            const postUrl = rkey
              ? `https://bsky.app/profile/${encodeURIComponent(resolvedHandle)}/post/${encodeURIComponent(rkey)}`
              : `https://bsky.app/profile/${encodeURIComponent(resolvedHandle)}`;
            if (highlights.length < 3) {
              highlights.push(`${createdAt ? `[${createdAt.slice(0, 10)}] ` : ''}${txt.slice(0, 140)}`);
            }
            bskyPosts.push({
              platform: 'Bluesky',
              text: txt,
              publishedAt: createdAt,
              evidenceUrl: postUrl,
            });
          }
        }
        const publicPostClues = extractPublicPostLocationSignals(bskyPosts);
        const bskyLoc =
          (publicPostClues[0]
            ? {
                locationLabel: publicPostClues[0].locationText,
                locationSource: 'Public Post Disclosure',
                locationPrecision: (publicPostClues[0].latitude !== undefined ? 'exact_venue' : 'city_region') as
                  | 'exact_venue'
                  | 'city_region',
                ...(publicPostClues[0].latitude !== undefined ? {latitude: publicPostClues[0].latitude} : {}),
                ...(publicPostClues[0].longitude !== undefined ? {longitude: publicPostClues[0].longitude} : {}),
              }
            : null) ||
          extractPublicLocationFromText([data.description, ...highlights].filter(Boolean).join('\n'));
        return {
          platform: 'Bluesky',
          category: 'Social',
          status: 'found',
          url: `https://bsky.app/profile/${encodeURIComponent(resolvedHandle)}`,
          handle: `@${resolvedHandle}`,
          displayName: data.displayName || resolvedHandle,
          bio: data.description || undefined,
          highlights: highlights.length > 0 ? highlights : undefined,
          publicPostClues: publicPostClues.length > 0 ? publicPostClues : undefined,
          avatarUrl: data.avatar,
          summary: [data.displayName, data.description].filter(Boolean).join(' · ') || 'Active Bluesky profile',
          provider: 'Verified API',
          ...(bskyLoc
            ? {
                locationLabel: bskyLoc.locationLabel,
                locationSource: bskyLoc.locationSource,
                locationPrecision: bskyLoc.locationPrecision,
                ...(bskyLoc.latitude !== undefined ? {latitude: bskyLoc.latitude} : {}),
                ...(bskyLoc.longitude !== undefined ? {longitude: bskyLoc.longitude} : {}),
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            Handle: `@${resolvedHandle}`,
            ...(data.displayName ? {Name: data.displayName} : {}),
            ...(bskyLoc ? {Location: bskyLoc.locationLabel} : {}),
            ...(data.description ? {Bio: data.description.slice(0, 240)} : {}),
            ...(data.followersCount !== undefined ? {Followers: data.followersCount} : {}),
            ...(data.postsCount !== undefined ? {Posts: data.postsCount} : {}),
          },
        };
      } catch {
        return {platform: 'Bluesky', category: 'Social', status: 'error', handle: `@${actor}`, url: `https://bsky.app/profile/${encodeURIComponent(actor)}`, provider: 'Verified API'};
      }
    })(),

    // Medium
    (async (): Promise<PlatformPresence> => {
      const mediumUrl = `https://medium.com/@${encoded}`;
      try {
        const res = await fetch(mediumUrl, {
          headers: {'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'Medium', category: 'Publishing', status: 'not_found', handle: `@${username}`, url: mediumUrl, provider: 'Direct Probe'};
        }
        if (!res.ok) {
          return {platform: 'Medium', category: 'Publishing', status: 'error', handle: `@${username}`, url: mediumUrl, provider: 'Direct Probe'};
        }
        const html = (await res.text()).slice(0, 48000);
        const ogTitle = html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']{2,160})["']/i)?.[1]?.trim();
        const ogDesc = html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']{2,260})["']/i)?.[1]?.trim();
        const ogImg = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim();
        if (!ogTitle || /medium/i.test(ogTitle) && !ogTitle.includes('–') && !ogTitle.toLowerCase().includes(username.toLowerCase())) {
          return {platform: 'Medium', category: 'Publishing', status: 'not_found', handle: `@${username}`, url: mediumUrl, provider: 'Direct Probe'};
        }
        const cleanDisplay = ogTitle.replace(/\s*[–-]\s*Medium.*$/i, '').trim();
        return {
          platform: 'Medium',
          category: 'Publishing',
          status: 'found',
          url: mediumUrl,
          handle: `@${username}`,
          displayName: cleanDisplay || `@${username}`,
          bio: ogDesc || undefined,
          avatarUrl: ogImg && ogImg.startsWith('http') ? ogImg : undefined,
          summary: ogDesc || cleanDisplay || `Active Medium writer (@${username})`,
          provider: 'Direct Metadata Probe',
        };
      } catch {
        return {platform: 'Medium', category: 'Publishing', status: 'error', handle: `@${username}`, url: mediumUrl, provider: 'Direct Probe'};
      }
    })(),

    // Substack
    (async (): Promise<PlatformPresence> => {
      if (!/^[a-zA-Z0-9-]{2,39}$/.test(username)) {
        return {platform: 'Substack', category: 'Publishing', status: 'not_found', handle: username, url: `https://${encoded}.substack.com`, provider: 'Direct Probe'};
      }
      try {
        const res = await fetch(`https://${encoded}.substack.com`, {
          headers: {'User-Agent': 'Mozilla/5.0 (compatible; FindMeOSINT/1.0)'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'Substack', category: 'Publishing', status: 'not_found', handle: username, url: `https://${encoded}.substack.com`, provider: 'Direct Probe'};
        }
        if (!res.ok) {
          return {platform: 'Substack', category: 'Publishing', status: 'error', handle: username, url: `https://${encoded}.substack.com`, provider: 'Direct Probe'};
        }
        const html = (await res.text()).slice(0, 48000);
        const ogTitle = html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']{2,160})["']/i)?.[1]?.trim();
        const ogDesc = html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']{2,260})["']/i)?.[1]?.trim();
        const ogImg = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim();
        return {
          platform: 'Substack',
          category: 'Publishing',
          status: 'found',
          url: `https://${encoded}.substack.com`,
          handle: `@${username}`,
          displayName: ogTitle || username,
          bio: ogDesc || undefined,
          avatarUrl: ogImg && ogImg.startsWith('http') ? ogImg : undefined,
          summary: ogDesc || ogTitle || 'Active Substack publication',
          provider: 'Direct Metadata Probe',
        };
      } catch {
        return {platform: 'Substack', category: 'Publishing', status: 'error', handle: username, url: `https://${encoded}.substack.com`, provider: 'Direct Probe'};
      }
    })(),

    // Steam
    (async (): Promise<PlatformPresence> => {
      try {
        const res = await fetch(`https://steamcommunity.com/id/${encoded}?xml=1`, {
          headers: {'User-Agent': 'Mozilla/5.0 (compatible; FindMeOSINT/1.0)'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (!res.ok) {
          return {platform: 'Steam', category: 'Gaming', status: 'error', handle: username, url: `https://steamcommunity.com/id/${encoded}`, provider: 'Direct API'};
        }
        const xml = await res.text();
        if (xml.includes('<error>') || !xml.includes('<steamID64>')) {
          return {platform: 'Steam', category: 'Gaming', status: 'not_found', handle: username, url: `https://steamcommunity.com/id/${encoded}`, provider: 'Direct API'};
        }
        const nameMatch = xml.match(/<steamID><!\[CDATA\[(.*?)\]\]><\/steamID>/)?.[1]?.trim();
        const realNameMatch = xml.match(/<realname><!\[CDATA\[(.*?)\]\]><\/realname>/)?.[1]?.trim();
        const locationMatch =
          xml.match(/<location><!\[CDATA\[(.*?)\]\]><\/location>/)?.[1]?.trim() ||
          xml.match(/<location>([^<]+)<\/location>/)?.[1]?.trim();
        const stateMatch = xml.match(/<onlineState>(.*?)<\/onlineState>/)?.[1]?.trim();
        const summaryMatch = xml.match(/<summary><!\[CDATA\[([\s\S]*?)\]\]><\/summary>/)?.[1]?.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
        const avatarMatch = xml.match(/<avatarFull><!\[CDATA\[(.*?)\]\]><\/avatarFull>/)?.[1]?.trim();
        const cleanBio = summaryMatch && !/^no information given/i.test(summaryMatch) ? summaryMatch.slice(0, 260) : undefined;
        return {
          platform: 'Steam',
          category: 'Gaming',
          status: 'found',
          url: `https://steamcommunity.com/id/${encoded}`,
          handle: nameMatch || username,
          displayName: realNameMatch || nameMatch || username,
          bio: cleanBio,
          avatarUrl: avatarMatch,
          summary: [nameMatch, locationMatch, stateMatch].filter(Boolean).join(' · ') || 'Active Steam gaming profile',
          provider: 'Verified API',
          ...(locationMatch
            ? {
                locationLabel: locationMatch,
                locationSource: 'Profile Location Field',
                locationPrecision: 'city_region' as const,
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            ...(realNameMatch || nameMatch ? {Name: realNameMatch || nameMatch!} : {}),
            ...(locationMatch ? {Location: locationMatch} : {}),
            ...(stateMatch ? {Status: stateMatch} : {}),
          },
        };
      } catch {
        return {platform: 'Steam', category: 'Gaming', status: 'error', handle: username, url: `https://steamcommunity.com/id/${encoded}`, provider: 'Direct API'};
      }
    })(),

    // Roblox
    (async (): Promise<PlatformPresence> => {
      interface RobloxResp {
        data?: Array<{id: number; name: string; displayName: string; hasVerifiedBadge?: boolean}>;
      }
      try {
        const res = await fetch('https://users.roblox.com/v1/usernames/users', {
          method: 'POST',
          headers: {'Content-Type': 'application/json', 'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          body: JSON.stringify({usernames: [username], excludeBannedUsers: false}),
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (!res.ok) {
          return {platform: 'Roblox', category: 'Gaming', status: 'error', handle: `@${username}`, url: `https://www.roblox.com/search/users?keyword=${encoded}`, provider: 'Verified API'};
        }
        const body = (await res.json()) as RobloxResp;
        const user = body.data?.[0];
        if (!user) {
          return {platform: 'Roblox', category: 'Gaming', status: 'not_found', handle: `@${username}`, url: `https://www.roblox.com/search/users?keyword=${encoded}`, provider: 'Verified API'};
        }
        return {
          platform: 'Roblox',
          category: 'Gaming',
          status: 'found',
          url: `https://www.roblox.com/users/${user.id}/profile`,
          handle: `@${user.name}`,
          displayName: user.displayName || user.name,
          summary: `${user.displayName} (@${user.name})${user.hasVerifiedBadge ? ' · Verified' : ''}`,
          provider: 'Verified API',
          metadata: {
            Handle: `@${user.name}`,
            Name: user.displayName,
            ...(user.hasVerifiedBadge ? {Verified: 'Yes'} : {}),
          },
        };
      } catch {
        return {platform: 'Roblox', category: 'Gaming', status: 'error', handle: `@${username}`, url: `https://www.roblox.com/search/users?keyword=${encoded}`, provider: 'Verified API'};
      }
    })(),

    // Speedrun.com
    (async (): Promise<PlatformPresence> => {
      interface SpeedrunResp {
        data?: {names?: {international?: string}; location?: {country?: {names?: {international?: string}}}; weblink?: string};
      }
      try {
        const res = await fetch(`https://www.speedrun.com/api/v1/users/${encoded}`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'Speedrun.com', category: 'Gaming', status: 'not_found', handle: username, url: `https://www.speedrun.com/users/${encoded}`, provider: 'Verified API'};
        }
        if (!res.ok) {
          return {platform: 'Speedrun.com', category: 'Gaming', status: 'error', handle: username, url: `https://www.speedrun.com/users/${encoded}`, provider: 'Verified API'};
        }
        const body = (await res.json()) as SpeedrunResp;
        const country = body.data?.location?.country?.names?.international;
        return {
          platform: 'Speedrun.com',
          category: 'Gaming',
          status: 'found',
          url: body.data?.weblink ?? `https://www.speedrun.com/users/${encoded}`,
          handle: username,
          displayName: body.data?.names?.international || username,
          summary: [body.data?.names?.international, country].filter(Boolean).join(' · ') || 'Speedrunner profile',
          provider: 'Verified API',
          ...(country
            ? {
                locationLabel: country,
                locationSource: 'Profile Country Field',
                locationPrecision: 'country' as const,
              }
            : {locationPrecision: 'private' as const}),
          metadata: {
            ...(body.data?.names?.international ? {Name: body.data.names.international} : {}),
            ...(country ? {Location: country} : {}),
          },
        };
      } catch {
        return {platform: 'Speedrun.com', category: 'Gaming', status: 'error', handle: username, url: `https://www.speedrun.com/users/${encoded}`, provider: 'Verified API'};
      }
    })(),

    // itch.io
    (async (): Promise<PlatformPresence> => {
      if (!/^[a-zA-Z0-9-]{2,39}$/.test(username)) {
        return {platform: 'itch.io', category: 'Gaming', status: 'not_found', handle: username, url: `https://${encoded}.itch.io`, provider: 'Direct Probe'};
      }
      try {
        const res = await fetch(`https://${encoded}.itch.io`, {
          headers: {'User-Agent': 'Mozilla/5.0 (compatible; FindMeOSINT/1.0)'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'itch.io', category: 'Gaming', status: 'not_found', handle: username, url: `https://${encoded}.itch.io`, provider: 'Direct Probe'};
        }
        if (!res.ok) {
          return {platform: 'itch.io', category: 'Gaming', status: 'error', handle: username, url: `https://${encoded}.itch.io`, provider: 'Direct Probe'};
        }
        return {
          platform: 'itch.io',
          category: 'Gaming',
          status: 'found',
          handle: username,
          displayName: username,
          url: `https://${encoded}.itch.io`,
          summary: 'Indie game creator page found',
          provider: 'Direct Probe',
        };
      } catch {
        return {platform: 'itch.io', category: 'Gaming', status: 'error', handle: username, url: `https://${encoded}.itch.io`, provider: 'Direct Probe'};
      }
    })(),

    // HuggingFace
    (async (): Promise<PlatformPresence> => {
      try {
        const res = await fetch(`https://huggingface.co/${encoded}`, {
          headers: {'User-Agent': 'Mozilla/5.0 (compatible; FindMeOSINT/1.0)'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'Hugging Face', category: 'Developer', status: 'not_found', handle: `@${username}`, url: `https://huggingface.co/${encoded}`, provider: 'Direct Probe'};
        }
        if (!res.ok) {
          return {platform: 'Hugging Face', category: 'Developer', status: 'error', handle: `@${username}`, url: `https://huggingface.co/${encoded}`, provider: 'Direct Probe'};
        }
        return {
          platform: 'Hugging Face',
          category: 'Developer',
          status: 'found',
          handle: `@${username}`,
          displayName: username,
          url: `https://huggingface.co/${encoded}`,
          summary: 'AI & ML models/profile page found',
          provider: 'Direct Probe',
        };
      } catch {
        return {platform: 'Hugging Face', category: 'Developer', status: 'error', handle: `@${username}`, url: `https://huggingface.co/${encoded}`, provider: 'Direct Probe'};
      }
    })(),
  ];

  const directResults = await Promise.all(checks);
  const byPlatform = new Map<string, PlatformPresence>();

  for (const item of directResults) {
    byPlatform.set(item.platform.toLowerCase(), item);
  }
  for (const cross of crossLinkedAccounts) {
    const key = cross.platform.toLowerCase();
    const existing = byPlatform.get(key);
    if (!existing || existing.status !== 'found') {
      byPlatform.set(key, cross);
    }
  }

  const combined = Array.from(byPlatform.values());
  const rank: Record<PlatformPresence['status'], number> = {
    found: 0,
    rate_limited: 1,
    not_found: 2,
    error: 3,
  };
  return combined.sort((a, b) => rank[a.status] - rank[b.status]);
}

const MAJOR_SOCIAL_DOMAINS = new Set([
  'instagram.com',
  'www.instagram.com',
  'x.com',
  'twitter.com',
  'www.twitter.com',
  'facebook.com',
  'www.facebook.com',
  'tiktok.com',
  'www.tiktok.com',
  'linkedin.com',
  'www.linkedin.com',
  'youtube.com',
  'www.youtube.com',
  'reddit.com',
  'www.reddit.com',
  'github.com',
  'twitch.tv',
  'steamcommunity.com',
  'pinterest.com',
  'threads.net',
]);

async function resolveVerifiedDomains(candidateDomains: string[]): Promise<DiscoveredSiteMatch[]> {
  const cleaned = Array.from(
    new Set(
      candidateDomains
        .map((d) =>
          d
            .trim()
            .replace(/^https?:\/\//i, '')
            .replace(/^www\./i, '')
            .split('/')[0]
            .split(':')[0]
            .toLowerCase()
        )
        .filter((d) => DOMAIN_REGEX.test(d) && !isBlockedHostname(d) && !MAJOR_SOCIAL_DOMAINS.has(d))
    )
  ).slice(0, 6);

  if (cleaned.length === 0) return [];
  const checks = await Promise.all(
    cleaned.map(async (domain): Promise<DiscoveredSiteMatch | null> => {
      try {
        const [aRecords, mxRecords] = await Promise.all([
          queryDoh(domain, 'A'),
          queryDoh(domain, 'MX'),
        ]);
        const ip = aRecords[0]?.data;
        if (!ip || isPrivateOrReservedIp(ip)) return null;
        return {
          domain,
          ip,
          hasMail: mxRecords.length > 0,
        };
      } catch {
        return null;
      }
    })
  );
  return checks.filter((item): item is DiscoveredSiteMatch => item !== null);
}

async function geocodePlaceName(placeQuery: string): Promise<{
  latitude: number;
  longitude: number;
  resolvedAddress: string;
} | null> {
  const clean = placeQuery.trim();
  if (clean.length < 2 || /^(unknown|none|n\/a|private|redacted|anywhere|earth|world|global|remote|internet)$/i.test(clean)) {
    return null;
  }
  const nominatimBase = (process.env.NOMINATIM_URL?.trim() || 'https://nominatim.openstreetmap.org/search').replace(/\/+$/, '');
  const hits = await fetchJsonWithTimeout<
    Array<{lat?: string; lon?: string; display_name?: string}>
  >(
    `${nominatimBase}?format=jsonv2&limit=1&q=${encodeURIComponent(clean)}`
  );
  const first = Array.isArray(hits) ? hits[0] : undefined;
  const lat = first?.lat ? Number(first.lat) : Number.NaN;
  const lng = first?.lon ? Number(first.lon) : Number.NaN;
  if (!Number.isFinite(lat) || !Number.isFinite(lng)) return null;
  return {
    latitude: lat,
    longitude: lng,
    resolvedAddress: first?.display_name || clean,
  };
}

async function huntUsernamePublicLocations(params: {
  rawQuery: string;
  handleSlug: string;
  usernameChecks: PlatformPresence[];
  discoveredSites: DiscoveredSiteMatch[];
  webMentions: WebMentionItem[];
  hints?: SearchTargetHints;
}): Promise<{
  profileLocations: UsernameLocationClue[];
  extraMentions: WebMentionItem[];
  updatedChecks: PlatformPresence[];
  verifiedWebsites: string[];
  entityDisambiguation?: InvestigationResult['entityDisambiguation'];
}> {
  const {rawQuery, handleSlug, usernameChecks, webMentions, hints} = params;
  const rawClues: UsernameLocationClue[] = [];
  const seenKeys = new Set<string>();
  const extraMentions: WebMentionItem[] = [];
  const updatedChecks: PlatformPresence[] = [];
  const seenPlatforms = new Set<string>();

  const hasFilterConstraint = Boolean(
    hints?.preferredSite ||
    hints?.locationHint ||
    hints?.targetName ||
    (hints?.metaUsernames && hints.metaUsernames.length > 0)
  );

  const cleanPrefSite = hints?.preferredSite
    ? hints.preferredSite.replace(/^https?:\/\//i, '').replace(/^www\./i, '').split('/')[0].toLowerCase()
    : '';

  const upsertCheck = (entry: PlatformPresence, preferFront = false) => {
    const platKey = entry.platform.toLowerCase();
    const existingIdx = updatedChecks.findIndex((c) => c.platform.toLowerCase() === platKey);
    if (existingIdx >= 0) {
      if (entry.status === 'found' || updatedChecks[existingIdx].status !== 'found') {
        updatedChecks[existingIdx] = entry;
      }
      return;
    }
    seenPlatforms.add(platKey);
    if (preferFront) {
      updatedChecks.unshift(entry);
    } else {
      updatedChecks.push(entry);
    }
  };

  for (const chk of usernameChecks) {
    upsertCheck(chk, false);
  }

  // Pre-screen blind probe accounts against active filters to prevent identity pollution
  for (const acct of updatedChecks) {
    if (acct.status !== 'found') continue;
    const platLower = acct.platform.toLowerCase();
    const urlLower = acct.url.toLowerCase();

    const matchesPref = cleanPrefSite && (platLower.includes(cleanPrefSite.replace(/\.[a-z]+$/, '')) || urlLower.includes(cleanPrefSite));
    const matchesMeta = hints?.metaUsernames?.some((m) => {
      const cleanM = m.replace(/^@+/, '').toLowerCase();
      return urlLower.includes(cleanM) || (acct.handle && acct.handle.toLowerCase().includes(cleanM));
    });
    const matchesName = hints?.targetName && (
      (acct.displayName && acct.displayName.toLowerCase().includes(hints.targetName.toLowerCase())) ||
      (typeof acct.metadata?.Name === 'string' && acct.metadata.Name.toLowerCase().includes(hints.targetName.toLowerCase()))
    );

    if (matchesPref || matchesMeta || matchesName) {
      acct.matchConfidence = 'corroborated';
      acct.disambiguationNote = undefined;
    } else if (hasFilterConstraint) {
      acct.matchConfidence = 'uncorrelated';
      acct.disambiguationNote = cleanPrefSite
        ? `Third-party platform account; target search priority locked to ${cleanPrefSite}.`
        : 'Third-party platform registration; unverified identity connection to target.';
    } else {
      acct.matchConfidence = 'probable';
    }
  }

  const addClue = (clue: UsernameLocationClue) => {
    const cleanText = clue.locationText.replace(/\s+/g, ' ').trim();
    if (
      cleanText.length < 2 ||
      cleanText.length > 100 ||
      /^(unknown|none|n\/a|private|redacted|unspecified|not disclosed|remote|worldwide|earth)$/i.test(cleanText)
    ) {
      return;
    }
    const key = `${cleanText.toLowerCase()}::${(clue.publishedAt || '').slice(0, 10)}::${clue.signalType || 'profile_bio'}`;
    if (!seenKeys.has(key)) {
      seenKeys.add(key);
      rawClues.push({...clue, locationText: cleanText});
    }
  };

  // Pass 1: Extract explicit Location, Website fields, AND dated public post clues from verified platform APIs & bios
  let discoveredRealName = hints?.targetName?.trim() || '';
  const discoveredWebsites = new Set<string>();
  for (const acct of updatedChecks) {
    if (acct.status !== 'found') continue;

    // Do NOT pollute target persona with unverified third-party account details when filters are active!
    if (hasFilterConstraint && acct.matchConfidence === 'uncorrelated') {
      continue;
    }

    const meta = acct.metadata ?? {};
    for (const postClue of acct.publicPostClues ?? []) {
      addClue(postClue);
    }
    const acctLoc =
      acct.locationLabel?.trim() ||
      (typeof meta.Location === 'string' ? meta.Location.trim() : '');
    if (acctLoc) {
      const conflictsLocation = hints?.locationHint &&
        !acctLoc.toLowerCase().includes(hints.locationHint.toLowerCase()) &&
        !hints.locationHint.toLowerCase().includes(acctLoc.toLowerCase());

      if (!conflictsLocation || acct.matchConfidence === 'corroborated') {
        addClue({
          source: `${acct.platform} (${acct.locationSource || 'Profile Location'})`,
          platform: acct.platform,
          signalType: acct.locationSource?.toLowerCase().includes('post') ? 'public_post' : 'profile_bio',
          locationText: acctLoc,
          confidence: 'high',
          evidenceUrl: acct.url,
          snippet: typeof meta.Bio === 'string' ? meta.Bio.slice(0, 140) : acct.summary,
          ...(typeof acct.latitude === 'number' && typeof acct.longitude === 'number'
            ? {latitude: acct.latitude, longitude: acct.longitude}
            : {}),
        });
      }
    }
    if (!discoveredRealName && typeof meta.Name === 'string' && meta.Name.trim()) {
      const candidateName = meta.Name.trim();
      if (candidateName.toLowerCase() !== handleSlug.toLowerCase()) {
        discoveredRealName = candidateName;
      }
    }
    if (typeof meta.Website === 'string' && meta.Website.trim()) {
      discoveredWebsites.add(meta.Website.trim());
    }
  }

  // Pass 2: Disambiguated Search Grounding, Associated Social Profiles & Public Post Location Extraction
  const searchHandle = handleSlug || rawQuery;
  const parseGroundedJson = (rawSummary?: string): {
    realName?: string;
    instagramSummary?: string;
    instagramUrl?: string;
    verifiedProfiles?: Array<{
      platform?: string;
      handle?: string;
      displayName?: string;
      url?: string;
      bio?: string;
      summary?: string;
      followersOrMetric?: string;
      location?: string;
      locationSource?: string;
      associatedFrom?: string;
      highlights?: string[];
    }>;
    publicPostLocations?: Array<{
      platform?: string;
      locationText?: string;
      publishedDate?: string;
      signalType?: string;
      postSnippet?: string;
      postUrl?: string;
      confidence?: string;
    }>;
    officialWebsites?: string[];
    locations?: Array<{
      source?: string;
      locationText?: string;
      confidence?: string;
      snippet?: string;
      evidenceUrl?: string;
      publishedDate?: string;
    }>;
  } | null => {
    if (!rawSummary) return null;
    const stripped = rawSummary
      .replace(/^```json\s*/i, '')
      .replace(/^```\s*/i, '')
      .replace(/```$/i, '')
      .trim();
    const jsonMatch = stripped.match(/\{[\s\S]*\}/);
    if (!jsonMatch) return null;
    try {
      return JSON.parse(jsonMatch[0]);
    } catch {
      return null;
    }
  };

  const disambigLines = [
    `Primary Query / Handle: "${rawQuery}"${handleSlug && handleSlug !== rawQuery ? ` (slug: "${handleSlug}")` : ''}`,
    hints?.targetName ? `Target Real Name / Alias Constraint: "${hints.targetName}"` : '',
    hints?.preferredSite ? `Target Active Site / Platform Priority: "${hints.preferredSite}"` : '',
    hints?.locationHint ? `Target Location / Context Constraint: "${hints.locationHint}"` : '',
  ]
    .filter(Boolean)
    .join('\n');

  const siteFocusClause = hints?.preferredSite
    ? `PRIORITY SITE FILTER ACTIVE: The target's active priority platform is "${hints.preferredSite}".
    Search site:${hints.preferredSite} for "${hints.targetName || rawQuery}" (or handle "${searchHandle}") first.
    Extract ONLY verified profiles for THIS specific individual. Do NOT substitute or include accounts of different people from other websites.`
    : `Identify and verify ALL associated social and creator profiles (TikTok, WhatsApp, Instagram, X/Twitter, Facebook, Threads, LinkedIn, YouTube, GitHub, Reddit, Telegram, Bluesky, Mastodon, official websites, and authoritative sources) belonging to THIS specific subject.`;

  const pass2Prompt = `Perform strict entity disambiguation via Google Search, resolve associated social profiles, and extract public post location disclosures:
${disambigLines}

${siteFocusClause}
CRITICAL ANTI-CONFUSION & DISAMBIGUATION RULES:
1. STRICT ENTITY LOCK: Include ONLY results clearly belonging to the SPECIFIC subject matching the target + filters above.
2. REJECT UNRELATED CELEBRITIES & HISTORICAL ENTITIES:
   Under NO circumstances return Wikipedia entries, celebrity bios, famous athletes, actors, politicians, or high-profile public figures who merely happen to share this first name or handle.
3. NO BUNDLING DIFFERENT PEOPLE:
   Do NOT bundle together two or more different individuals who happen to register the same username on different platforms.
   Only return a profile in "verifiedProfiles" if it is genuinely the SAME individual (proven by mutual bio links, identical profile photos, verified website domains, or matching real name and city).
4. LOCATION SANITY:
   ${hints?.locationHint ? `Target Location constraint is "${hints.locationHint}". REJECT candidate profiles located in completely different jurisdictions unless there is verifiable evidence of relocation.` : ''}
5. REAL NAME LOCK:
   ${hints?.targetName ? `Target Real Name constraint is "${hints.targetName}". Do NOT return profiles for individuals with conflicting full names.` : ''}
6. ASSOCIATED SOCIAL PROFILES: Always surface linked or cross-referenced social profiles belonging to this subject (even if their handle on other platforms differs slightly from the queried username). Include "associatedFrom" when discovered via another profile/site.
7. PUBLIC LOCATION SIGNALS FROM POSTS & PROFILES: Inspect both static profile fields AND public posts, captions, replies, check-ins, and event appearances for disclosed cities, venues, landmarks, or geotags. For every location disclosed in a public post, record it in "publicPostLocations" with its ISO publication date (YYYY-MM-DD) when shown in search results.
8. ZERO FABRICATION: NEVER guess or invent URLs, follower counts, websites, bios, dates, or locations. Only return fields genuinely corroborated by Google Search snippets/results.
Return ONLY valid JSON:
{
  "realName": "Verified full public name if clearly known, else empty string",
  "verifiedProfiles": [
    {
      "platform": "TikTok | WhatsApp | Instagram | X | Facebook | Threads | LinkedIn | YouTube | GitHub | Reddit | Telegram | Bluesky | Mastodon",
      "handle": "@handle",
      "displayName": "Display name on platform",
      "url": "https://exact-verified-profile-url",
      "bio": "Actual public bio/headline from search results",
      "followersOrMetric": "Verified follower/subscriber count if shown in search snippet, else empty string",
      "location": "Public city, venue, or address disclosed on this account/posts, else empty string",
      "locationSource": "Profile Location | Public Post Check-In / Geotag | Business Address | empty string",
      "associatedFrom": "How this associated profile connects to the target (e.g. Linked on website / Cross-referenced bio), else empty string",
      "highlights": ["1-2 concise verified topics, recent posts, or role highlights"]
    }
  ],
  "publicPostLocations": [
    {
      "platform": "Platform name (X | Instagram | Reddit | Bluesky | Threads | LinkedIn | YouTube | Blog)",
      "locationText": "Specific city, venue, landmark, or coordinates disclosed in the public post",
      "publishedDate": "YYYY-MM-DD if visible in search snippet, else empty string",
      "signalType": "checkin_geotag | public_post",
      "postSnippet": "Brief verbatim context from the public post disclosing the location",
      "postUrl": "Direct post or profile URL",
      "confidence": "high or medium"
    }
  ],
  "officialWebsites": ["example.com"],
  "locations": [
    {
      "source": "Platform or authoritative publication name",
      "locationText": "City, Region/Country, or Venue verified for this subject",
      "confidence": "high or medium",
      "publishedDate": "YYYY-MM-DD if known, else empty string",
      "snippet": "Brief public quote/context",
      "evidenceUrl": "Source URL"
    }
  ]
}`;

  const groundingPass2 = await runGeminiSearchGrounding(pass2Prompt);
  for (const gm of groundingPass2.matches) {
    extraMentions.push({
      source: gm.source,
      category: 'Social',
      title: gm.title,
      snippet: gm.snippet,
      url: gm.url,
    });
  }

  const parsed2 = parseGroundedJson(groundingPass2.summary);
  if (parsed2) {
    if (!discoveredRealName && typeof parsed2.realName === 'string' && parsed2.realName.trim()) {
      discoveredRealName = parsed2.realName.trim();
    }
    if (Array.isArray(parsed2.officialWebsites)) {
      for (const site of parsed2.officialWebsites) {
        if (typeof site === 'string' && site.trim()) {
          discoveredWebsites.add(site.trim());
        }
      }
    }
    if (Array.isArray(parsed2.verifiedProfiles)) {
      for (const vp of parsed2.verifiedProfiles) {
        if (vp && typeof vp.platform === 'string' && typeof vp.url === 'string' && /^https?:\/\//i.test(vp.url.trim())) {
          const cleanPlatform = vp.platform.trim();
          const cleanBio = (vp.bio || vp.summary || '').trim();
          const cleanHandle = vp.handle?.trim() || `@${searchHandle}`;
          const cleanDisplay = vp.displayName?.trim() || discoveredRealName || cleanHandle;
          const cleanMetric = vp.followersOrMetric?.trim();
          const cleanAssociated = vp.associatedFrom?.trim();
          const bioFallbackLoc = !vp.location?.trim() ? extractPublicLocationFromText(cleanBio) : null;
          const cleanLocation = vp.location?.trim() || bioFallbackLoc?.locationLabel || '';
          const cleanLocationSource = vp.location?.trim()
            ? (vp.locationSource?.trim() || 'Public Profile / Post Geotag')
            : (bioFallbackLoc?.locationSource || '');
          const highlights = Array.isArray(vp.highlights)
            ? vp.highlights.filter((h): h is string => typeof h === 'string' && h.trim().length > 0).slice(0, 3)
            : undefined;
          const category: PlatformPresence['category'] = /github|gitlab|dev|npm|pypi|stack/i.test(cleanPlatform)
            ? 'Developer'
            : /youtube|tiktok/i.test(cleanPlatform)
              ? 'Video'
              : /linkedin/i.test(cleanPlatform)
                ? 'Professional'
                : /telegram|whatsapp/i.test(cleanPlatform)
                  ? 'Chat'
                  : 'Social';

          if (cleanLocation) {
            addClue({
              source: `${cleanPlatform} (${cleanLocationSource || 'Public Profile'})`,
              platform: cleanPlatform,
              signalType: /check-in|geotag|post/i.test(cleanLocationSource) ? 'checkin_geotag' : 'profile_bio',
              locationText: cleanLocation,
              confidence: /check-in|geotag|address/i.test(cleanLocationSource) ? 'high' : 'medium',
              evidenceUrl: vp.url.trim(),
              snippet: cleanBio ? cleanBio.slice(0, 140) : undefined,
            });
          }

          const existingIdx = updatedChecks.findIndex((c) => c.platform.toLowerCase() === cleanPlatform.toLowerCase());
          if (existingIdx >= 0 && updatedChecks[existingIdx].status === 'found') {
            const existing = updatedChecks[existingIdx];
            const finalLoc = existing.locationLabel || cleanLocation || undefined;
            updatedChecks[existingIdx] = {
              ...existing,
              handle: existing.handle || cleanHandle,
              displayName: existing.displayName || cleanDisplay,
              bio: existing.bio || cleanBio || undefined,
              highlights: existing.highlights?.length ? existing.highlights : highlights,
              associatedFrom: existing.associatedFrom || cleanAssociated || undefined,
              matchConfidence: 'corroborated',
              disambiguationNote: undefined,
              ...(finalLoc
                ? {
                    locationLabel: finalLoc,
                    locationSource: existing.locationSource || cleanLocationSource || 'Public Profile',
                    locationPrecision: existing.locationPrecision && existing.locationPrecision !== 'private'
                      ? existing.locationPrecision
                      : ('city_region' as const),
                  }
                : {locationPrecision: existing.locationPrecision || ('private' as const)}),
              metadata: {
                ...(existing.metadata ?? {}),
                ...(cleanMetric && !existing.metadata?.Followers ? {Followers: cleanMetric} : {}),
                ...(finalLoc && !existing.metadata?.Location ? {Location: finalLoc} : {}),
              },
            };
          } else {
            upsertCheck(
              {
                platform: cleanPlatform,
                category,
                status: 'found',
                url: vp.url.trim(),
                handle: cleanHandle,
                displayName: cleanDisplay,
                bio: cleanBio || undefined,
                highlights: highlights && highlights.length > 0 ? highlights : undefined,
                summary: cleanBio || `Verified ${cleanPlatform} profile (${cleanHandle})`,
                provider: 'Verified Web Search',
                matchConfidence: 'corroborated',
                disambiguationNote: undefined,
                ...(cleanAssociated ? {associatedFrom: cleanAssociated} : {}),
                ...(cleanLocation
                  ? {
                      locationLabel: cleanLocation,
                      locationSource: cleanLocationSource || 'Public Profile',
                      locationPrecision: /check-in|geotag|address/i.test(cleanLocationSource)
                        ? ('exact_venue' as const)
                        : ('city_region' as const),
                    }
                  : {locationPrecision: 'private' as const}),
                metadata: {
                  Handle: cleanHandle,
                  ...(cleanDisplay ? {Name: cleanDisplay} : {}),
                  ...(cleanMetric ? {Followers: cleanMetric} : {}),
                  ...(cleanLocation ? {Location: cleanLocation} : {}),
                  ...(cleanBio ? {Bio: cleanBio} : {}),
                },
              },
              true
            );
          }
        }
      }
    }
    if (Array.isArray(parsed2.publicPostLocations)) {
      for (const ppl of parsed2.publicPostLocations) {
        if (typeof ppl?.locationText === 'string' && ppl.locationText.trim()) {
          const plat = ppl.platform?.trim() || 'Public Social Post';
          const cleanDate = ppl.publishedDate?.trim();
          addClue({
            source: `${plat} (Public Post)`,
            platform: plat,
            signalType: ppl.signalType === 'checkin_geotag' ? 'checkin_geotag' : 'public_post',
            publishedAt: cleanDate && /^\d{4}-\d{2}/.test(cleanDate) ? cleanDate : undefined,
            locationText: ppl.locationText.trim(),
            confidence: ppl.confidence === 'high' ? 'high' : 'medium',
            evidenceUrl:
              ppl.postUrl?.trim() && /^https?:\/\//i.test(ppl.postUrl.trim())
                ? ppl.postUrl.trim()
                : groundingPass2.matches[0]?.url,
            snippet: ppl.postSnippet?.trim(),
          });
        }
      }
    }
    if (Array.isArray(parsed2.locations)) {
      for (const loc of parsed2.locations) {
        if (typeof loc?.locationText === 'string' && loc.locationText.trim()) {
          const cleanDate = loc.publishedDate?.trim();
          addClue({
            source: loc.source?.trim() || 'Verified Public Profile',
            signalType: cleanDate ? 'public_post' : 'profile_bio',
            publishedAt: cleanDate && /^\d{4}-\d{2}/.test(cleanDate) ? cleanDate : undefined,
            locationText: loc.locationText.trim(),
            confidence: loc.confidence === 'high' ? 'high' : 'medium',
            evidenceUrl: loc.evidenceUrl?.trim() || groundingPass2.matches[0]?.url,
            snippet: loc.snippet?.trim(),
          });
        }
      }
    }
  }

  // Pass 3: Iterative follow-up if location still unknown & real name confirmed
  if (rawClues.length === 0 && discoveredRealName) {
    const pass3Prompt = `Search authoritative public web results specifically for "${discoveredRealName}"${
      hints?.preferredSite ? ` active on ${hints.preferredSite}` : ''
    }${hints?.locationHint ? ` (${hints.locationHint})` : ''} to verify any publicly stated headquarters, residence city, or country.
NEVER guess a location. Return ONLY valid JSON:
{
  "locations": [
    {"source": "Source name", "locationText": "City, Country", "confidence": "medium", "snippet": "Context", "evidenceUrl": "URL"}
  ]
}`;
    const groundingPass3 = await runGeminiSearchGrounding(pass3Prompt);
    for (const gm of groundingPass3.matches) {
      extraMentions.push({
        source: gm.source,
        category: 'Social',
        title: gm.title,
        snippet: gm.snippet,
        url: gm.url,
      });
    }
    const parsed3 = parseGroundedJson(groundingPass3.summary);
    if (parsed3 && Array.isArray(parsed3.locations)) {
      for (const loc of parsed3.locations) {
        if (typeof loc?.locationText === 'string' && loc.locationText.trim()) {
          addClue({
            source: loc.source?.trim() || 'Identity Follow-up',
            signalType: 'profile_bio',
            locationText: loc.locationText.trim(),
            confidence: 'medium',
            evidenceUrl: loc.evidenceUrl?.trim() || groundingPass3.matches[0]?.url,
            snippet: loc.snippet?.trim(),
          });
        }
      }
    }
  }

  // Pass 4: Also check verified Stack Overflow mention locations (only when handle/name actually matches)
  const targetTokens = (discoveredRealName || rawQuery).toLowerCase().split(/\s+/).filter((t) => t.length >= 2);
  for (const wm of webMentions) {
    if (wm.source === 'Stack Overflow' && wm.snippet?.includes(' · ')) {
      const titleLower = (wm.title || '').toLowerCase();
      const matchesTarget = targetTokens.some((t) => titleLower.includes(t));
      if (!matchesTarget) continue;
      const maybeLoc = wm.snippet.split(' · ').slice(1).join(' · ').trim();
      if (maybeLoc) {
        addClue({
          source: 'Stack Overflow Profile',
          platform: 'Stack Overflow',
          signalType: 'profile_bio',
          locationText: maybeLoc,
          confidence: 'medium',
          evidenceUrl: wm.url,
        });
      }
    }
  }

  // Geocode discovered public locations into real map coordinates (max 8 clues)
  const topClues = rawClues.slice(0, 8);
  await Promise.allSettled(
    topClues.map(async (clue) => {
      if (typeof clue.latitude === 'number' && typeof clue.longitude === 'number') return;
      const geo = await geocodePlaceName(clue.locationText);
      if (geo) {
        clue.latitude = geo.latitude;
        clue.longitude = geo.longitude;
        clue.resolvedAddress = geo.resolvedAddress;
      }
    })
  );

  // If user specified a custom preferredSite domain (not a big social host), include it for domain resolution
  if (hints?.preferredSite) {
    const prefDom = hints.preferredSite.replace(/^www\./i, '').toLowerCase();
    if (DOMAIN_REGEX.test(prefDom) && !MAJOR_SOCIAL_DOMAINS.has(prefDom)) {
      discoveredWebsites.add(prefDom);
    }
  }

  const corroboratedProfiles = updatedChecks.filter(
    (c) => c.status === 'found' && c.matchConfidence === 'corroborated'
  );
  const uncorrelatedProfiles = updatedChecks.filter(
    (c) => c.status === 'found' && c.matchConfidence === 'uncorrelated'
  );

  const activeConstraints = [
    hints?.preferredSite ? `Platform Filter: ${hints.preferredSite}` : '',
    hints?.locationHint ? `Location Lock: ${hints.locationHint}` : '',
    hints?.targetName ? `Identity Constraint: ${hints.targetName}` : '',
    hints?.metaUsernames?.length ? `Handle Constraints: ${hints.metaUsernames.join(', ')}` : '',
  ].filter(Boolean);

  const entityDisambiguation: InvestigationResult['entityDisambiguation'] = {
    status: activeConstraints.length > 0 ? 'disambiguated_by_filter' : 'locked_target',
    targetPersona: discoveredRealName || rawQuery,
    corroboratedCount: corroboratedProfiles.length,
    uncorrelatedCount: uncorrelatedProfiles.length,
    activeConstraints,
    summary:
      activeConstraints.length > 0
        ? `Strict entity disambiguation active. Locked target persona against ${activeConstraints.join(' · ')}. Corroborated ${corroboratedProfiles.length} verified profile(s) while isolating ${uncorrelatedProfiles.length} uncorrelated third-party account(s) sharing this username.`
        : `Verified subject persona. Corroborated ${corroboratedProfiles.length} platform presence check(s).`,
  };

  return {
    profileLocations: topClues,
    extraMentions,
    updatedChecks,
    verifiedWebsites: Array.from(discoveredWebsites),
    entityDisambiguation,
  };
}

async function searchOpenWebMentions(rawQuery: string, hints?: SearchTargetHints): Promise<WebMentionItem[]> {
  const q = rawQuery.replace(/^@+/, '').trim();
  if (q.length < 2) return [];

  const searchTerms = [
    hints?.targetName?.trim(),
    hints?.locationHint?.trim(),
    !hints?.targetName && hints?.preferredSite?.trim() ? hints.preferredSite.trim() : '',
  ].filter(Boolean);

  const queryWithContext = searchTerms.length > 0 ? `${q} ${searchTerms[0]}` : q;
  const encoded = encodeURIComponent(queryWithContext);
  const bareEncoded = encodeURIComponent(q);

  const [wikiRes, bskyRes, hnRes, soRes, ghRes] = await Promise.allSettled([
    // Wikipedia OpenSearch (use targetName if available, to avoid pulling unrelated celebrities)
    fetchJsonWithTimeout<[string, string[], string[], string[]]>(
      `https://en.wikipedia.org/w/api.php?action=opensearch&search=${hints?.targetName ? encodeURIComponent(hints.targetName) : bareEncoded}&limit=4&format=json`
    ),
    // Bluesky global actor search
    fetchJsonWithTimeout<{
      actors?: Array<{handle: string; displayName?: string; description?: string}>;
    }>(`https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q=${encoded}&limit=4`),
    // Hacker News Algolia web/discussion search
    fetchJsonWithTimeout<{
      hits?: Array<{title?: string; story_title?: string; url?: string; objectID: string; author?: string; num_comments?: number}>;
    }>(`https://hn.algolia.com/api/v1/search?query=${encoded}&hitsPerPage=4`),
    // StackOverflow user search - skip if searching specifically on TikTok, WhatsApp, etc.
    hints?.preferredSite && !/github|dev|stack|code/i.test(hints.preferredSite)
      ? Promise.resolve({items: []})
      : fetchJsonWithTimeout<{
          items?: Array<{display_name: string; reputation: number; link: string; location?: string}>;
        }>(`https://api.stackexchange.com/2.3/users?order=desc&sort=reputation&inname=${bareEncoded}&pagesize=3&site=stackoverflow`),
    // GitHub user search - skip if searching specifically on TikTok, WhatsApp, etc.
    hints?.preferredSite && !/github|dev|code/i.test(hints.preferredSite)
      ? Promise.resolve({items: []})
      : fetchJsonWithTimeout<{
          items?: Array<{login: string; html_url: string}>;
        }>(`https://api.github.com/search/users?q=${bareEncoded}&per_page=3`),
  ]);

  const items: WebMentionItem[] = [];

  if (wikiRes.status === 'fulfilled' && Array.isArray(wikiRes.value)) {
    const [, titles, snippets, urls] = wikiRes.value;
    if (Array.isArray(titles)) {
      titles.forEach((title, i) => {
        if (!urls?.[i]) return;
        // If targetName constraint exists, ensure Wikipedia entry actually matches the target, not an arbitrary celebrity
        if (hints?.targetName) {
          const normTarget = hints.targetName.toLowerCase();
          const normTitle = title.toLowerCase();
          if (!normTitle.includes(normTarget) && !normTarget.includes(normTitle)) {
            return;
          }
        }
        items.push({
          source: 'Wikipedia',
          category: 'Encyclopedia',
          title,
          snippet: snippets?.[i] || 'Encyclopedia entry',
          url: urls[i],
        });
      });
    }
  }

  if (bskyRes.status === 'fulfilled' && bskyRes.value?.actors) {
    for (const actor of bskyRes.value.actors) {
      items.push({
        source: 'Bluesky',
        category: 'Social',
        title: actor.displayName ? `${actor.displayName} (@${actor.handle})` : `@${actor.handle}`,
        snippet: actor.description || 'Bluesky social profile',
        url: `https://bsky.app/profile/${encodeURIComponent(actor.handle)}`,
      });
    }
  }

  if (hnRes.status === 'fulfilled' && hnRes.value?.hits) {
    for (const hit of hnRes.value.hits) {
      const title = hit.title || hit.story_title;
      if (!title) continue;
      items.push({
        source: 'Hacker News',
        category: 'Discussion',
        title,
        snippet: hit.author ? `Posted by ${hit.author} · ${hit.num_comments ?? 0} comments` : undefined,
        url: hit.url || `https://news.ycombinator.com/item?id=${hit.objectID}`,
      });
    }
  }

  if (soRes.status === 'fulfilled' && soRes.value?.items) {
    for (const u of soRes.value.items) {
      items.push({
        source: 'Stack Overflow',
        category: 'Q&A',
        title: u.display_name,
        snippet: `Reputation ${u.reputation.toLocaleString()}${u.location ? ` · ${u.location}` : ''}`,
        url: u.link,
      });
    }
  }

  if (ghRes.status === 'fulfilled' && ghRes.value?.items) {
    for (const u of ghRes.value.items) {
      items.push({
        source: 'GitHub Search',
        category: 'Developer',
        title: `@${u.login}`,
        snippet: 'Matching GitHub account',
        url: u.html_url,
      });
    }
  }

  return items;
}

async function runGeminiSearchGrounding(promptText: string, imagePart?: {mimeType: string; data: string}): Promise<{
  summary?: string;
  queries: string[];
  matches: FaceWebMatch[];
}> {
  const ai = getGeminiClient();
  if (!ai) return {queries: [], matches: []};

  const parts = imagePart
    ? [{inlineData: imagePart}, {text: promptText}]
    : [{text: promptText}];

  let response: any = null;
  try {
    response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: {parts},
      config: {
        tools: [{googleSearch: {}}],
      },
    });
  } catch (primaryErr: any) {
    const errStr = String(primaryErr?.message || primaryErr || '');
    if (errStr.includes('429') || errStr.includes('quota') || primaryErr?.status === 429) {
      try {
        response = await ai.models.generateContent({
          model: 'gemini-3.5-flash-lite',
          contents: {parts},
          config: {
            tools: [{googleSearch: {}}],
          },
        });
      } catch {
        return {queries: [], matches: []};
      }
    } else {
      return {queries: [], matches: []};
    }
  }

  const candidate = response?.candidates?.[0];
  const grounding = candidate?.groundingMetadata;
  const queries = Array.isArray(grounding?.webSearchQueries)
    ? grounding.webSearchQueries.filter((q: unknown): q is string => typeof q === 'string' && q.trim().length > 0)
    : [];
  const chunks = Array.isArray(grounding?.groundingChunks) ? grounding.groundingChunks : [];

  const matches: FaceWebMatch[] = [];
  const seenUrls = new Set<string>();
  for (const chunk of chunks) {
    const uri = chunk?.web?.uri;
    const title = chunk?.web?.title;
    if (typeof uri !== 'string' || !uri.startsWith('http') || seenUrls.has(uri)) continue;
    seenUrls.add(uri);
    let host = 'Web Search';
    try {
      host = new URL(uri).hostname.replace(/^www\./, '');
    } catch {
      // ignore
    }
    matches.push({
      source: `Google Search · ${host}`,
      title: typeof title === 'string' && title.trim() ? title.trim() : host,
      url: uri,
      category: 'Grounded Web Match',
      snippet: 'Pulled via live Google Search visual/web grounding',
    });
  }

  const rawText = typeof response?.text === 'string' ? response.text.trim() : undefined;
  return {
    summary: rawText ? rawText.slice(0, 6000) : undefined,
    queries,
    matches: matches.slice(0, 8),
  };
}

async function verifySocialSpecsViaGrounding(specs: ParsedMetaHandleSpec[]): Promise<PlatformPresence[]> {
  if (specs.length === 0) return [];
  const prompt = `Verify whether the following exact social media accounts publicly exist via Google Search and extract their genuine public profile details and any publicly shared location (if location sharing / city / venue / check-in is visible):
${specs.map((s) => `- ${s.platform}: @${s.handle} (${s.url})`).join('\n')}

RULES:
1. Return ONLY accounts that actually appear in live Google Search results for those exact handles.
2. NEVER invent follower counts, bios, names, or locations. Leave location empty string if location is private/not publicly disclosed.
Return ONLY valid JSON:
{
  "profiles": [
    {
      "platform": "Instagram | Facebook | Threads | X | TikTok | LinkedIn | YouTube",
      "handle": "@handle",
      "found": true,
      "displayName": "Public display name",
      "url": "https://...",
      "bio": "Public bio or description",
      "followersOrMetric": "Follower/subscriber metric if shown",
      "location": "Publicly disclosed city, venue, check-in, or business address if visible, else empty string",
      "locationSource": "Profile Location Field | Public Post Check-In / Geotag | Business Address | empty string",
      "highlights": ["Recent topic or highlight"]
    }
  ]
}`;

  const grounded = await runGeminiSearchGrounding(prompt);
  if (!grounded.summary) return [];

  const stripped = grounded.summary
    .replace(/^```json\s*/i, '')
    .replace(/^```\s*/i, '')
    .replace(/```$/i, '')
    .trim();
  const jsonMatch = stripped.match(/\{[\s\S]*\}/);
  if (!jsonMatch) return [];

  try {
    const parsed = JSON.parse(jsonMatch[0]) as {
      profiles?: Array<{
        platform?: string;
        handle?: string;
        found?: boolean;
        displayName?: string;
        url?: string;
        bio?: string;
        followersOrMetric?: string;
        location?: string;
        locationSource?: string;
        highlights?: string[];
      }>;
    };
    const out: PlatformPresence[] = [];
    for (const p of parsed.profiles ?? []) {
      if (!p || p.found === false || !p.platform) continue;
      const specMatch = specs.find((s) => s.platform.toLowerCase() === p.platform!.toLowerCase());
      const finalUrl = p.url && /^https?:\/\//i.test(p.url) ? p.url : specMatch?.url || '';
      if (!finalUrl) continue;
      const cleanHandle = p.handle?.trim() || (specMatch ? `@${specMatch.handle}` : '');
      const cleanBio = p.bio?.trim() || undefined;
      const cleanDisplay = p.displayName?.trim() || cleanHandle || p.platform;
      const cleanMetric = p.followersOrMetric?.trim();
      const bioFallbackLoc = !p.location?.trim() ? extractPublicLocationFromText(cleanBio) : null;
      const cleanLocation = p.location?.trim() || bioFallbackLoc?.locationLabel || '';
      const cleanLocationSource = p.location?.trim()
        ? (p.locationSource?.trim() || 'Public Profile / Post Geotag')
        : (bioFallbackLoc?.locationSource || '');
      const highlights = Array.isArray(p.highlights)
        ? p.highlights.filter((h): h is string => typeof h === 'string' && h.trim().length > 0).slice(0, 3)
        : undefined;
      out.push({
        platform: p.platform.trim(),
        category: specMatch?.category || 'Social',
        status: 'found',
        url: finalUrl,
        handle: cleanHandle,
        displayName: cleanDisplay,
        bio: cleanBio,
        highlights: highlights && highlights.length > 0 ? highlights : undefined,
        summary: cleanBio || `Verified ${p.platform} account (${cleanHandle})`,
        provider: 'Verified Web Search',
        ...(cleanLocation
          ? {
              locationLabel: cleanLocation,
              locationSource: cleanLocationSource || 'Public Profile',
              locationPrecision: /check-in|geotag|address/i.test(cleanLocationSource)
                ? ('exact_venue' as const)
                : ('city_region' as const),
            }
          : {locationPrecision: 'private' as const}),
        metadata: {
          ...(cleanHandle ? {Handle: cleanHandle} : {}),
          ...(cleanDisplay ? {Name: cleanDisplay} : {}),
          ...(cleanMetric ? {Followers: cleanMetric} : {}),
          ...(cleanLocation ? {Location: cleanLocation} : {}),
          ...(cleanBio ? {Bio: cleanBio} : {}),
        },
      });
    }
    return out;
  } catch {
    return [];
  }
}

async function lookupPublicRecords(
  rawQuery: string,
  detectedType: TargetType,
  hints?: SearchTargetHints
): Promise<{
  records: PublicRecordCheck[];
  portraits: SubjectPortrait[];
}> {
  const clean = (hints?.targetName?.trim() || rawQuery).replace(/^@+/, '').trim();
  const records: PublicRecordCheck[] = [];
  const portraits: SubjectPortrait[] = [];
  if (clean.length < 2) return {records, portraits};

  let searchTerm = clean;
  if (detectedType === 'email' && clean.includes('@') && !hints?.targetName) {
    searchTerm = clean.split('@')[0].replace(/[._-]+/g, ' ');
  } else if (detectedType === 'domain' && !hints?.targetName) {
    searchTerm = clean.split('.')[0];
  } else if (detectedType === 'url' && !hints?.targetName) {
    try {
      searchTerm = new URL(clean).hostname.replace(/^www\./, '').split('.')[0];
    } catch {
      searchTerm = clean;
    }
  }
  const encoded = encodeURIComponent(searchTerm);
  const nameTokens = searchTerm.split(/\s+/).filter(Boolean);
  const interpolParams =
    nameTokens.length >= 2
      ? `forename=${encodeURIComponent(nameTokens[0])}&name=${encodeURIComponent(nameTokens.slice(1).join(' '))}&resultPerPage=3`
      : `name=${encoded}&resultPerPage=3`;

  const [fbiRes, interpolRes, wikiRes, courtRes] = await Promise.allSettled([
    fetchJsonWithTimeout<{
      total?: number;
      items?: Array<{
        title?: string;
        description?: string;
        url?: string;
        subjects?: string[];
        images?: Array<{thumb?: string; original?: string}>;
        field_offices?: string[];
      }>;
    }>(`https://api.fbi.gov/wanted/v1/list?title=${encoded}`),
    fetchJsonWithTimeout<{
      total?: number;
      _embedded?: {
        notices?: Array<{
          forename?: string;
          name?: string;
          date_of_birth?: string;
          nationalities?: string[];
          entity_id?: string;
          _links?: {
            self?: {href?: string};
            thumbnail?: {href?: string};
          };
        }>;
      };
    }>(`https://ws-public.interpol.int/notices/v1/red?${interpolParams}`),
    fetchJsonWithTimeout<{
      query?: {
        pages?: Record<
          string,
          {
            title?: string;
            extract?: string;
            fullurl?: string;
            thumbnail?: {source?: string};
          }
        >;
      };
    }>(
      `https://en.wikipedia.org/w/api.php?action=query&generator=search&gsrsearch=${encoded}&gsrlimit=2&prop=pageimages|extracts|info&inprop=url&pithumbsize=320&exintro=1&explaintext=1&format=json`
    ),
    fetchJsonWithTimeout<{
      count?: number;
      results?: Array<{
        caseName?: string;
        court?: string;
        dateFiled?: string;
        absolute_url?: string;
        citation?: string[];
      }>;
    }>(`https://www.courtlistener.com/api/rest/v3/search/?q=${encoded}&type=o`),
  ]);

  // 1. FBI Wanted Public Registry
  if (fbiRes.status === 'fulfilled' && fbiRes.value) {
    const items = fbiRes.value.items ?? [];
    if (items.length > 0) {
      for (const item of items.slice(0, 2)) {
        const img = item.images?.[0]?.thumb || item.images?.[0]?.original;
        if (img) {
          portraits.push({source: 'FBI Wanted Public API', url: img, label: item.title ?? searchTerm});
        }
        records.push({
          source: 'FBI Wanted Public Registry',
          category: 'Public Safety / Wanted',
          status: 'match',
          title: item.title || `FBI Public Notice (${searchTerm})`,
          summary: item.description || item.subjects?.join(', ') || 'Public FBI notice match',
          url: item.url || `https://www.fbi.gov/wanted/seeking-information?q=${encoded}`,
          imageUrl: img,
          details: {
            ...(item.subjects?.length ? {Subjects: item.subjects.join(', ')} : {}),
            ...(item.field_offices?.length ? {FieldOffice: item.field_offices.join(', ')} : {}),
          },
        });
      }
    } else {
      records.push({
        source: 'FBI Wanted Public Registry',
        category: 'Public Safety / Wanted',
        status: 'clear',
        title: `No public FBI Wanted matches for "${searchTerm}"`,
        summary: 'Verified 0 active public entries returned by api.fbi.gov.',
        url: `https://www.fbi.gov/wanted`,
      });
    }
  } else {
    records.push({
      source: 'FBI Wanted Public Registry',
      category: 'Public Safety / Wanted',
      status: 'unavailable',
      title: `FBI Wanted registry check unavailable`,
      summary: 'Direct query timed out or rate-limited; inspect manually.',
      url: `https://www.fbi.gov/wanted`,
    });
  }

  // 2. Interpol Red Notices Public API
  if (interpolRes.status === 'fulfilled' && interpolRes.value) {
    const notices = interpolRes.value._embedded?.notices ?? [];
    if (notices.length > 0) {
      for (const n of notices.slice(0, 2)) {
        const fullName = [n.forename, n.name].filter(Boolean).join(' ') || searchTerm;
        const thumb = n._links?.thumbnail?.href;
        if (thumb) {
          portraits.push({source: 'Interpol Public Notice', url: thumb, label: fullName});
        }
        records.push({
          source: 'Interpol Red Notices (Public API)',
          category: 'Public Safety / Wanted',
          status: 'match',
          title: fullName,
          summary: [
            n.date_of_birth ? `DOB: ${n.date_of_birth}` : '',
            n.nationalities?.length ? `Nationality: ${n.nationalities.join(', ')}` : '',
          ]
            .filter(Boolean)
            .join(' · ') || 'Public Interpol Red Notice',
          url: `https://www.interpol.int/How-we-work/Notices/Red-Notices/View-Red-Notices`,
          imageUrl: thumb,
        });
      }
    } else {
      records.push({
        source: 'Interpol Red Notices (Public API)',
        category: 'Public Safety / Wanted',
        status: 'clear',
        title: `No public Interpol Red Notices for "${searchTerm}"`,
        summary: 'Verified 0 public Red Notice records returned by Interpol.',
        url: `https://www.interpol.int/How-we-work/Notices/Red-Notices/View-Red-Notices`,
      });
    }
  }

  // 3. Public Court Dockets & Legal Opinions (CourtListener)
  if (courtRes.status === 'fulfilled' && courtRes.value) {
    const hits = courtRes.value.results ?? [];
    if (hits.length > 0) {
      for (const h of hits.slice(0, 2)) {
        records.push({
          source: 'CourtListener Public Dockets',
          category: 'Court & Legal',
          status: 'match',
          title: h.caseName || `Court Filing Match (${searchTerm})`,
          summary: [h.court, h.dateFiled, h.citation?.[0]].filter(Boolean).join(' · ') || 'Public judicial record',
          url: h.absolute_url ? `https://www.courtlistener.com${h.absolute_url}` : `https://www.courtlistener.com/?q=${encoded}`,
        });
      }
    } else {
      records.push({
        source: 'CourtListener Public Dockets',
        category: 'Court & Legal',
        status: 'clear',
        title: `No indexed court opinions for "${searchTerm}"`,
        summary: '0 matching public opinions in CourtListener.',
        url: `https://www.courtlistener.com/?q=${encoded}`,
      });
    }
  } else {
    records.push({
      source: 'CourtListener Public Dockets',
      category: 'Court & Legal',
      status: 'unavailable',
      title: `CourtListener public archive link`,
      summary: 'Search US federal & state public court records directly.',
      url: `https://www.courtlistener.com/?q=${encoded}`,
    });
  }

  // 4. Wikipedia Biography & Portrait Lookup (strict entity disambiguation; never hijack filtered handle lookups)
  const hasMultiWordTarget = nameTokens.length >= 2;
  const hasSocialFilterOnly = Boolean(
    hints?.preferredSite &&
      /tiktok|whatsapp|wa\.me|instagram|facebook|threads|x\.com|twitter|snapchat|telegram|reddit|discord|twitch/i.test(
        hints.preferredSite
      ) &&
      !hints?.targetName
  );
  if (!hasSocialFilterOnly && (hasMultiWordTarget || hints?.targetName) && wikiRes.status === 'fulfilled' && wikiRes.value?.query?.pages) {
    const pages = Object.values(wikiRes.value.query.pages);
    const searchTokens = searchTerm.toLowerCase().split(/\s+/).filter((t) => t.length >= 3);
    const locTokens = (hints?.locationHint || '')
      .toLowerCase()
      .split(/[\s,]+/)
      .filter((t) => t.length >= 3);

    for (const p of pages.slice(0, 2)) {
      const titleLower = (p.title || '').toLowerCase();
      const hay = `${titleLower} ${p.extract || ''}`.toLowerCase();
      const matchedTokens = searchTokens.filter((t) => hay.includes(t)).length;
      if (searchTokens.length >= 2) {
        if (matchedTokens < 2 && !hay.includes(searchTerm.toLowerCase())) continue;
      } else if (titleLower !== searchTerm.toLowerCase()) {
        continue;
      }
      // If locationHint is specified, require location corroboration unless title is exact match and there's no conflicting bio
      if (locTokens.length > 0 && !locTokens.some((lt) => hay.includes(lt))) {
        continue;
      }
      if (p.thumbnail?.source) {
        portraits.push({
          source: 'Wikipedia Commons',
          url: p.thumbnail.source,
          label: p.title || searchTerm,
        });
      }
      if (p.title && p.fullurl) {
        records.push({
          source: 'Wikipedia Open Encyclopedia',
          category: 'Open Web Intelligence',
          status: 'match',
          title: p.title,
          summary: p.extract ? p.extract.slice(0, 240) : 'Verified public encyclopedia record',
          url: p.fullurl,
          imageUrl: p.thumbnail?.source,
        });
      }
    }
  }

  return {records, portraits};
}

async function searchFaceAndSubjectAcrossWeb(params: {
  faces: DetectedFaceInfo[];
  targets: ExtractedFileTarget[];
  locationClues: FileLocationClue[];
  fileName: string;
  imageBuffer?: Buffer;
  mimeType?: string;
}): Promise<{
  faces: DetectedFaceInfo[];
  discoveredTargets: ExtractedFileTarget[];
  summaryNote?: string;
}> {
  const {faces, targets, locationClues, fileName, imageBuffer, mimeType} = params;
  const candidateQueries: string[] = [];

  for (const t of targets) {
    if (t.type !== 'hash' && t.value.length >= 2) {
      candidateQueries.push(t.value.replace(/^@+/, '').trim());
    }
  }
  for (const f of faces) {
    const lbl = f.label.trim();
    if (
      lbl &&
      !/^subject face #\d+$/i.test(lbl) &&
      !/^photo \/ visual subject$/i.test(lbl) &&
      lbl.length >= 3
    ) {
      candidateQueries.push(lbl);
    }
  }
  for (const loc of locationClues) {
    if (!loc.label.startsWith('Extracted ')) {
      candidateQueries.push(loc.label.replace(/\s*\([^)]*\)\s*$/, '').trim());
    }
  }

  const cleanStem = path
    .basename(fileName, path.extname(fileName))
    .replace(/[_-]+/g, ' ')
    .trim();
  if (
    cleanStem.length >= 4 &&
    !/^(img|image|dsc|pxl|screenshot|photo|capture|whatsapp|unnamed)[\s\d]*$/i.test(cleanStem)
  ) {
    candidateQueries.push(cleanStem);
  }

  const uniqueQueries = Array.from(new Set(candidateQueries.filter((q) => q.length >= 2))).slice(0, 3);
  const primaryQuery = uniqueQueries[0] || '';

  const pulledMatches: FaceWebMatch[] = [];
  const discoveredTargets: ExtractedFileTarget[] = [];
  const usedQueries = [...uniqueQueries];
  let groundingSummary: string | undefined;

  // 1. Live Gemini Google Search Grounding on the actual image & visual subject
  if (imageBuffer && mimeType && SUPPORTED_VISION_MIMES.has(mimeType) && mimeType !== 'application/pdf') {
    const groundingPrompt =
      'Identify any recognizable public person, brand/organization, social handle, badge, or landmark strictly visible in this photo and search the public web for matching public profiles, photos, or web pages. If this is an ordinary private individual with no public celebrity identity, briefly describe visible non-identifying context or text without guessing a private identity.';
    const groundingRes = await runGeminiSearchGrounding(groundingPrompt, {
      mimeType,
      data: imageBuffer.toString('base64'),
    });
    if (groundingRes.summary) groundingSummary = groundingRes.summary;
    for (const q of groundingRes.queries) {
      if (!usedQueries.includes(q)) usedQueries.push(q);
    }
    pulledMatches.push(...groundingRes.matches);
  }

  // 2. Open-Web Image, Profile & Public Record searches across extracted visual clues/queries
  if (primaryQuery) {
    const enc = encodeURIComponent(primaryQuery);
    const [wikiPages, commonsRes, bskyRes, ghRes, publicRecs] = await Promise.allSettled([
      fetchJsonWithTimeout<{
        query?: {
          pages?: Record<
            string,
            {title?: string; extract?: string; fullurl?: string; thumbnail?: {source?: string}}
          >;
        };
      }>(
        `https://en.wikipedia.org/w/api.php?action=query&generator=search&gsrsearch=${enc}&gsrlimit=3&prop=pageimages|extracts|info&inprop=url&pithumbsize=240&exintro=1&explaintext=1&format=json`
      ),
      fetchJsonWithTimeout<{
        query?: {
          pages?: Record<
            string,
            {
              title?: string;
              imageinfo?: Array<{thumburl?: string; descriptionurl?: string}>;
            }
          >;
        };
      }>(
        `https://commons.wikimedia.org/w/api.php?action=query&generator=search&gsrnamespace=6&gsrsearch=${enc}&gsrlimit=4&prop=imageinfo&iiprop=url&iiurlwidth=240&format=json`
      ),
      fetchJsonWithTimeout<{
        actors?: Array<{handle: string; displayName?: string; description?: string; avatar?: string}>;
      }>(`https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q=${enc}&limit=3`),
      fetchJsonWithTimeout<{
        items?: Array<{login: string; html_url: string; avatar_url?: string}>;
      }>(`https://api.github.com/search/users?q=${enc}&per_page=3`),
      lookupPublicRecords(primaryQuery, 'username'),
    ]);

    if (wikiPages.status === 'fulfilled' && wikiPages.value?.query?.pages) {
      for (const page of Object.values(wikiPages.value.query.pages)) {
        if (page.title && page.fullurl) {
          pulledMatches.push({
            source: 'Wikipedia',
            title: page.title,
            url: page.fullurl,
            snippet: page.extract ? page.extract.slice(0, 180) : 'Encyclopedia visual & biography match',
            thumbnailUrl: page.thumbnail?.source,
            category: 'Profile & Bio',
            pivotTarget: page.title,
            pivotType: 'username',
          });
        }
      }
    }

    if (commonsRes.status === 'fulfilled' && commonsRes.value?.query?.pages) {
      for (const page of Object.values(commonsRes.value.query.pages)) {
        const info = page.imageinfo?.[0];
        if (info?.descriptionurl) {
          pulledMatches.push({
            source: 'Wikimedia Commons',
            title: (page.title || 'Commons Media').replace(/^File:/i, ''),
            url: info.descriptionurl,
            snippet: 'Indexed public photo / visual media repository match',
            thumbnailUrl: info.thumburl,
            category: 'Visual Image Match',
          });
        }
      }
    }

    if (bskyRes.status === 'fulfilled' && bskyRes.value?.actors) {
      for (const actor of bskyRes.value.actors) {
        pulledMatches.push({
          source: 'Bluesky Social',
          title: actor.displayName ? `${actor.displayName} (@${actor.handle})` : `@${actor.handle}`,
          url: `https://bsky.app/profile/${encodeURIComponent(actor.handle)}`,
          snippet: actor.description || 'Public Bluesky profile & avatar',
          thumbnailUrl: actor.avatar,
          category: 'Social Profile',
          pivotTarget: actor.handle.split('.')[0],
          pivotType: 'username',
        });
        discoveredTargets.push({
          value: actor.handle.split('.')[0],
          type: 'username',
          reason: `Auto-pulled from Bluesky visual/subject search (${primaryQuery})`,
          confidence: 'medium',
          sourceFile: fileName,
        });
      }
    }

    if (ghRes.status === 'fulfilled' && ghRes.value?.items) {
      for (const user of ghRes.value.items) {
        pulledMatches.push({
          source: 'GitHub',
          title: `@${user.login}`,
          url: user.html_url,
          snippet: 'Public GitHub developer avatar & profile',
          thumbnailUrl: user.avatar_url,
          category: 'Developer Profile',
          pivotTarget: user.login,
          pivotType: 'username',
        });
      }
    }

    if (publicRecs.status === 'fulfilled') {
      for (const rec of publicRecs.value.records) {
        if (rec.status === 'match') {
          pulledMatches.push({
            source: rec.source,
            title: rec.title,
            url: rec.url,
            snippet: rec.summary,
            thumbnailUrl: rec.imageUrl,
            category: rec.category,
          });
        }
      }
    }
  }

  // Deduplicate pulledResults by URL
  const dedupedMatches: FaceWebMatch[] = [];
  const seenUrls = new Set<string>();
  for (const m of pulledMatches) {
    if (!m.url || seenUrls.has(m.url)) continue;
    seenUrls.add(m.url);
    dedupedMatches.push(m);
  }

  const enrichedFaces = faces.map((face) => ({
    ...face,
    searchQueriesUsed: usedQueries.slice(0, 6),
    pulledResults: dedupedMatches.slice(0, 12),
  }));

  return {
    faces: enrichedFaces,
    discoveredTargets,
    summaryNote: groundingSummary,
  };
}

async function resolveSpfRanges(
  spfRecord: string | undefined,
  depth = 0,
  visited = new Set<string>()
): Promise<{includes: string[]; ranges: string[]}> {
  if (!spfRecord || depth > 2) return {includes: [], ranges: []};
  const includes: string[] = [];
  const ranges: string[] = [];

  const tokens = spfRecord.split(/\s+/);
  const childIncludes: string[] = [];
  for (const tok of tokens) {
    const lower = tok.toLowerCase();
    if (lower.startsWith('ip4:') || lower.startsWith('ip6:')) {
      ranges.push(tok.slice(4));
    } else if (lower.startsWith('include:') || lower.startsWith('redirect=')) {
      const inc = tok.slice(lower.startsWith('include:') ? 8 : 9).toLowerCase().replace(/\.$/, '');
      if (
        inc &&
        !visited.has(inc) &&
        /^[a-z0-9_.-]+\.[a-z]{2,63}$/.test(inc) &&
        !isBlockedHostname(inc)
      ) {
        visited.add(inc);
        includes.push(inc);
        childIncludes.push(inc);
      }
    }
  }

  if (depth < 2 && childIncludes.length > 0) {
    const nested = await Promise.all(
      childIncludes.slice(0, 4).map(async (incDomain) => {
        const txtRecords = await queryDoh(incDomain, 'TXT');
        const spfTxt = txtRecords.find((r) => r.data.toLowerCase().includes('v=spf1'))?.data;
        return resolveSpfRanges(spfTxt, depth + 1, visited);
      })
    );
    for (const n of nested) {
      includes.push(...n.includes);
      ranges.push(...n.ranges);
    }
  }

  return {
    includes: Array.from(new Set(includes)).slice(0, 10),
    ranges: Array.from(new Set(ranges)).slice(0, 18),
  };
}

async function lookupEmailIntel(email: string): Promise<{
  emailIntel: EmailIntelSummary;
  dnsInfo: {records: DnsRecordItem[]; spf?: string; dmarc?: string};
  primaryGeoIp?: GeoIpSummary;
}> {
  const [localPart, rawDomain] = email.split('@');
  const domain = rawDomain.toLowerCase();
  const md5 = crypto.createHash('md5').update(email.trim().toLowerCase()).digest('hex');

  const [dnsInfo, gravatarRes] = await Promise.all([
    lookupDomainDns(domain),
    fetchJsonWithTimeout<{
      entry?: Array<{
        displayName?: string;
        profileUrl?: string;
        thumbnailUrl?: string;
      }>;
    }>(`https://www.gravatar.com/${md5}.json`),
  ]);

  const mxHosts = dnsInfo.records
    .filter((r) => r.type === 'MX')
    .sort((a, b) => {
      const pa = Number.parseInt(a.data, 10) || 999;
      const pb = Number.parseInt(b.data, 10) || 999;
      return pa - pb;
    })
    .map((r) => r.data.replace(/^\d+\s+/, '').replace(/\.$/, ''));

  const [spfDetails, mxResolvedList] = await Promise.all([
    resolveSpfRanges(dnsInfo.spf),
    Promise.all(
      mxHosts.slice(0, 3).map(async (mxHost): Promise<ResolvedMailServerIp | null> => {
        try {
          const aRecs = await queryDoh(mxHost, 'A');
          const firstIp = aRecs.map((r) => r.data).find((ip) => net.isIP(ip) !== 0 && !isPrivateOrReservedIp(ip));
          if (!firstIp) return null;
          const geo = await lookupGeoIp(firstIp);
          return {
            mxHost,
            ip: firstIp,
            city: geo?.city,
            region: geo?.region,
            country: geo?.country,
            latitude: geo?.latitude,
            longitude: geo?.longitude,
            asn: geo?.asn,
            org: geo?.org ?? geo?.isp,
            reverseDns: geo?.reverseDns,
          };
        } catch {
          return null;
        }
      })
    ),
  ]);

  const seenMxIps = new Set<string>();
  const mxIps = mxResolvedList.filter((item): item is ResolvedMailServerIp => {
    if (!item || seenMxIps.has(item.ip)) return false;
    seenMxIps.add(item.ip);
    return true;
  });

  const primaryMx = mxIps[0];
  const primaryGeoIp: GeoIpSummary | undefined = primaryMx
    ? {
        ip: primaryMx.ip,
        city: primaryMx.city,
        region: primaryMx.region,
        country: primaryMx.country,
        latitude: primaryMx.latitude,
        longitude: primaryMx.longitude,
        asn: primaryMx.asn,
        org: primaryMx.org,
        reverseDns: primaryMx.reverseDns,
      }
    : undefined;

  const isGoogleMail =
    domain === 'gmail.com' ||
    domain === 'googlemail.com' ||
    mxHosts.some((h) => h.toLowerCase().endsWith('.google.com') || h.toLowerCase().endsWith('.googlemail.com'));

  const gmailPrivacyNote = isGoogleMail
    ? 'Lawful OSINT boundary: Gmail strips a sender’s personal home/device IP from outgoing webmail headers and never exposes private user IPs via email lookup alone. The IPs shown here are the real public Google Mail Exchange & SPF relay servers handling mail for this domain; if you have a received email (.eml or raw headers) from this sender, run the Email Header Tracer to check for any external SMTP relay IPs.'
    : 'Lawful OSINT boundary: Passive email lookups resolve the real public mail server (MX) and SPF sender IPs for the domain. To inspect the specific originating relay IP of a received message, paste its raw SMTP headers or upload the .eml file.';

  const gravatarEntry = gravatarRes?.entry?.[0];

  return {
    emailIntel: {
      email,
      localPart,
      domain,
      isFreeProvider: FREE_EMAIL_PROVIDERS.has(domain),
      isDisposableCandidate: DISPOSABLE_EMAIL_PROVIDERS.has(domain),
      hasMx: mxHosts.length > 0,
      mxHosts,
      mxIps: mxIps.length > 0 ? mxIps : undefined,
      spfRecord: dnsInfo.spf,
      spfIncludes: spfDetails.includes.length > 0 ? spfDetails.includes : undefined,
      spfAuthorizedRanges: spfDetails.ranges.length > 0 ? spfDetails.ranges : undefined,
      dmarcRecord: dnsInfo.dmarc,
      gmailPrivacyNote,
      gravatarFound: Boolean(gravatarEntry),
      gravatarUrl: gravatarEntry ? `https://www.gravatar.com/avatar/${md5}?d=404` : undefined,
      gravatarDisplayName: gravatarEntry?.displayName,
      gravatarProfileUrl: gravatarEntry?.profileUrl ?? (gravatarEntry ? `https://www.gravatar.com/${md5}` : undefined),
    },
    dnsInfo,
    primaryGeoIp,
  };
}

function calculateShannonEntropy(value: string): number {
  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

async function analyzeHash(hash: string): Promise<HashIntelSummary> {
  const len = hash.length;
  const possibleTypes: string[] = [];
  let circlAlgo: 'md5' | 'sha1' | 'sha256' | null = null;
  if (len === 32 && /^[a-fA-F0-9]+$/.test(hash)) {
    possibleTypes.push('MD5', 'NTLM', 'MD4');
    circlAlgo = 'md5';
  } else if (len === 40 && /^[a-fA-F0-9]+$/.test(hash)) {
    possibleTypes.push('SHA-1', 'RIPEMD-160');
    circlAlgo = 'sha1';
  } else if (len === 64 && /^[a-fA-F0-9]+$/.test(hash)) {
    possibleTypes.push('SHA-256', 'SHA3-256', 'BLAKE2s');
    circlAlgo = 'sha256';
  } else if (len === 128 && /^[a-fA-F0-9]+$/.test(hash)) {
    possibleTypes.push('SHA-512', 'SHA3-512', 'Whirlpool');
  } else if (hash.startsWith('$2')) {
    possibleTypes.push('bcrypt');
  } else {
    possibleTypes.push('Unknown / Custom Digest');
  }

  let knownFile: HashIntelSummary['knownFile'] | undefined;
  if (circlAlgo) {
    interface CirclResp {
      FileName?: string;
      FileSize?: string;
      source?: string;
      ProductCode?: {ProductName?: string};
    }
    const circlData = await fetchJsonWithTimeout<CirclResp>(
      `https://hashlookup.circl.lu/lookup/${circlAlgo}/${encodeURIComponent(hash)}`
    );
    if (circlData?.FileName) {
      knownFile = {
        found: true,
        fileName: circlData.FileName,
        fileSize: circlData.FileSize,
        productName: circlData.ProductCode?.ProductName,
        source: circlData.source ?? 'CIRCL NSRL',
      };
    } else {
      knownFile = {found: false};
    }
  }

  return {
    hash,
    possibleTypes,
    length: len,
    entropy: calculateShannonEntropy(hash),
    knownFile,
    pivotLinks: [
      {label: 'VirusTotal', url: `https://www.virustotal.com/gui/file/${encodeURIComponent(hash)}`},
      {label: 'MalwareBazaar', url: `https://bazaar.abuse.ch/browse.php?search=${encodeURIComponent(hash)}`},
      {label: 'Hybrid Analysis', url: `https://www.hybrid-analysis.com/search?query=${encodeURIComponent(hash)}`},
      {label: 'AlienVault OTX', url: `https://otx.alienvault.com/indicator/file/${encodeURIComponent(hash)}`},
    ],
  };
}

async function lookupMacIntel(
  rawMac: string,
  correlatedIps: string[] = []
): Promise<{
  macIntel: MacAddressIntel;
  mentions: WebMentionItem[];
}> {
  const norm = normalizeMacAddress(rawMac);
  if (!norm) {
    throw new Error('Please enter a valid MAC or Wi-Fi BSSID address (for example, AA:BB:CC:DD:EE:FF or 00-14-22-01-23-45).');
  }

  const {macColon, macHyphen, macPlain, ouiPrefix, firstByte} = norm;
  const pairs = macColon.split(':');
  const macDot = `${pairs[0]}${pairs[1]}.${pairs[2]}${pairs[3]}.${pairs[4]}${pairs[5]}`.toLowerCase();
  const euiFirstByte = (firstByte ^ 0x02).toString(16).padStart(2, '0');
  const ipv6Eui64Suffix = `${euiFirstByte}${pairs[1]}:${pairs[2]}ff:fe${pairs[3]}:${pairs[4]}${pairs[5]}`.toLowerCase();

  const isLocallyAdministered = (firstByte & 0x02) !== 0;
  const isMulticast = (firstByte & 0x01) !== 0;

  interface MacLookupAppResp {
    found?: boolean;
    macPrefix?: string;
    company?: string;
    address?: string;
    country?: string;
    blockType?: string;
    blockStart?: string;
    blockEnd?: string;
    updated?: string;
    isRand?: boolean;
  }

  interface MylnikovWifiResp {
    result?: number;
    data?: {
      lat?: number;
      lon?: number;
      range?: number;
      time?: number;
    };
  }

  interface GitHubIssuesResp {
    items?: Array<{
      title?: string;
      html_url?: string;
      body?: string;
    }>;
  }

  interface ShodanSearchResp {
    matches?: Array<{
      ip_str?: string;
      org?: string;
      isp?: string;
      location?: {
        city?: string;
        region_code?: string;
        country_name?: string;
        latitude?: number;
        longitude?: number;
      };
    }>;
  }

  const wigleName = process.env.WIGLE_API_NAME?.trim();
  const wigleToken = process.env.WIGLE_API_TOKEN?.trim();
  const shodanApiKey = process.env.SHODAN_API_KEY?.trim();

  const [
    macLookupSettled,
    macVendorsTextSettled,
    mylnikovSettled,
    mylnikovV12Settled,
    wigleSettled,
    shodanSettled,
    githubIssuesSettled,
    mentionsColonSettled,
    mentionsHyphenSettled,
    mentionsEuiSettled,
    geminiSettled,
  ] = await Promise.allSettled([
    fetchJsonWithTimeout<MacLookupAppResp>(
      `https://api.maclookup.app/v2/macs/${encodeURIComponent(macColon)}`
    ),
    (async () => {
      try {
        const r = await fetch(`https://api.macvendors.com/${encodeURIComponent(macColon)}`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(4500),
        });
        if (!r.ok) return null;
        const txt = (await r.text()).trim();
        return txt && !txt.toLowerCase().includes('errors') ? txt : null;
      } catch {
        return null;
      }
    })(),
    fetchJsonWithTimeout<MylnikovWifiResp>(
      `https://api.mylnikov.org/geolocation/wifi?v=1.1&data=open&bssid=${encodeURIComponent(macColon)}`
    ),
    fetchJsonWithTimeout<MylnikovWifiResp>(
      `https://api.mylnikov.org/geolocation/wifi?v=1.2&data=open&bssid=${encodeURIComponent(macColon)}`
    ),
    wigleName && wigleToken
      ? fetchJsonWithTimeout<{
          success?: boolean;
          results?: Array<{
            trilat?: number;
            trilong?: number;
            ssid?: string;
            lastupdt?: string;
            city?: string;
            region?: string;
            country?: string;
            road?: string;
            housenumber?: string;
          }>;
        }>(`https://api.wigle.net/api/v2/network/detail?netid=${encodeURIComponent(macColon)}`, {
          Authorization: `Basic ${Buffer.from(`${wigleName}:${wigleToken}`).toString('base64')}`,
        })
      : Promise.resolve(null),
    shodanApiKey
      ? fetchJsonWithTimeout<ShodanSearchResp>(
          `https://api.shodan.io/shodan/host/search?key=${encodeURIComponent(shodanApiKey)}&query=${encodeURIComponent(`"${macColon}" OR "${macHyphen}"`)}`
        )
      : Promise.resolve(null),
    fetchJsonWithTimeout<GitHubIssuesResp>(
      `https://api.github.com/search/issues?q=${encodeURIComponent(`"${macColon}" OR "${macHyphen}" OR "${macDot}" OR "${ipv6Eui64Suffix}"`)}&per_page=8`
    ),
    searchOpenWebMentions(`"${macColon}"`),
    searchOpenWebMentions(`"${macHyphen}"`),
    searchOpenWebMentions(`"${ipv6Eui64Suffix}"`),
    runGeminiSearchGrounding(
      `Search public web indexes, Shodan/Censys logs, network dumps, GitHub issues, or wireless registries for MAC address "${macColon}", "${macHyphen}", "${macDot}", or IPv6 EUI-64 suffix "${ipv6Eui64Suffix}". Note any publicly indexed IP addresses or locations tied to this identifier. Only report real, publicly indexed results.`
    ),
  ]);

  const macLookup = macLookupSettled.status === 'fulfilled' ? macLookupSettled.value : null;
  const fallbackVendor = macVendorsTextSettled.status === 'fulfilled' ? macVendorsTextSettled.value : null;
  const vendor = macLookup?.company?.trim() || fallbackVendor || undefined;
  const isRand = Boolean(macLookup?.isRand) || isLocallyAdministered;

  const bssidLocations: MacLocationMatch[] = [];

  if (wigleSettled.status === 'fulfilled' && wigleSettled.value?.success && Array.isArray(wigleSettled.value.results)) {
    for (const row of wigleSettled.value.results.slice(0, 5)) {
      if (typeof row.trilat === 'number' && typeof row.trilong === 'number') {
        const addr = [row.housenumber, row.road, row.city, row.region, row.country]
          .filter(Boolean)
          .join(', ');
        bssidLocations.push({
          source: 'WiGLE Public Wireless Registry',
          latitude: row.trilat,
          longitude: row.trilong,
          lastSeen: row.lastupdt,
          ssid: row.ssid,
          address: addr || undefined,
          city: row.city,
          country: row.country,
        });
      }
    }
  }

  const mylnikovCandidate =
    mylnikovSettled.status === 'fulfilled' &&
    mylnikovSettled.value?.result === 200 &&
    mylnikovSettled.value.data &&
    typeof mylnikovSettled.value.data.lat === 'number' &&
    typeof mylnikovSettled.value.data.lon === 'number'
      ? mylnikovSettled.value.data
      : mylnikovV12Settled.status === 'fulfilled' &&
          mylnikovV12Settled.value?.result === 200 &&
          mylnikovV12Settled.value.data &&
          typeof mylnikovV12Settled.value.data.lat === 'number' &&
          typeof mylnikovV12Settled.value.data.lon === 'number'
        ? mylnikovV12Settled.value.data
        : null;

  if (mylnikovCandidate && typeof mylnikovCandidate.lat === 'number' && typeof mylnikovCandidate.lon === 'number') {
    const {lat, lon, range, time} = mylnikovCandidate;
    let revAddress: string | undefined;
    let revCity: string | undefined;
    let revCountry: string | undefined;

    const revGeo = await fetchJsonWithTimeout<{
      display_name?: string;
      address?: {
        city?: string;
        town?: string;
        village?: string;
        state?: string;
        country?: string;
      };
    }>(
      `https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat=${encodeURIComponent(String(lat))}&lon=${encodeURIComponent(String(lon))}`
    );
    if (revGeo) {
      revAddress = revGeo.display_name;
      revCity = revGeo.address?.city ?? revGeo.address?.town ?? revGeo.address?.village ?? revGeo.address?.state;
      revCountry = revGeo.address?.country;
    }

    bssidLocations.push({
      source: 'Mylnikov Open Wi-Fi Geo',
      latitude: lat,
      longitude: lon,
      rangeMeters: typeof range === 'number' ? Math.round(range) : undefined,
      lastSeen: typeof time === 'number' && time > 0 ? new Date(time * 1000).toISOString() : undefined,
      address: revAddress,
      city: revCity,
      country: revCountry,
    });
  }

  // Hunt public IPv4 / IPv6 addresses co-occurring with this MAC across public sources
  const linkedIpMap = new Map<string, LinkedPublicIpMatch>();
  const addDiscoveredPublicIp = (
    candidateIp: string,
    source: string,
    evidenceUrl?: string,
    contextSnippet?: string,
    extra?: Partial<LinkedPublicIpMatch>
  ) => {
    const clean = candidateIp.trim();
    if (net.isIP(clean) === 0 || isPrivateOrReservedIp(clean)) return;
    if (!linkedIpMap.has(clean)) {
      linkedIpMap.set(clean, {
        ip: clean,
        source,
        ...(evidenceUrl ? {evidenceUrl} : {}),
        ...(contextSnippet ? {contextSnippet: contextSnippet.slice(0, 180)} : {}),
        ...extra,
      });
    }
  };

  const extractPublicIpsFromText = (text: string): string[] => {
    const found: string[] = [];
    const ipv4s = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
    for (const ip of ipv4s) {
      if (net.isIPv4(ip) && !isPrivateOrReservedIp(ip)) found.push(ip);
    }
    const ipv6s = text.match(/\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/g) ?? [];
    for (const ip of ipv6s) {
      if (net.isIPv6(ip) && !isPrivateOrReservedIp(ip)) found.push(ip);
    }
    return found;
  };

  if (shodanSettled.status === 'fulfilled' && Array.isArray(shodanSettled.value?.matches)) {
    for (const m of shodanSettled.value.matches.slice(0, 6)) {
      if (m.ip_str) {
        addDiscoveredPublicIp(
          m.ip_str,
          'Shodan Host Search',
          `https://www.shodan.io/host/${encodeURIComponent(m.ip_str)}`,
          `Shodan banner matched MAC ${macColon}`,
          {
            city: m.location?.city,
            region: m.location?.region_code,
            country: m.location?.country_name,
            org: m.org ?? m.isp,
            latitude: m.location?.latitude,
            longitude: m.location?.longitude,
          }
        );
      }
    }
  }

  const mentions: WebMentionItem[] = [];
  const seenMentionUrls = new Set<string>();

  if (githubIssuesSettled.status === 'fulfilled' && Array.isArray(githubIssuesSettled.value?.items)) {
    for (const item of githubIssuesSettled.value.items) {
      if (!item.html_url || !item.title) continue;
      if (!seenMentionUrls.has(item.html_url)) {
        seenMentionUrls.add(item.html_url);
        mentions.push({
          source: 'GitHub Issues / Logs',
          category: 'Developer',
          title: item.title,
          snippet: item.body?.replace(/\s+/g, ' ').slice(0, 200),
          url: item.html_url,
        });
      }
      const bodyText = `${item.title}\n${item.body ?? ''}`;
      for (const ip of extractPublicIpsFromText(bodyText)) {
        addDiscoveredPublicIp(ip, 'GitHub Public Log / Issue', item.html_url, item.title);
      }
    }
  }

  for (const sessionIp of correlatedIps) {
    addDiscoveredPublicIp(
      sessionIp,
      'Uploaded Session Log',
      undefined,
      `Co-occurred with MAC ${macColon} in uploaded evidence/logs`
    );
  }

  for (const settledMentions of [mentionsColonSettled, mentionsHyphenSettled, mentionsEuiSettled]) {
    if (settledMentions.status === 'fulfilled') {
      for (const m of settledMentions.value) {
        if (!seenMentionUrls.has(m.url)) {
          seenMentionUrls.add(m.url);
          mentions.push(m);
        }
        for (const ip of extractPublicIpsFromText(`${m.title} ${m.snippet ?? ''}`)) {
          addDiscoveredPublicIp(ip, m.source, m.url, m.title);
        }
      }
    }
  }

  if (geminiSettled.status === 'fulfilled') {
    if (geminiSettled.value.summary) {
      for (const ip of extractPublicIpsFromText(geminiSettled.value.summary)) {
        addDiscoveredPublicIp(
          ip,
          'Google Search Grounding',
          geminiSettled.value.matches[0]?.url,
          geminiSettled.value.summary
        );
      }
    }
    for (const gm of geminiSettled.value.matches) {
      if (!seenMentionUrls.has(gm.url)) {
        seenMentionUrls.add(gm.url);
        mentions.push({
          source: gm.source,
          category: 'Discussion',
          title: gm.title,
          snippet: gm.snippet,
          url: gm.url,
        });
      }
      for (const ip of extractPublicIpsFromText(`${gm.title} ${gm.snippet ?? ''}`)) {
        addDiscoveredPublicIp(ip, `Web Search (${gm.source})`, gm.url, gm.title);
      }
    }
  }

  // SSRF-safe scan of top 3 public mention URLs for public IPs co-occurring near the MAC
  if (linkedIpMap.size === 0 && mentions.length > 0) {
    const candidateUrls = mentions.slice(0, 3).map((m) => m.url);
    await Promise.allSettled(
      candidateUrls.map(async (rawUrl) => {
        try {
          const parsed = new URL(rawUrl);
          if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return;
          if (!(await ensurePublicHostname(parsed.hostname))) return;
          const res = await fetch(parsed.toString(), {
            headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0 (Passive Security Research)'},
            signal: AbortSignal.timeout(4000),
          });
          if (!res.ok) return;
          const ct = res.headers.get('content-type') ?? '';
          if (!ct.includes('text') && !ct.includes('json') && !ct.includes('xml')) return;
          const body = (await res.text()).slice(0, 36000);
          const lowerBody = body.toLowerCase();
          const macHits = [macColon.toLowerCase(), macHyphen.toLowerCase(), macDot, ipv6Eui64Suffix];
          for (const needle of macHits) {
            const idx = lowerBody.indexOf(needle);
            if (idx >= 0) {
              const windowText = body.slice(Math.max(0, idx - 300), Math.min(body.length, idx + 350));
              for (const ip of extractPublicIpsFromText(windowText)) {
                addDiscoveredPublicIp(ip, `Public Page (${parsed.hostname})`, rawUrl, windowText.replace(/\s+/g, ' ').trim());
              }
            }
          }
        } catch {
          // ignore fetch timeout / non-text response
        }
      })
    );
  }

  // Enrich discovered linked public IPs with live GeoIP location + ISP metadata
  const linkedPublicIps = Array.from(linkedIpMap.values()).slice(0, 5);
  await Promise.allSettled(
    linkedPublicIps.map(async (entry) => {
      if (entry.city && entry.latitude !== undefined) return;
      const g = await lookupGeoIp(entry.ip);
      if (g) {
        entry.city = entry.city ?? g.city;
        entry.region = entry.region ?? g.region;
        entry.country = entry.country ?? g.country;
        entry.org = entry.org ?? g.org ?? g.isp;
        entry.latitude = entry.latitude ?? g.latitude;
        entry.longitude = entry.longitude ?? g.longitude;
      }
    })
  );

  const geolocationFound = bssidLocations.length > 0;
  let geolocationNote = '';
  if (geolocationFound) {
    geolocationNote =
      'Public crowdsourced Wi-Fi BSSID coordinates located in open geolocation databases. Accuracy reflects observed wireless radio range.';
  } else if (isRand) {
    geolocationNote =
      'Locally Administered / Randomized MAC (LAA bit set). Modern smartphones and laptops rotate private MAC addresses, so no permanent hardware vendor or fixed public BSSID location exists.';
  } else {
    geolocationNote =
      'No public Wi-Fi Access Point coordinates found in open unauthenticated BSSID databases for this MAC. Note: Client devices (phones/laptops) only broadcast MAC addresses locally on LAN/Wi-Fi; legal public geolocation only maps fixed routers/access points logged in public wardriving registries like WiGLE.';
  }

  let ipHuntNote = '';
  if (linkedPublicIps.length > 0) {
    ipHuntNote = `Correlated ${linkedPublicIps.length} public IP address${linkedPublicIps.length === 1 ? '' : 'es'} associated with this MAC / EUI-64 identifier across public logs & telemetry, and chained live GeoIP, RDAP, and Shodan port intelligence.`;
  } else if (isRand) {
    ipHuntNote =
      'No public IP found linked to this MAC — and the Locally Administered (LAA) randomization bit is set, meaning the device generates temporary local MAC addresses rather than exposing a static public IP.';
  } else {
    ipHuntNote = `No public IP address was found paired with this MAC in open Shodan, GitHub, or web indexes (devices behind NAT/routers do not broadcast MAC addresses beyond the local network). Derived IPv6 EUI-64 interface suffix ::${ipv6Eui64Suffix} is shown below, or upload router/DHCP/ARP logs to correlate local leases.`;
  }

  let vendorGeo: MacAddressIntel['vendorGeo'];
  const vendorPlaceQuery = macLookup?.address?.trim() || macLookup?.country?.trim();
  if (vendorPlaceQuery && bssidLocations.length === 0) {
    const geoSearch = await fetchJsonWithTimeout<
      Array<{lat?: string; lon?: string; display_name?: string}>
    >(
      `https://nominatim.openstreetmap.org/search?format=jsonv2&limit=1&q=${encodeURIComponent(vendorPlaceQuery)}`
    );
    const hit = Array.isArray(geoSearch) ? geoSearch[0] : undefined;
    const lat = hit?.lat ? Number(hit.lat) : Number.NaN;
    const lng = hit?.lon ? Number(hit.lon) : Number.NaN;
    if (Number.isFinite(lat) && Number.isFinite(lng)) {
      vendorGeo = {
        latitude: lat,
        longitude: lng,
        label: hit?.display_name || vendorPlaceQuery,
      };
    }
  }

  const macIntel: MacAddressIntel = {
    macNormalized: macColon,
    ouiPrefix,
    ipv6Eui64Suffix,
    isLocallyAdministered: isRand,
    isMulticast,
    assignmentType: isRand
      ? 'Locally Administered / Randomized (LAA)'
      : 'Universal / Factory Burned-In (UAA)',
    vendor,
    vendorAddress: macLookup?.address?.trim() || undefined,
    vendorCountry: macLookup?.country?.trim() || undefined,
    ...(vendorGeo ? {vendorGeo} : {}),
    blockType: macLookup?.blockType?.trim() || undefined,
    blockRange:
      macLookup?.blockStart && macLookup?.blockEnd
        ? `${macLookup.blockStart} – ${macLookup.blockEnd}`
        : undefined,
    updatedAt: macLookup?.updated?.trim() || undefined,
    geolocationFound,
    geolocationNote,
    ipHuntNote,
    linkedPublicIps,
    bssidLocations,
    legalLookupLinks: [
      {
        label: 'WiGLE Wireless Map',
        category: 'BSSID Geolocation',
        url: `https://wigle.net/search?netid=${encodeURIComponent(macColon)}`,
      },
      {
        label: 'Mylnikov Open Geo',
        category: 'BSSID Geolocation',
        url: `https://www.mylnikov.org/geo/view?bssid=${encodeURIComponent(macColon)}`,
      },
      {
        label: 'Shodan MAC Search',
        category: 'Public Device Index',
        url: `https://www.shodan.io/search?query=${encodeURIComponent(`"${macColon}"`)}`,
      },
      {
        label: 'MACLookup OUI Registry',
        category: 'Hardware Vendor',
        url: `https://maclookup.app/macaddress/${encodeURIComponent(macPlain)}`,
      },
      {
        label: 'Public Web Mentions',
        category: 'Open Web Search',
        url: `https://www.google.com/search?q=${encodeURIComponent(`"${macColon}" OR "${macHyphen}" OR "${ipv6Eui64Suffix}"`)}`,
      },
    ],
  };

  return {macIntel, mentions};
}

function buildEntities(result: Omit<InvestigationResult, 'entities'>): InvestigationEntity[] {
  const entities: InvestigationEntity[] = [];
  const seenIds = new Set<string>();

  const add = (entity: InvestigationEntity) => {
    if (!seenIds.has(entity.id)) {
      seenIds.add(entity.id);
      entities.push(entity);
    }
  };

  add({
    id: `target:${result.target}`,
    label: result.target,
    type: 'target',
    relation: 'Primary Target',
    pivotable: false,
    metadata: result.detectedType.toUpperCase(),
  });

  if (result.dns) {
    for (const rec of result.dns.records) {
      if (rec.type === 'A' || rec.type === 'AAAA') {
        add({
          id: `ip:${rec.data}`,
          label: rec.data,
          type: 'ip',
          relation: `${rec.type} Record`,
          pivotable: true,
          pivotType: 'ip',
          metadata: `TTL ${rec.ttl}s`,
        });
      } else if (rec.type === 'MX') {
        const host = rec.data.replace(/^\d+\s+/, '').replace(/\.$/, '');
        add({
          id: `mx:${host}`,
          label: host,
          type: 'mx',
          relation: 'Mail Exchanger',
          pivotable: true,
          pivotType: 'domain',
        });
      } else if (rec.type === 'NS') {
        const ns = rec.data.replace(/\.$/, '');
        add({
          id: `ns:${ns}`,
          label: ns,
          type: 'ns',
          relation: 'Authoritative NS',
          pivotable: true,
          pivotType: 'domain',
        });
      }
    }
  }

  if (result.rdap?.registrar) {
    add({
      id: `registrar:${result.rdap.registrar}`,
      label: result.rdap.registrar,
      type: 'registrar',
      relation: 'Registrar',
      pivotable: false,
    });
  }

  if (result.geoIp?.asn) {
    add({
      id: `asn:${result.geoIp.asn}`,
      label: `${result.geoIp.asn}${result.geoIp.org ? ` · ${result.geoIp.org}` : ''}`,
      type: 'asn',
      relation: 'Autonomous System',
      pivotable: false,
      metadata: [result.geoIp.city, result.geoIp.country].filter(Boolean).join(', '),
    });
  }

  if (result.geoIp?.reverseDns) {
    add({
      id: `ptr:${result.geoIp.reverseDns}`,
      label: result.geoIp.reverseDns,
      type: 'domain',
      relation: 'Reverse DNS (PTR)',
      pivotable: true,
      pivotType: 'domain',
    });
  }

  if (result.subdomains) {
    for (const sub of result.subdomains.slice(0, 12)) {
      if (sub.hostname !== result.target.toLowerCase()) {
        add({
          id: `sub:${sub.hostname}`,
          label: sub.hostname,
          type: 'subdomain',
          relation: 'CT Subdomain',
          pivotable: true,
          pivotType: 'domain',
          metadata: sub.issuer,
        });
      }
    }
  }

  if (result.httpSurface) {
    for (const tech of result.httpSurface.technologies.slice(0, 6)) {
      add({
        id: `tech:${tech}`,
        label: tech,
        type: 'tech',
        relation: 'Detected Stack',
        pivotable: false,
      });
    }
  }

  if (result.usernameChecks) {
    for (const check of result.usernameChecks) {
      if (check.status === 'found') {
        add({
          id: `social:${check.platform}`,
          label: `${check.platform} (${result.target})`,
          type: 'social',
          relation: `${check.category} Account`,
          pivotable: false,
          metadata: check.summary,
        });
      }
    }
  }

  if (result.discoveredSites) {
    for (const site of result.discoveredSites) {
      add({
        id: `site:${site.domain}`,
        label: site.domain,
        type: 'domain',
        relation: 'Matching Website',
        pivotable: true,
        pivotType: 'domain',
        metadata: `IP ${site.ip}`,
      });
    }
  }

  if (result.emailIntel) {
    add({
      id: `domain:${result.emailIntel.domain}`,
      label: result.emailIntel.domain,
      type: 'domain',
      relation: 'Email Domain',
      pivotable: true,
      pivotType: 'domain',
    });
    add({
      id: `handle:${result.emailIntel.localPart}`,
      label: result.emailIntel.localPart,
      type: 'social',
      relation: 'Handle Candidate',
      pivotable: true,
      pivotType: 'username',
    });
    for (const mx of result.emailIntel.mxHosts.slice(0, 3)) {
      add({
        id: `mx:${mx}`,
        label: mx,
        type: 'mx',
        relation: 'Mail Server',
        pivotable: true,
        pivotType: 'domain',
      });
    }
    for (const mxIp of result.emailIntel.mxIps ?? []) {
      add({
        id: `ip:${mxIp.ip}`,
        label: mxIp.ip,
        type: 'ip',
        relation: 'Mail Server IP',
        pivotable: true,
        pivotType: 'ip',
        metadata: [mxIp.mxHost, mxIp.city, mxIp.country].filter(Boolean).join(' · '),
      });
    }
  }

  if (result.transactionIntel) {
    const tx = result.transactionIntel;
    add({
      id: `tx:${tx.transactionCode}`,
      label: `${tx.provider}: ${tx.transactionCode}`,
      type: 'financial',
      relation: 'Transaction Reference',
      pivotable: false,
      metadata: [tx.amount ? `Amount: ${tx.amount}` : '', tx.provider].filter(Boolean).join(' · '),
    });
    if (tx.senderName) {
      add({
        id: `sender:${tx.senderName}`,
        label: tx.senderName,
        type: 'social',
        relation: 'Transaction Sender',
        pivotable: true,
        pivotType: 'username',
      });
    }
    if (tx.recipientName) {
      add({
        id: `recipient:${tx.recipientName}`,
        label: tx.recipientName,
        type: 'social',
        relation: 'Transaction Recipient',
        pivotable: true,
        pivotType: 'username',
      });
    }
    if (tx.senderPhone) {
      add({
        id: `phone:${tx.senderPhone}`,
        label: tx.senderPhone,
        type: 'phone',
        relation: 'Associated Phone',
        pivotable: true,
        pivotType: 'phone',
      });
    }
  }

  if (result.macIntel) {
    const mac = result.macIntel;
    if (mac.vendor) {
      add({
        id: `vendor:${mac.vendor}`,
        label: mac.vendor,
        type: 'registrar',
        relation: 'Hardware Manufacturer (IEEE OUI)',
        pivotable: false,
        metadata: [mac.ouiPrefix, mac.vendorCountry].filter(Boolean).join(' · '),
      });
    }
    for (const loc of mac.bssidLocations) {
      const label = [loc.city, loc.country].filter(Boolean).join(', ') || `${loc.latitude.toFixed(4)}, ${loc.longitude.toFixed(4)}`;
      add({
        id: `bssid-loc:${loc.latitude.toFixed(4)},${loc.longitude.toFixed(4)}`,
        label,
        type: 'mac',
        relation: `Public BSSID Location (${loc.source})`,
        pivotable: false,
        metadata: loc.rangeMeters ? `Accuracy ±${loc.rangeMeters}m` : undefined,
      });
    }
    for (const ipMatch of mac.linkedPublicIps) {
      add({
        id: `ip:${ipMatch.ip}`,
        label: ipMatch.ip,
        type: 'ip',
        relation: `MAC-Linked Public IP (${ipMatch.source})`,
        pivotable: true,
        pivotType: 'ip',
        metadata: [ipMatch.city, ipMatch.country, ipMatch.org].filter(Boolean).join(' · ') || undefined,
      });
    }
  }

  for (const loc of result.profileLocations ?? []) {
    add({
      id: `profile-loc:${loc.locationText.toLowerCase()}`,
      label: loc.locationText,
      type: 'social',
      relation: `Public Location (${loc.source})`,
      pivotable: false,
      metadata:
        typeof loc.latitude === 'number' && typeof loc.longitude === 'number'
          ? `${loc.latitude.toFixed(4)}, ${loc.longitude.toFixed(4)}`
          : loc.snippet,
    });
  }

  return entities;
}

function computeThreatAssessment(partial: Omit<InvestigationResult, 'entities' | 'threatAssessment' | 'multiHopGraph'>): ThreatAssessment {
  let riskScore = 15;
  const indicators: string[] = [];
  let botProbability = 10;

  if (partial.detectedType === 'ip' && partial.ipOsint) {
    if (partial.ipOsint.networkClassification === 'Tor / Anonymizer') {
      riskScore += 55;
      indicators.push('Tor / Anonymizer exit node infrastructure detected');
      botProbability += 65;
    } else if (partial.ipOsint.networkClassification === 'Cloud / Datacenter') {
      riskScore += 25;
      indicators.push('Hosting / Datacenter IP netblock (potential VPS or proxy)');
      botProbability += 30;
    }
    if (partial.ipOsint.vulns.length > 0) {
      riskScore += Math.min(30, partial.ipOsint.vulns.length * 5);
      indicators.push(`${partial.ipOsint.vulns.length} known CVE vulnerability flags associated with target IP ports`);
    }
    if (partial.ipOsint.openPorts.includes(31337) || partial.ipOsint.openPorts.includes(4444)) {
      riskScore += 35;
      indicators.push('Suspicious or high-risk administrative listener ports open');
      botProbability += 30;
    }
  }

  if (partial.emailIntel) {
    if (partial.emailIntel.isDisposableCandidate) {
      riskScore += 45;
      indicators.push('Disposable / temporary email provider detected');
      botProbability += 50;
    }
    if (!partial.emailIntel.hasMx || partial.emailIntel.mxHosts.length === 0) {
      riskScore += 30;
      indicators.push('Invalid or missing MX mail server configuration');
    }
  }

  if (partial.usernameChecks) {
    const found = partial.usernameChecks.filter((p) => p.status === 'found');
    if (found.length === 0) {
      riskScore += 10;
      indicators.push('No public digital footprint or social accounts detected');
      botProbability += 20;
    } else if (found.length > 8) {
      indicators.push(`Extensive multi-platform footprint (${found.length} verified accounts)`);
    }
  }

  if (partial.hashIntel?.knownFile?.found) {
    riskScore += 40;
    indicators.push(`Cryptographic digest matches known file: ${partial.hashIntel.knownFile.fileName ?? 'Suspicious binary'}`);
  }

  if (partial.transactionIntel) {
    const tx = partial.transactionIntel;
    if (tx.amount) {
      indicators.push(`Verified ${tx.provider} monetary transaction parameter (${tx.amount})`);
    }
    if (!tx.senderName && !tx.recipientName) {
      riskScore += 20;
      indicators.push('Unverified counterparty names in financial message');
      botProbability += 20;
    }
    if (tx.provider === 'Crypto') {
      riskScore += 25;
      indicators.push('Pseudonymous blockchain transaction hash or address');
    }
  }

  if (partial.macIntel) {
    if (partial.macIntel.isLocallyAdministered) {
      riskScore += 10;
      indicators.push('Locally Administered / Randomized client MAC address (privacy rotation active)');
    }
    if (partial.macIntel.bssidLocations.length > 0) {
      indicators.push(`Fixed BSSID location indexed in ${partial.macIntel.bssidLocations.length} public Wi-Fi database(s)`);
    }
  }

  if (partial.threatIntel && partial.threatIntel.matches.length > 0) {
    const ti = partial.threatIntel;
    if (ti.activeMalwareMatches > 0) {
      const hasCritical = ti.matches.some((m) => m.severity === 'critical');
      riskScore += hasCritical ? 55 : 40;
      botProbability += 35;
    }
    if (ti.cisaKevMatches > 0) {
      riskScore += Math.min(30, ti.cisaKevMatches * 15);
      indicators.push(`CISA KEV actively exploited vulnerability match (${ti.cisaKevMatches} CVE)`);
    }
    for (const m of ti.matches.slice(0, 4)) {
      indicators.push(
        `Live Threat Feed Hit (${m.feedSource}): ${m.ioc} flagged for ${m.malwareFamily || m.threatType}`
      );
    }
  }

  const finalScore = Math.max(0, Math.min(100, riskScore));
  const threatLevel: ThreatAssessment['threatLevel'] =
    finalScore >= 75
      ? 'Critical'
      : finalScore >= 50
        ? 'High'
        : finalScore >= 30
          ? 'Medium'
          : finalScore >= 15
            ? 'Low'
            : 'Clean';

  if (indicators.length === 0) {
    indicators.push('No high-risk malicious telemetry or anomalous infrastructure indicators identified.');
  }

  const autonomousActionRecommended =
    finalScore >= 75
      ? 'Automatic Block & Threat Takedown Dispatch'
      : finalScore >= 50
        ? 'Enhanced MFA Challenge & Security Review'
        : finalScore >= 30
          ? 'Passive Telemetry Logging & Monitoring'
          : 'Standard Operating Procedure';

  return {
    riskScore: finalScore,
    threatLevel,
    indicators,
    botProbability: Math.min(99, Math.max(5, botProbability)),
    scamInfrastructureMatch: finalScore >= 60,
    autonomousActionRecommended,
  };
}

function buildMultiHopGraph(partial: Omit<InvestigationResult, 'entities' | 'threatAssessment' | 'multiHopGraph'>): {
  nodes: MultiHopNode[];
  links: Array<{source: string; target: string; relation: string}>;
} {
  const nodesMap = new Map<string, MultiHopNode>();
  const links: Array<{source: string; target: string; relation: string}> = [];

  const addNode = (node: MultiHopNode) => {
    if (!nodesMap.has(node.id)) {
      nodesMap.set(node.id, node);
    }
  };

  const addLink = (source: string, target: string, relation: string) => {
    if (nodesMap.has(source) && nodesMap.has(target)) {
      if (!links.some((l) => l.source === source && l.target === target)) {
        links.push({source, target, relation});
      }
    }
  };

  const rootId = `target:${partial.target}`;
  addNode({
    id: rootId,
    label: partial.target,
    type: partial.detectedType,
    hopDepth: 0,
    relation: 'Primary Target',
    confidence: 100,
  });

  if (partial.geoIp) {
    const ipId = `ip:${partial.geoIp.ip}`;
    addNode({
      id: ipId,
      label: partial.geoIp.ip,
      type: 'ip',
      hopDepth: 1,
      relation: 'Resolved IP',
      confidence: 95,
    });
    addLink(rootId, ipId, 'Resolves To IP');

    if (partial.geoIp.asn) {
      const asnId = `asn:${partial.geoIp.asn}`;
      addNode({
        id: asnId,
        label: `${partial.geoIp.asn}${partial.geoIp.org ? ` · ${partial.geoIp.org}` : ''}`,
        type: 'asn',
        hopDepth: 2,
        relation: 'Autonomous System',
        confidence: 90,
      });
      addLink(ipId, asnId, 'Announced By ASN');
    }
  }

  if (partial.rdap?.registrar) {
    const regId = `reg:${partial.rdap.registrar}`;
    addNode({
      id: regId,
      label: partial.rdap.registrar,
      type: 'registrar',
      hopDepth: 2,
      relation: 'Domain Registrar',
      confidence: 90,
    });
    addLink(rootId, regId, 'Registered With');
  }

  if (partial.emailIntel) {
    const domId = `domain:${partial.emailIntel.domain}`;
    addNode({
      id: domId,
      label: partial.emailIntel.domain,
      type: 'domain',
      hopDepth: 1,
      relation: 'Mail Domain',
      confidence: 100,
    });
    addLink(rootId, domId, 'Belongs To Domain');

    for (const mx of partial.emailIntel.mxHosts.slice(0, 3)) {
      const mxId = `mx:${mx}`;
      addNode({
        id: mxId,
        label: mx,
        type: 'mx',
        hopDepth: 2,
        relation: 'MX Mail Server',
        confidence: 95,
      });
      addLink(domId, mxId, 'Mail Exchanger');
    }
  }

  for (const p of partial.usernameChecks ?? []) {
    if (p.status === 'found' && p.matchConfidence !== 'uncorrelated') {
      const pId = `social:${p.platform}`;
      addNode({
        id: pId,
        label: `${p.platform} Account`,
        type: 'social',
        hopDepth: 1,
        relation: `${p.category} Account`,
        confidence: p.matchConfidence === 'corroborated' ? 95 : 85,
      });
      addLink(rootId, pId, 'Verified Profile');
    }
  }

  for (const site of partial.discoveredSites ?? []) {
    const siteId = `domain:${site.domain}`;
    addNode({
      id: siteId,
      label: site.domain,
      type: 'domain',
      hopDepth: 2,
      relation: 'Matching Infrastructure',
      confidence: 90,
    });
    addLink(rootId, siteId, 'Co-Hosted / Connected Website');
  }

  if (partial.transactionIntel) {
    const tx = partial.transactionIntel;
    const txNodeId = `tx:${tx.transactionCode}`;
    addNode({
      id: txNodeId,
      label: `${tx.provider}: ${tx.transactionCode}`,
      type: 'financial',
      hopDepth: 1,
      relation: 'Financial Transaction',
      confidence: 95,
    });
    addLink(rootId, txNodeId, 'Generated Transaction');

    if (tx.senderName) {
      const senderId = `user:${tx.senderName.replace(/\s+/g, '_')}`;
      addNode({
        id: senderId,
        label: tx.senderName,
        type: 'username',
        hopDepth: 2,
        relation: 'Transaction Sender',
        confidence: 90,
      });
      addLink(txNodeId, senderId, 'Sent By');
    }

    if (tx.recipientName) {
      const recipientId = `user:${tx.recipientName.replace(/\s+/g, '_')}`;
      addNode({
        id: recipientId,
        label: tx.recipientName,
        type: 'username',
        hopDepth: 2,
        relation: 'Transaction Recipient',
        confidence: 90,
      });
      addLink(txNodeId, recipientId, 'Received By');
    }

    if (tx.senderPhone) {
      const phoneId = `phone:${tx.senderPhone}`;
      addNode({
        id: phoneId,
        label: tx.senderPhone,
        type: 'phone',
        hopDepth: 2,
        relation: 'Contact Phone',
        confidence: 95,
      });
      addLink(txNodeId, phoneId, 'Associated Phone Number');
    }
  }

  if (partial.macIntel) {
    const mac = partial.macIntel;
    if (mac.vendor) {
      const vId = `vendor:${mac.ouiPrefix}`;
      addNode({
        id: vId,
        label: mac.vendor,
        type: 'registrar',
        hopDepth: 1,
        relation: `IEEE OUI ${mac.ouiPrefix}`,
        confidence: 95,
      });
      addLink(rootId, vId, 'Manufactured By');
    }
    for (const loc of mac.bssidLocations) {
      const locId = `bssid:${loc.latitude.toFixed(4)},${loc.longitude.toFixed(4)}`;
      addNode({
        id: locId,
        label: [loc.city, loc.country].filter(Boolean).join(', ') || `${loc.latitude.toFixed(4)}, ${loc.longitude.toFixed(4)}`,
        type: 'mac',
        hopDepth: 1,
        relation: loc.source,
        confidence: 85,
      });
      addLink(rootId, locId, 'Public Wi-Fi BSSID Coordinates');
    }
    for (const ipMatch of mac.linkedPublicIps) {
      const ipId = `ip:${ipMatch.ip}`;
      addNode({
        id: ipId,
        label: ipMatch.ip,
        type: 'ip',
        hopDepth: 1,
        relation: ipMatch.source,
        confidence: 90,
      });
      addLink(rootId, ipId, 'Linked Public IP');
    }
  }

  for (const loc of partial.profileLocations ?? []) {
    const locId = `loc:${loc.locationText.toLowerCase()}`;
    addNode({
      id: locId,
      label: loc.locationText,
      type: 'social',
      hopDepth: 1,
      relation: `Public Location (${loc.source})`,
      confidence: loc.confidence === 'high' ? 92 : loc.confidence === 'medium' ? 75 : 55,
    });
    addLink(rootId, locId, `Disclosed on ${loc.source}`);
  }

  return {
    nodes: Array.from(nodesMap.values()),
    links,
  };
}

async function investigateTarget(
  rawTarget: string,
  explicitType?: TargetType,
  correlatedIps: string[] = [],
  hints?: SearchTargetHints
): Promise<InvestigationResult> {
  const started = Date.now();
  let target = rawTarget.trim();
  const warnings: string[] = [];

  // Integrated Face / Photo Search ingestion if provided in Advanced Filters
  let faceIntel: InvestigationResult['faceIntel'];
  let faceDerivedPortraits: SubjectPortrait[] = [];
  let faceDerivedProfiles: PlatformPresence[] = [];
  let workingHints: SearchTargetHints | undefined = hints ? {...hints} : undefined;

  if (workingHints?.facePhoto?.dataBase64) {
    try {
      const ingested = await ingestHintFacePhoto({
        facePhoto: workingHints.facePhoto,
        analyzeUploadedFileFn: analyzeUploadedFile,
      });
      faceIntel = ingested.faceIntel;
      faceDerivedPortraits = ingested.portraits;
      faceDerivedProfiles = ingested.discoveredMatches;
      if ((!target || target === 'Visual Subject') && ingested.derivedTarget) {
        target = ingested.derivedTarget;
      } else if ((!target || target === 'Visual Subject') && workingHints.targetName) {
        target = workingHints.targetName.trim();
      } else if (!target) {
        target = 'Visual Subject';
      }
      if (!workingHints.locationHint && ingested.derivedLocation) {
        workingHints.locationHint = ingested.derivedLocation;
      }
      if (!workingHints.targetName && ingested.derivedTarget && detectTargetType(ingested.derivedTarget) === 'username') {
        workingHints.targetName = ingested.derivedTarget;
      }
    } catch (err) {
      warnings.push(
        err instanceof Error ? `Face photo filter note: ${err.message}` : 'Face photo processing skipped.'
      );
      if (!target) {
        target = workingHints.targetName?.trim() || 'Visual Subject';
      }
    }
  }

  if (!target && workingHints?.targetName?.trim()) {
    target = workingHints.targetName.trim();
  }
  if (!target && workingHints?.ipAddress?.trim()) {
    target = workingHints.ipAddress.trim();
  }

  const detectedType = explicitType ?? detectTargetType(target);

  if (detectedType === 'domain') {
    target = target.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].toLowerCase();
  } else if (detectedType === 'url' && !/^https?:\/\//i.test(target)) {
    target = `https://${target}`;
  } else if (detectedType === 'username') {
    target = target.replace(/^@+/, '').trim();
  }

  let dnsResult: InvestigationResult['dns'];
  let rdap: RdapSummary | undefined;
  let subdomains: SubdomainRecord[] | undefined;
  let geoIp: GeoIpSummary | undefined;
  let ipOsint: IpOsintIntel | undefined;
  let httpSurface: HttpSurfaceSummary | undefined;
  let wayback: WaybackSummary | undefined;
  let usernameChecks: PlatformPresence[] | undefined;
  let discoveredSites: DiscoveredSiteMatch[] | undefined;
  let webMentions: WebMentionItem[] | undefined;
  let emailIntel: EmailIntelSummary | undefined;
  let hashIntel: HashIntelSummary | undefined;
  let transactionIntel: TransactionIntel | undefined;
  let macIntel: MacAddressIntel | undefined;

  let profileLocations: UsernameLocationClue[] | undefined;
  let entityDisambiguation: InvestigationResult['entityDisambiguation'];

  if (detectedType === 'domain' || detectedType === 'url') {
    let domain = target.toLowerCase();
    let probeUrl = `https://${domain}`;
    if (detectedType === 'url') {
      const parsed = new URL(target);
      domain = parsed.hostname.toLowerCase();
      probeUrl = parsed.toString();
    }
    if (!DOMAIN_REGEX.test(domain) || isBlockedHostname(domain)) {
      throw new Error('Please enter a valid public website name (for example, cloudflare.com).');
    }

    const brandSlug = domain.split('.')[0];
    const domainSocialAnchors: ExtractedSocialAnchor[] = [];
    const [dnsSettled, rdapSettled, subSettled, httpSettled, waybackSettled, mentionsSettled, userSettled] =
      await Promise.allSettled([
        lookupDomainDns(domain),
        lookupRdapDomain(domain),
        lookupSubdomains(domain),
        probeHttpSurface(probeUrl, domainSocialAnchors),
        lookupWayback(domain),
        searchOpenWebMentions(domain),
        USERNAME_REGEX.test(brandSlug) ? lookupUsernamePlatforms(brandSlug) : Promise.resolve([]),
      ]);

    if (dnsSettled.status === 'fulfilled') dnsResult = dnsSettled.value;
    else warnings.push('DNS resolution partially unavailable.');

    if (rdapSettled.status === 'fulfilled') rdap = rdapSettled.value;
    if (subSettled.status === 'fulfilled') subdomains = subSettled.value;
    if (httpSettled.status === 'fulfilled') httpSurface = httpSettled.value;
    if (waybackSettled.status === 'fulfilled') wayback = waybackSettled.value;
    if (mentionsSettled.status === 'fulfilled') webMentions = mentionsSettled.value;
    const baseChecks = userSettled.status === 'fulfilled' ? [...userSettled.value] : [];
    for (const anchor of domainSocialAnchors) {
      const existingIdx = baseChecks.findIndex((c) => c.platform.toLowerCase() === anchor.platform.toLowerCase());
      const anchorEntry: PlatformPresence = {
        platform: anchor.platform,
        category: anchor.category,
        status: 'found',
        url: anchor.url,
        handle: anchor.handle,
        displayName: httpSurface?.title || domain,
        bio: `Official social profile linked directly from ${domain}`,
        summary: `Verified official link on ${domain}${anchor.handle ? ` (${anchor.handle})` : ''}`,
        provider: 'Website HTML Cross-Link',
        metadata: anchor.handle ? {Handle: anchor.handle} : undefined,
      };
      if (existingIdx >= 0) {
        if (baseChecks[existingIdx].status !== 'found') {
          baseChecks[existingIdx] = anchorEntry;
        }
      } else {
        baseChecks.unshift(anchorEntry);
      }
    }
    if (baseChecks.length > 0) {
      usernameChecks = baseChecks;
    }

    const firstIp = dnsResult?.records.find((r) => r.type === 'A' || r.type === 'AAAA')?.data;
    if (firstIp && !isPrivateOrReservedIp(firstIp)) {
      geoIp = await lookupGeoIp(firstIp);
    }
  } else if (detectedType === 'ip') {
    if (net.isIP(target) === 0 || isPrivateOrReservedIp(target)) {
      throw new Error('Please enter a valid public IPv4 or IPv6 address (for example, 1.1.1.1).');
    }
    const [geoSettled, rdapSettled] = await Promise.allSettled([
      lookupGeoIp(target),
      lookupRdapIp(target),
    ]);
    if (geoSettled.status === 'fulfilled') geoIp = geoSettled.value;
    if (rdapSettled.status === 'fulfilled') rdap = rdapSettled.value;
  } else if (detectedType === 'email') {
    if (!EMAIL_REGEX.test(target)) {
      throw new Error('Please enter a valid email address (for example, name@example.com).');
    }
    const domain = target.split('@')[1].toLowerCase();
    if (isBlockedHostname(domain)) {
      throw new Error('Email domain cannot be a local or internal address.');
    }
    const localHandle = target.split('@')[0];
    const [emailSettled, userSettled, mentionsSettled] = await Promise.allSettled([
      lookupEmailIntel(target),
      USERNAME_REGEX.test(localHandle) ? lookupUsernamePlatforms(localHandle) : Promise.resolve([]),
      searchOpenWebMentions(target, workingHints),
    ]);
    if (emailSettled.status === 'fulfilled') {
      emailIntel = emailSettled.value.emailIntel;
      dnsResult = emailSettled.value.dnsInfo;
      if (emailSettled.value.primaryGeoIp) {
        geoIp = emailSettled.value.primaryGeoIp;
        rdap = await lookupRdapIp(geoIp.ip);
      }
    }
    if (userSettled.status === 'fulfilled' && userSettled.value.length > 0) {
      usernameChecks = userSettled.value;
    }
    if (mentionsSettled.status === 'fulfilled') webMentions = mentionsSettled.value;

    // Resolve associated social profiles & public location signals for personal email handles
    const genericRoleLocal = /^(info|admin|support|contact|hello|sales|help|noreply|no-reply|billing|security|abuse|team|office)$/i;
    if (!genericRoleLocal.test(localHandle) || workingHints?.targetName?.trim() || (workingHints?.metaUsernames?.length ?? 0) > 0) {
      try {
        const emailHunt = await huntUsernamePublicLocations({
          rawQuery: workingHints?.targetName?.trim() || localHandle,
          handleSlug: localHandle,
          usernameChecks: usernameChecks ?? [],
          discoveredSites: [],
          webMentions: webMentions ?? [],
          hints: workingHints,
        });
        usernameChecks = emailHunt.updatedChecks;
        if (emailHunt.entityDisambiguation) {
          entityDisambiguation = emailHunt.entityDisambiguation;
        }
        if (emailHunt.profileLocations.length > 0) {
          profileLocations = emailHunt.profileLocations;
        }
        if (emailHunt.extraMentions.length > 0) {
          const seenUrls = new Set((webMentions ?? []).map((m) => m.url));
          const mergedMentions = [...(webMentions ?? [])];
          for (const em of emailHunt.extraMentions) {
            if (em.url && !seenUrls.has(em.url)) {
              seenUrls.add(em.url);
              mergedMentions.push(em);
            }
          }
          webMentions = mergedMentions;
        }
      } catch {
        // non-fatal social enrichment on email
      }
    }
  } else if (detectedType === 'username') {
    const rawQuery = target.replace(/^@+/, '').trim();
    if (rawQuery.length < 2 || rawQuery.length > 80) {
      throw new Error('Please enter a name or username between 2 and 80 characters.');
    }
    const handleSlug = rawQuery.replace(/\s+/g, '').replace(/[^a-zA-Z0-9._-]/g, '');
    const mentionQuery = workingHints?.targetName?.trim() || rawQuery;
    const [userSettled, mentionsSettled] = await Promise.allSettled([
      USERNAME_REGEX.test(handleSlug) ? lookupUsernamePlatforms(handleSlug) : Promise.resolve([]),
      searchOpenWebMentions(mentionQuery, workingHints),
    ]);
    if (userSettled.status === 'fulfilled') usernameChecks = userSettled.value;
    if (mentionsSettled.status === 'fulfilled') webMentions = mentionsSettled.value;

    const locRes = await huntUsernamePublicLocations({
      rawQuery,
      handleSlug,
      usernameChecks: usernameChecks ?? [],
      discoveredSites: [],
      webMentions: webMentions ?? [],
      hints: workingHints,
    });
    usernameChecks = locRes.updatedChecks;
    if (locRes.entityDisambiguation) {
      entityDisambiguation = locRes.entityDisambiguation;
    }
    if (locRes.verifiedWebsites.length > 0) {
      discoveredSites = await resolveVerifiedDomains(locRes.verifiedWebsites);
    }
    if (locRes.extraMentions.length > 0) {
      const seenUrls = new Set((webMentions ?? []).map((m) => m.url));
      const mergedMentions = [...(webMentions ?? [])];
      for (const em of locRes.extraMentions) {
        if (em.url && !seenUrls.has(em.url)) {
          seenUrls.add(em.url);
          mergedMentions.push(em);
        }
      }
      webMentions = mergedMentions;
    }
    if (locRes.profileLocations.length > 0) {
      profileLocations = locRes.profileLocations;
    }

    // Inbuilt 24/7 Social-to-IP & Location Geolocator:
    // Automatically resolves the IP address and IP geolocation of the target's linked website or found social media platform,
    // explicitly tagged with its infrastructure role so hosting servers (e.g. VPS Hostafrica) are not misidentified as personal GPS.
    let candidateIpOrHost: {
      value: string;
      attribution: string;
      host?: string;
      locationRole: GeoIpSummary['locationRole'];
    } | null = null;
    if (workingHints?.ipAddress && net.isIP(workingHints.ipAddress.trim()) !== 0 && !isPrivateOrReservedIp(workingHints.ipAddress.trim())) {
      candidateIpOrHost = {
        value: workingHints.ipAddress.trim(),
        attribution: 'Correlated Public IP Hint',
        locationRole: 'target_direct_ip',
      };
    } else if (discoveredSites && discoveredSites.length > 0) {
      const siteWithIp = discoveredSites.find((s) => net.isIP(s.ip) !== 0 && !isPrivateOrReservedIp(s.ip));
      if (siteWithIp) {
        candidateIpOrHost = {
          value: siteWithIp.ip,
          attribution: `Linked Website Hosting Server (${siteWithIp.domain}) — Infrastructure IP, Not User Physical GPS`,
          host: siteWithIp.domain,
          locationRole: 'hosting_server',
        };
      }
    }

    if (!candidateIpOrHost && usernameChecks && usernameChecks.length > 0) {
      const bestSocial =
        usernameChecks.find(
          (c) => c.status === 'found' && c.matchConfidence !== 'uncorrelated' && /^https?:\/\//i.test(c.url)
        ) ?? usernameChecks.find((c) => c.status === 'found' && /^https?:\/\//i.test(c.url));
      if (bestSocial) {
        try {
          const socialHost = new URL(bestSocial.url).hostname.toLowerCase();
          if (DOMAIN_REGEX.test(socialHost) && !isBlockedHostname(socialHost)) {
            candidateIpOrHost = {
              value: bestSocial.url,
              attribution: `Verified Social Platform Host (${bestSocial.platform} · ${socialHost}) — Platform Server, Not User Physical GPS`,
              host: socialHost,
              locationRole: 'social_platform_cdn',
            };
          }
        } catch {
          // ignore malformed url
        }
      }
    }

    if (candidateIpOrHost) {
      try {
        const resolvedIpRes = await resolveTargetIpGeolocationSecure(candidateIpOrHost.value);
        geoIp = {
          ...resolvedIpRes.geoIp,
          resolvedHost: candidateIpOrHost.host ?? resolvedIpRes.resolvedHost,
          attribution: candidateIpOrHost.attribution,
          locationRole: candidateIpOrHost.locationRole,
        };
        if (!rdap && resolvedIpRes.rdap) {
          rdap = resolvedIpRes.rdap;
        }
        if (!ipOsint && resolvedIpRes.ipOsint) {
          ipOsint = resolvedIpRes.ipOsint;
        }
      } catch {
        // non-fatal automatic IP resolution
      }
    }
  } else if (detectedType === 'mpesa' || detectedType === 'phone') {
    let rawText = target;
    let extractedPhone = '';
    let amount = '';
    let senderName = '';
    let recipientName = '';
    let txCode = '';
    let provider: TransactionIntel['provider'] = 'Mobile Money';

    if (detectedType === 'mpesa') {
      const lowerTarget = target.toLowerCase();
      if (lowerTarget.includes('paypal')) provider = 'PayPal';
      else if (lowerTarget.includes('venmo')) provider = 'Venmo';
      else if (lowerTarget.includes('cash app') || target.includes('$')) provider = 'Cash App';
      else if (lowerTarget.includes('stripe')) provider = 'Stripe';
      else if (lowerTarget.includes('zelle')) provider = 'Zelle';
      else if (lowerTarget.includes('txid') || lowerTarget.includes('0x') || lowerTarget.includes('bc1')) provider = 'Crypto';
      else if (lowerTarget.includes('ksh') || lowerTarget.includes('shs') || lowerTarget.includes('254')) provider = 'M-Pesa';
      else provider = 'Mobile Money';

      const codeMatch = target.match(/\b([a-z0-9]{10,24})\b/i);
      if (codeMatch?.[1]) txCode = codeMatch[1].toUpperCase();

      const amtMatch = target.match(/(?:ksh|shs|\$|usd|eur|gbp)\.?\s*([0-9,]+(?:\.\d{2})?)/i);
      if (amtMatch?.[1]) amount = amtMatch[1];

      const phoneMatch = target.match(/\b(07\d{8}|01\d{8}|\+?254\d{9}|\+?1?\d{10})\b/);
      if (phoneMatch?.[1]) extractedPhone = phoneMatch[1];

      const sentMatch = target.match(/(?:sent to|paid to|transferred to)\s+([a-zA-Z0-9@_$\s]+?)(?:\s+on|\s+\+|\s+\d|phone|$)/i);
      if (sentMatch?.[1]) recipientName = sentMatch[1].trim();

      const recMatch = target.match(/(?:received from|from|paid by)\s+([a-zA-Z0-9@_$\s]+?)(?:\s+on|\s+\+|\s+\d|phone|$)/i);
      if (recMatch?.[1]) senderName = recMatch[1].trim();

      warnings.push(`Parsed ${provider} transaction securely in memory. Follow lawful data privacy and financial compliance guidelines.`);
    } else {
      extractedPhone = target.replace(/[^\d+]/g, '');
    }

    const lookupTarget = extractedPhone || txCode || target;
    const [userSettled, mentionsSettled] = await Promise.allSettled([
      USERNAME_REGEX.test(lookupTarget) ? lookupUsernamePlatforms(lookupTarget) : Promise.resolve([]),
      searchOpenWebMentions(lookupTarget),
    ]);
    if (userSettled.status === 'fulfilled') usernameChecks = userSettled.value;
    if (mentionsSettled.status === 'fulfilled') webMentions = mentionsSettled.value;

    const legalLookupLinks = [
      {label: `${provider} Transaction & Support Lookup`, url: `https://www.google.com/search?q=${encodeURIComponent(`${provider} transaction verify ${txCode || extractedPhone || target}`)}`},
      {label: 'Public Directory / Phone Lookup', url: `https://www.truecaller.com/search/${encodeURIComponent(extractedPhone || target)}`},
      {label: 'Financial Ombudsman / Dispute Registry', url: `https://www.google.com/search?q=${encodeURIComponent(`financial dispute registry lookup ${txCode || target}`)}`},
    ];

    transactionIntel = {
      rawMessage: target,
      transactionCode: txCode || 'TX-' + Math.random().toString(36).slice(2, 8).toUpperCase(),
      amount: amount || undefined,
      senderName: senderName || undefined,
      senderPhone: extractedPhone || undefined,
      recipientName: recipientName || undefined,
      provider,
      legalLookupLinks,
    };
  } else if (detectedType === 'hash') {
    if (!HASH_REGEX.test(target)) {
      throw new Error('Please enter a valid MD5, SHA-1, SHA-256, SHA-512, or bcrypt hash.');
    }
    hashIntel = await analyzeHash(target);
  } else if (detectedType === 'mac') {
    const macRes = await lookupMacIntel(target, correlatedIps);
    macIntel = macRes.macIntel;
    target = macRes.macIntel.macNormalized;
    if (macRes.mentions.length > 0) {
      webMentions = macRes.mentions;
    }
    const primaryLinkedIp = macRes.macIntel.linkedPublicIps[0]?.ip;
    if (primaryLinkedIp && net.isIP(primaryLinkedIp) !== 0 && !isPrivateOrReservedIp(primaryLinkedIp)) {
      const [geoSettled, rdapSettled] = await Promise.allSettled([
        lookupGeoIp(primaryLinkedIp),
        lookupRdapIp(primaryLinkedIp),
      ]);
      if (geoSettled.status === 'fulfilled') geoIp = geoSettled.value;
      if (rdapSettled.status === 'fulfilled') rdap = rdapSettled.value;
    }
  }

  const ipForOsint = detectedType === 'ip' ? target : geoIp?.ip;
  if (ipForOsint && net.isIP(ipForOsint) !== 0 && !isPrivateOrReservedIp(ipForOsint)) {
    ipOsint = await lookupIpOsint(ipForOsint, geoIp);
    // Backfill GeoIP coordinates from IPinfo if IPWhois missed them
    const ipinfoLoc = ipOsint?.locatorSources.find(
      (s) => s.provider === 'IPinfo.io' && s.latitude !== undefined && s.longitude !== undefined
    );
    if (ipinfoLoc) {
      if (!geoIp) {
        geoIp = {
          ip: ipForOsint,
          city: ipinfoLoc.city,
          region: ipinfoLoc.region,
          country: ipinfoLoc.country,
          latitude: ipinfoLoc.latitude,
          longitude: ipinfoLoc.longitude,
          org: ipinfoLoc.org,
        };
      } else if (geoIp.latitude === undefined || geoIp.longitude === undefined) {
        geoIp = {
          ...geoIp,
          city: geoIp.city ?? ipinfoLoc.city,
          region: geoIp.region ?? ipinfoLoc.region,
          country: geoIp.country ?? ipinfoLoc.country,
          latitude: ipinfoLoc.latitude,
          longitude: ipinfoLoc.longitude,
        };
      }
    }
  }

  let publicRecords: PublicRecordCheck[] | undefined;
  let subjectPortraits: SubjectPortrait[] = [];

  if (detectedType === 'username' || detectedType === 'domain' || detectedType === 'email' || detectedType === 'phone' || detectedType === 'mpesa') {
    const recQuery =
      detectedType === 'mpesa' && transactionIntel
        ? transactionIntel.senderName || transactionIntel.recipientName || transactionIntel.senderPhone || target
        : target;
    try {
      const recRes = await lookupPublicRecords(recQuery, detectedType, workingHints);
      if (recRes.records.length > 0) publicRecords = recRes.records;
      if (recRes.portraits.length > 0) subjectPortraits.push(...recRes.portraits);
    } catch {
      // non-fatal public record lookup
    }
  }

  // Merge face-search derived matches and portraits
  if (faceDerivedPortraits.length > 0) {
    subjectPortraits.unshift(...faceDerivedPortraits);
  }
  if (faceDerivedProfiles.length > 0) {
    const baseChecks = [...(usernameChecks ?? [])];
    for (const fp of faceDerivedProfiles) {
      if (!baseChecks.some((u) => u.url.toLowerCase() === fp.url.toLowerCase())) {
        baseChecks.unshift(fp);
      }
    }
    usernameChecks = baseChecks;
  }

  // Autonomous Multi-Hop Enrichment + Live Malware Repository Correlation
  const autonomousPivot = await executeAutonomousPivots({
    target,
    detectedType,
    hints: workingHints,
    dns: dnsResult,
    rdap,
    geoIp,
    ipOsint,
    subdomains,
    usernameChecks,
    discoveredSites,
    emailIntel,
    hashIntel,
    macIntel,
    lookupGeoIpFn: lookupGeoIp,
    lookupRdapIpFn: lookupRdapIp,
    lookupIpOsintFn: lookupIpOsint,
    lookupDomainDnsFn: lookupDomainDns,
    lookupRdapDomainFn: lookupRdapDomain,
    lookupUsernamePlatformsFn: lookupUsernamePlatforms,
    verifySocialSpecsFn: verifySocialSpecsViaGrounding,
    isPrivateOrReservedIpFn: isPrivateOrReservedIp,
  });

  geoIp = autonomousPivot.geoIp ?? geoIp;
  rdap = autonomousPivot.rdap ?? rdap;
  ipOsint = autonomousPivot.ipOsint ?? ipOsint;
  dnsResult = autonomousPivot.dns ?? dnsResult;
  usernameChecks = autonomousPivot.usernameChecks ?? usernameChecks;
  const threatIntel = autonomousPivot.threatIntel;
  const autonomousLog = autonomousPivot.autonomousLog;

  // Merge uploaded photo EXIF Geotags & Visual Landmarks into profileLocations for unified mapping & timeline
  if (faceIntel) {
    const photoLocs: UsernameLocationClue[] = [...(profileLocations ?? [])];
    const seenPhotoLocs = new Set(
      photoLocs.map((l) => `${l.locationText.toLowerCase()}::${l.signalType || 'profile_bio'}`)
    );
    for (const fc of faceIntel.allLocationClues ?? (faceIntel.exifLocation ? [faceIntel.exifLocation] : [])) {
      const sigType: UsernameLocationClue['signalType'] =
        fc.signalType === 'exif_geotag'
          ? 'exif_geotag'
          : fc.signalType === 'landmark'
            ? 'landmark'
            : 'profile_bio';
      const key = `${fc.label.toLowerCase()}::${sigType}`;
      if (!seenPhotoLocs.has(key)) {
        seenPhotoLocs.add(key);
        photoLocs.push({
          source: fc.source,
          locationText: fc.label,
          confidence: sigType === 'exif_geotag' ? 'high' : 'medium',
          signalType: sigType,
          publishedAt: fc.publishedAt ?? faceIntel.captureTimestamp,
          ...(typeof fc.lat === 'number' && typeof fc.lng === 'number'
            ? {latitude: fc.lat, longitude: fc.lng}
            : {}),
        });
      }
    }
    if (photoLocs.length > 0) {
      profileLocations = photoLocs;
    }
  }

  // Sync & geocode any public locations discovered across active social accounts (including post-pivot Meta/cross-linked accounts)
  if ((usernameChecks && usernameChecks.length > 0) || (profileLocations && profileLocations.length > 0)) {
    const mergedLocs: UsernameLocationClue[] = [...(profileLocations ?? [])];
    const seenLocKeys = new Set(
      mergedLocs.map(
        (l) => `${l.locationText.toLowerCase()}::${(l.publishedAt || '').slice(0, 10)}::${l.signalType || 'profile_bio'}`
      )
    );
    const geocodeCache = new Map<string, {latitude: number; longitude: number; resolvedAddress: string} | null>();

    for (const l of mergedLocs) {
      if (typeof l.latitude === 'number' && typeof l.longitude === 'number') {
        geocodeCache.set(l.locationText.toLowerCase(), {
          latitude: l.latitude,
          longitude: l.longitude,
          resolvedAddress: l.resolvedAddress || l.locationText,
        });
      }
    }

    const toGeocode = new Set<string>();
    for (const acct of usernameChecks ?? []) {
      if (acct.status !== 'found' || acct.matchConfidence === 'uncorrelated') continue;
      for (const pc of acct.publicPostClues ?? []) {
        const pcKey = `${pc.locationText.toLowerCase()}::${(pc.publishedAt || '').slice(0, 10)}::${pc.signalType || 'public_post'}`;
        if (!seenLocKeys.has(pcKey) && mergedLocs.length < 10) {
          seenLocKeys.add(pcKey);
          mergedLocs.push(pc);
        }
        if ((typeof pc.latitude !== 'number' || typeof pc.longitude !== 'number') && !geocodeCache.has(pc.locationText.toLowerCase())) {
          toGeocode.add(pc.locationText);
        }
      }
      const locText =
        acct.locationLabel?.trim() ||
        (typeof acct.metadata?.Location === 'string' ? acct.metadata.Location.trim() : '');
      if (!locText) {
        if (!acct.locationPrecision) acct.locationPrecision = 'private';
        continue;
      }
      acct.locationLabel = locText;
      if (!acct.locationSource) acct.locationSource = 'Profile Location Field';
      if (!acct.locationPrecision || acct.locationPrecision === 'private') {
        acct.locationPrecision = 'city_region';
      }

      const locKey = `${locText.toLowerCase()}::::profile_bio`;
      if (!seenLocKeys.has(locKey) && mergedLocs.length < 10) {
        seenLocKeys.add(locKey);
        mergedLocs.push({
          source: `${acct.platform} (${acct.locationSource})`,
          platform: acct.platform,
          signalType: acct.locationSource?.toLowerCase().includes('post') ? 'public_post' : 'profile_bio',
          locationText: locText,
          confidence: acct.locationPrecision === 'exact_venue' ? 'high' : 'medium',
          evidenceUrl: acct.url,
          snippet: acct.bio ? acct.bio.slice(0, 140) : acct.summary,
          ...(typeof acct.latitude === 'number' && typeof acct.longitude === 'number'
            ? {latitude: acct.latitude, longitude: acct.longitude, resolvedAddress: acct.resolvedAddress}
            : {}),
        });
      }

      if ((typeof acct.latitude !== 'number' || typeof acct.longitude !== 'number') && !geocodeCache.has(locText.toLowerCase())) {
        toGeocode.add(locText);
      }
    }

    for (const clue of mergedLocs) {
      if ((typeof clue.latitude !== 'number' || typeof clue.longitude !== 'number') && !geocodeCache.has(clue.locationText.toLowerCase())) {
        toGeocode.add(clue.locationText);
      }
    }

    await Promise.allSettled(
      Array.from(toGeocode)
        .slice(0, 8)
        .map(async (place) => {
          const geo = await geocodePlaceName(place);
          geocodeCache.set(place.toLowerCase(), geo);
        })
    );

    for (const clue of mergedLocs) {
      const cached = geocodeCache.get(clue.locationText.toLowerCase());
      if (cached && (typeof clue.latitude !== 'number' || typeof clue.longitude !== 'number')) {
        clue.latitude = cached.latitude;
        clue.longitude = cached.longitude;
        clue.resolvedAddress = cached.resolvedAddress;
      }
    }

    for (const acct of usernameChecks ?? []) {
      if (acct.status === 'found' && acct.locationLabel) {
        const cached = geocodeCache.get(acct.locationLabel.toLowerCase());
        if (cached && (typeof acct.latitude !== 'number' || typeof acct.longitude !== 'number')) {
          acct.latitude = cached.latitude;
          acct.longitude = cached.longitude;
          acct.resolvedAddress = cached.resolvedAddress;
        }
      }
    }

    if (mergedLocs.length > 0) {
      profileLocations = mergedLocs;
    }
  }

  if (emailIntel?.gravatarFound && emailIntel.gravatarUrl) {
    subjectPortraits.unshift({
      source: 'Gravatar',
      url: emailIntel.gravatarUrl,
      label: emailIntel.gravatarDisplayName || emailIntel.email,
    });
  }
  for (const acct of usernameChecks ?? []) {
    if (acct.status === 'found' && acct.avatarUrl && acct.matchConfidence !== 'uncorrelated') {
      subjectPortraits.push({
        source: acct.platform,
        url: acct.avatarUrl,
        label: `${acct.platform} (${target})`,
      });
    }
  }
  // Deduplicate subject portraits by URL
  const seenPortraitUrls = new Set<string>();
  subjectPortraits = subjectPortraits.filter((p) => {
    if (!p.url || seenPortraitUrls.has(p.url)) return false;
    seenPortraitUrls.add(p.url);
    return true;
  });

  // Omit bulky raw base64 photo from activeHints in the returned payload
  const sanitizedActiveHints: SearchTargetHints | undefined = workingHints
    ? {
        ...(workingHints.targetName ? {targetName: workingHints.targetName} : {}),
        ...(workingHints.preferredSite ? {preferredSite: workingHints.preferredSite} : {}),
        ...(workingHints.locationHint ? {locationHint: workingHints.locationHint} : {}),
        ...(workingHints.ipAddress ? {ipAddress: workingHints.ipAddress} : {}),
        ...(workingHints.metaUsernames?.length ? {metaUsernames: workingHints.metaUsernames} : {}),
        ...(workingHints.autoPilot !== undefined ? {autoPilot: workingHints.autoPilot} : {}),
      }
    : undefined;
  const hasSanitizedHints =
    Boolean(sanitizedActiveHints) && Object.keys(sanitizedActiveHints ?? {}).length > 0;

  if (entityDisambiguation && usernameChecks) {
    const finalCorroborated = usernameChecks.filter(
      (c) => c.status === 'found' && c.matchConfidence === 'corroborated'
    ).length;
    const finalUncorrelated = usernameChecks.filter(
      (c) => c.status === 'found' && c.matchConfidence === 'uncorrelated'
    ).length;
    entityDisambiguation = {
      ...entityDisambiguation,
      corroboratedCount: finalCorroborated,
      uncorrelatedCount: finalUncorrelated,
      summary:
        entityDisambiguation.activeConstraints.length > 0
          ? `Strict entity lock active (${entityDisambiguation.activeConstraints.join(' · ')}). Corroborated ${finalCorroborated} target-matched profile(s) and isolated ${finalUncorrelated} uncorrelated third-party account(s) sharing this handle.`
          : entityDisambiguation.summary,
    };
  }

  const partial: Omit<InvestigationResult, 'entities' | 'threatAssessment' | 'multiHopGraph'> = {
    target,
    detectedType,
    timestamp: new Date().toISOString(),
    durationMs: Date.now() - started,
    warnings,
    ...(hasSanitizedHints ? {activeHints: sanitizedActiveHints} : {}),
    threatIntel,
    autonomousLog,
    ...(faceIntel ? {faceIntel} : {}),
    dns: dnsResult,
    rdap,
    subdomains,
    geoIp,
    ipOsint,
    httpSurface,
    wayback,
    usernameChecks,
    discoveredSites,
    webMentions,
    emailIntel,
    hashIntel,
    transactionIntel,
    macIntel,
    ...(profileLocations && profileLocations.length > 0 ? {profileLocations} : {}),
    ...(publicRecords && publicRecords.length > 0 ? {publicRecords} : {}),
    ...(subjectPortraits.length > 0 ? {subjectPortraits} : {}),
    ...(entityDisambiguation ? {entityDisambiguation} : {}),
  };

  const threatAssessment = computeThreatAssessment(partial);
  const multiHopGraph = buildMultiHopGraph(partial);
  const nexusEdges = buildNexusEdges(partial, multiHopGraph.nodes, multiHopGraph.links);
  const verity = buildVerityReport(partial);

  const waybackTargetDomain =
    detectedType === 'domain'
      ? target
      : detectedType === 'url'
        ? (() => {
            try {
              return new URL(target).hostname;
            } catch {
              return '';
            }
          })()
        : '';

  let overwatchAnchor = resolveTargetAnchorCoordinates({
    target,
    detectedType,
    faceIntel,
    profileLocations,
    macIntel,
    geoIp,
    emailIntel,
  });

  if (!overwatchAnchor && workingHints?.locationHint?.trim()) {
    try {
      const hintGeo = await geocodePlaceName(workingHints.locationHint.trim());
      if (hintGeo) {
        overwatchAnchor = {
          lat: hintGeo.latitude,
          lng: hintGeo.longitude,
          label: hintGeo.resolvedAddress || workingHints.locationHint.trim(),
          source: 'Target Location Hint',
        };
      }
    } catch {
      // non-fatal
    }
  }

  const [waybackSnapsSettled, bizAssetsSettled, overwatchSettled] = await Promise.allSettled([
    waybackTargetDomain ? fetchWaybackTimelineSnapshots(waybackTargetDomain) : Promise.resolve([]),
    lookupBusinessAndAssetLinks(target, detectedType, partial, workingHints),
    overwatchAnchor
      ? runGeoOverwatch({
          lat: overwatchAnchor.lat,
          lng: overwatchAnchor.lng,
          label: overwatchAnchor.label,
          source: overwatchAnchor.source,
          radiusKm: 5,
          aiClient: getGeminiClient(),
        })
      : Promise.resolve(undefined),
  ]);

  const waybackSnaps = waybackSnapsSettled.status === 'fulfilled' ? waybackSnapsSettled.value : [];
  const businessAssets = bizAssetsSettled.status === 'fulfilled' ? bizAssetsSettled.value : [];
  const geoOverwatch: GeoOverwatchReport | undefined =
    overwatchSettled.status === 'fulfilled' ? overwatchSettled.value : undefined;
  const chronos = buildChronosTimeline(partial, waybackSnaps);
  const executiveProfile = await buildExecutiveSubjectProfile({
    target,
    detectedType,
    partial,
    businessAssets,
    aiClient: getGeminiClient(),
    hints: workingHints,
  });
  const oracle = await buildOracleAnalysis(partial, businessAssets, getGeminiClient(), workingHints);

  // Ensure verified official profiles returned by entity synthesis appear in usernameChecks without duplication
  if (executiveProfile.verifiedOfficialProfiles.length > 0) {
    const mergedChecks = [...(partial.usernameChecks ?? [])];
    for (const vp of executiveProfile.verifiedOfficialProfiles) {
      const exists = mergedChecks.some(
        (u) => u.platform.toLowerCase() === vp.platform.toLowerCase() && u.status === 'found'
      );
      if (!exists) {
        const idx = mergedChecks.findIndex((u) => u.platform.toLowerCase() === vp.platform.toLowerCase());
        const entry: PlatformPresence = {
          platform: vp.platform,
          category: /github|gitlab|dev|stack/i.test(vp.platform) ? 'Developer' : 'Social',
          status: 'found',
          url: vp.url,
          handle: vp.handle,
          displayName: executiveProfile.fullName,
          summary: `Verified official ${vp.platform} profile (${vp.handle})`,
          provider: 'FindMe Entity Resolution',
        };
        if (idx >= 0) {
          mergedChecks[idx] = entry;
        } else {
          mergedChecks.unshift(entry);
        }
      }
    }
    partial.usernameChecks = mergedChecks;
  }

  // Build unified entities + attach verified businessAssets cleanly
  const entities = buildEntities(partial);
  const seenEntityIds = new Set(entities.map((e) => e.id));
  for (const ba of businessAssets) {
    const assetEntityId = `asset:${ba.id}`;
    if (!seenEntityIds.has(assetEntityId)) {
      seenEntityIds.add(assetEntityId);
      entities.push({
        id: assetEntityId,
        label: ba.name,
        type: ba.assetType === 'domain_asset' ? 'domain' : 'financial',
        relation: ba.roleOrRelation,
        pivotable: ba.assetType === 'domain_asset',
        pivotType: ba.assetType === 'domain_asset' ? 'domain' : undefined,
        metadata: ba.identifier || ba.jurisdiction,
        evidenceSource: ba.source,
        evidenceUrl: ba.evidenceUrl,
        reliabilityTier: ba.reliabilityTier,
      });
    }
  }

  // Append live Threat Intelligence IOCs & CISA KEV nodes into entities & Nexus Graph
  appendThreatIntelToEntitiesAndGraph({
    threatIntel,
    entities,
    nodes: multiHopGraph.nodes,
    links: multiHopGraph.links,
    nexusEdges,
    target,
  });

  // Sync resolved authorized IP Geolocation & Social Media Public Locations into the 24/7 Open-Source Map Engine
  if (geoIp && typeof geoIp.latitude === 'number' && typeof geoIp.longitude === 'number') {
    geoEngine.ingestIpLocation({
      entityId: `target-ip-${target}`,
      ip: geoIp.ip,
      lat: geoIp.latitude,
      lng: geoIp.longitude,
      city: geoIp.city,
      country: geoIp.country,
      org: geoIp.org ?? geoIp.isp,
    });
  }
  if (profileLocations && profileLocations.length > 0) {
    for (const ploc of profileLocations.slice(0, 8)) {
      if (typeof ploc.latitude === 'number' && typeof ploc.longitude === 'number') {
        geoEngine.ingestSocialImport({
          targetHandle: target,
          platform: ploc.platform || ploc.source,
          url: ploc.evidenceUrl || '',
          lat: ploc.latitude,
          lng: ploc.longitude,
          locationLabel: ploc.locationText,
        });
      }
    }
  }

  return {
    ...partial,
    ...(geoOverwatch ? {geoOverwatch} : {}),
    durationMs: Date.now() - started,
    threatAssessment,
    multiHopGraph,
    nexusEdges,
    verity,
    chronos,
    oracle,
    executiveProfile,
    entities,
  };
}

interface BurnerAccountRecord {
  handleNormalized: string;
  handleDisplay: string;
  saltHex: string;
  passwordHashHex: string;
  role: WorkspaceRole;
  policyAcceptedAt?: string;
  createdAt: number;
}

interface BurnerSessionRecord {
  sessionId: string;
  handleNormalized: string;
  handleDisplay: string;
  role: WorkspaceRole;
  transportKey: Buffer;
  createdAt: number;
  expiresAt: number;
}

const BURNER_HANDLE_REGEX = /^[a-zA-Z0-9._-]{3,32}$/;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const SESSION_SIGNING_KEY = process.env.SESSION_SECRET
  ? crypto.createHash('sha256').update(process.env.SESSION_SECRET).digest()
  : crypto.randomBytes(32);

const burnerAccounts = new Map<string, BurnerAccountRecord>();
const burnerSessions = new Map<string, BurnerSessionRecord>();

function signSessionId(sessionId: string): string {
  const sig = crypto.createHmac('sha256', SESSION_SIGNING_KEY).update(sessionId).digest('hex');
  return `${sessionId}.${sig}`;
}

function verifyBearerToken(authHeader: string | undefined): BurnerSessionRecord | null {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice('Bearer '.length).trim();
  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0) return null;
  const sessionId = token.slice(0, dotIdx);
  const sigHex = token.slice(dotIdx + 1);
  if (!/^[a-fA-F0-9]{64}$/.test(sigHex)) return null;

  const expectedSig = crypto
    .createHmac('sha256', SESSION_SIGNING_KEY)
    .update(sessionId)
    .digest('hex');
  const providedBuf = Buffer.from(sigHex, 'hex');
  const expectedBuf = Buffer.from(expectedSig, 'hex');
  if (
    providedBuf.length !== expectedBuf.length ||
    !crypto.timingSafeEqual(providedBuf, expectedBuf)
  ) {
    return null;
  }

  const session = burnerSessions.get(sessionId);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    session.transportKey.fill(0);
    burnerSessions.delete(sessionId);
    return null;
  }
  return session;
}

function createBurnerSession(account: BurnerAccountRecord): {
  token: string;
  handle: string;
  role: WorkspaceRole;
  transportKeyBase64: string;
} {
  const sessionId = crypto.randomBytes(18).toString('hex');
  const transportKey = crypto.randomBytes(32); // 256-bit AES key
  const now = Date.now();
  burnerSessions.set(sessionId, {
    sessionId,
    handleNormalized: account.handleNormalized,
    handleDisplay: account.handleDisplay,
    role: account.role,
    transportKey,
    createdAt: now,
    expiresAt: now + SESSION_TTL_MS,
  });
  return {
    token: signSessionId(sessionId),
    handle: account.handleDisplay,
    role: account.role,
    transportKeyBase64: transportKey.toString('base64'),
  };
}

function sealPayloadAes256(
  payload: unknown,
  key: Buffer
): {alg: 'AES-256-GCM'; iv: string; tag: string; ciphertext: string} {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([
    cipher.update(JSON.stringify(payload), 'utf8'),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return {
    alg: 'AES-256-GCM',
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: encrypted.toString('base64'),
  };
}

function requireBurnerAuth(req: Request, res: Response): BurnerSessionRecord | null {
  const session = verifyBearerToken(req.headers.authorization);
  if (!session) {
    res.status(401).json({error: 'Burner session required. Please sign in first.'});
    return null;
  }
  return session;
}

const SUPPORTED_VISION_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'application/pdf',
]);

const TEXT_FILE_EXTENSIONS = new Set([
  '.txt',
  '.log',
  '.eml',
  '.csv',
  '.json',
  '.html',
  '.htm',
  '.xml',
  '.md',
  '.yaml',
  '.yml',
  '.conf',
  '.env',
]);

let cachedAiClient: GoogleGenAI | null | undefined;

function getGeminiClient(): GoogleGenAI | null {
  if (cachedAiClient !== undefined) return cachedAiClient;
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) {
    cachedAiClient = null;
    return null;
  }
  cachedAiClient = new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
  return cachedAiClient;
}

function normalizeMimeType(fileName: string, rawMime: string): string {
  const mime = rawMime.trim().toLowerCase().split(';')[0];
  if (mime === 'image/jpg') return 'image/jpeg';
  if (mime && mime !== 'application/octet-stream') return mime;
  const ext = path.extname(fileName).toLowerCase();
  if (ext === '.png') return 'image/png';
  if (ext === '.jpg' || ext === '.jpeg') return 'image/jpeg';
  if (ext === '.webp') return 'image/webp';
  if (ext === '.gif') return 'image/gif';
  if (ext === '.pdf') return 'application/pdf';
  if (ext === '.mp4' || ext === '.m4v') return 'video/mp4';
  if (ext === '.mov') return 'video/quicktime';
  if (ext === '.webm') return 'video/webm';
  if (ext === '.mkv') return 'video/x-matroska';
  if (TEXT_FILE_EXTENSIONS.has(ext)) return 'text/plain';
  return 'application/octet-stream';
}

function isTextLikeFile(fileName: string, mimeType: string): boolean {
  if (mimeType.startsWith('text/')) return true;
  if (
    mimeType === 'application/json' ||
    mimeType === 'application/xml' ||
    mimeType === 'message/rfc822'
  ) {
    return true;
  }
  const ext = path.extname(fileName).toLowerCase();
  return TEXT_FILE_EXTENSIONS.has(ext);
}

function extractDeterministicTargetsFromText(text: string, sourceFile: string): ExtractedFileTarget[] {
  const results: ExtractedFileTarget[] = [];
  const seen = new Set<string>();
  const add = (value: string, type: TargetType, reason: string, confidence: 'high' | 'medium' | 'low') => {
    const clean = value.trim();
    if (!clean) return;
    const key = `${type}:${clean.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    results.push({value: clean, type, reason, confidence, sourceFile});
  };

  for (const m of text.match(/[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}/g) ?? []) {
    add(m, 'email', 'Email address found in file text', 'high');
    if (results.length >= 25) break;
  }

  for (const m of text.match(/https?:\/\/[^\s<>"')\]}]+/gi) ?? []) {
    try {
      const parsed = new URL(m);
      if (!isBlockedHostname(parsed.hostname)) {
        add(parsed.toString(), 'url', 'Web link found in file text', 'medium');
      }
    } catch {
      // ignore invalid URL
    }
    if (results.length >= 25) break;
  }

  for (const m of text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? []) {
    if (net.isIPv4(m) && !isPrivateOrReservedIp(m)) {
      add(m, 'ip', 'Public IPv4 address found in file text', 'high');
    }
    if (results.length >= 25) break;
  }

  for (const m of text.match(/(?:^|[\s(>])@([a-zA-Z0-9._-]{2,39})\b/g) ?? []) {
    const handle = m.replace(/^[^@]*@/, '').trim();
    if (USERNAME_REGEX.test(handle)) {
      add(handle, 'username', 'Mentioned @handle found in file text', 'high');
    }
    if (results.length >= 25) break;
  }

  for (const m of text.match(/\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b/g) ?? []) {
    add(m, 'hash', 'Cryptographic digest found in file text', 'medium');
    if (results.length >= 25) break;
  }

  for (const m of text.match(/\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b|\b(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}\b/g) ?? []) {
    const norm = normalizeMacAddress(m);
    if (norm) {
      add(norm.macColon, 'mac', 'Device / BSSID MAC address found in file text', 'high');
    }
    if (results.length >= 25) break;
  }

  for (const m of text.match(/\b(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,24}\b/g) ?? []) {
    const lower = m.toLowerCase();
    if (
      DOMAIN_REGEX.test(lower) &&
      !isBlockedHostname(lower) &&
      !['png', 'jpg', 'jpeg', 'gif', 'webp', 'pdf', 'txt', 'log', 'csv', 'json', 'eml'].some((ext) =>
        lower.endsWith(`.${ext}`)
      )
    ) {
      add(lower, 'domain', 'Domain name found in file text', 'medium');
    }
    if (results.length >= 25) break;
  }

  return results;
}

const SERVER_EXIF_TAGS: Record<number, string> = {
  0x010f: 'Device / Camera Make',
  0x0110: 'Device / Camera Model',
  0x0131: 'OS / Software',
  0x0132: 'Modify Date',
  0x013b: 'Artist / Owner',
  0x9003: 'DateTime Original',
  0x9004: 'Create Date',
  0xa430: 'Camera Owner Name',
  0xa434: 'Lens Model',
};

function normalizeExifTimestampString(raw?: string): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  const m = trimmed.match(/^(\d{4}):(\d{2}):(\d{2})(?:\s+(\d{2}:\d{2}:\d{2}))?/);
  if (m) {
    const iso = `${m[1]}-${m[2]}-${m[3]}${m[4] ? `T${m[4]}Z` : 'T00:00:00Z'}`;
    const d = Date.parse(iso);
    if (!Number.isNaN(d)) return new Date(d).toISOString();
  }
  const d = Date.parse(trimmed);
  return Number.isNaN(d) ? undefined : new Date(d).toISOString();
}

function parseTiffExifBuffer(
  buffer: Buffer,
  tiffStart: number
): {
  exifTags: Array<{tag: string; value: string}>;
  gps?: {lat: number; lng: number; altitude?: number; bearingDeg?: number; accuracyMeters?: number};
  captureTimestamp?: string;
} {
  const exifTags: Array<{tag: string; value: string}> = [];
  if (tiffStart < 0 || tiffStart + 8 > buffer.length) return {exifTags};
  const byteOrder = buffer.toString('ascii', tiffStart, tiffStart + 2);
  if (byteOrder !== 'II' && byteOrder !== 'MM') return {exifTags};
  const little = byteOrder === 'II';

  const u16 = (pos: number) =>
    pos >= 0 && pos + 2 <= buffer.length
      ? little
        ? buffer.readUInt16LE(pos)
        : buffer.readUInt16BE(pos)
      : 0;
  const u32 = (pos: number) =>
    pos >= 0 && pos + 4 <= buffer.length
      ? little
        ? buffer.readUInt32LE(pos)
        : buffer.readUInt32BE(pos)
      : 0;

  const readAscii = (entryOffset: number, count: number): string => {
    if (count <= 1 || count >= 256) return '';
    const valOffset = count <= 4 ? entryOffset + 8 : tiffStart + u32(entryOffset + 8);
    if (valOffset < 0 || valOffset + count > buffer.length) return '';
    return buffer.toString('utf8', valOffset, valOffset + count - 1).replace(/\0.*$/, '').trim();
  };

  const readRationals = (entryOffset: number, count: number): number[] => {
    if (count <= 0 || count > 8) return [];
    const valOffset = tiffStart + u32(entryOffset + 8);
    if (valOffset < 0 || valOffset + count * 8 > buffer.length) return [];
    const out: number[] = [];
    for (let i = 0; i < count; i++) {
      const num = u32(valOffset + i * 8);
      const den = u32(valOffset + i * 8 + 4);
      out.push(den === 0 ? 0 : num / den);
    }
    return out;
  };

  const gpsRaw: {
    latRef: string;
    lngRef: string;
    latDms: number[] | null;
    lngDms: number[] | null;
    altitude?: number;
    altRef?: number;
    bearingDeg?: number;
    bearingRef?: string;
    accuracyMeters?: number;
    gpsDateStamp?: string;
    gpsTimeStamp?: number[];
  } = {
    latRef: 'N',
    lngRef: 'E',
    latDms: null,
    lngDms: null,
  };

  const readGpsIfd = (dirStart: number) => {
    if (dirStart < 0 || dirStart + 2 > buffer.length) return;
    const entries = u16(dirStart);
    for (let i = 0; i < entries; i++) {
      const entryOffset = dirStart + 2 + i * 12;
      if (entryOffset + 12 > buffer.length) break;
      const tagId = u16(entryOffset);
      const fieldType = u16(entryOffset + 2);
      const count = u32(entryOffset + 4);
      if (tagId === 0x0001 && fieldType === 2) {
        const v = readAscii(entryOffset, count);
        if (v) gpsRaw.latRef = v.toUpperCase();
      } else if (tagId === 0x0002 && (fieldType === 5 || fieldType === 10) && count === 3) {
        gpsRaw.latDms = readRationals(entryOffset, 3);
      } else if (tagId === 0x0003 && fieldType === 2) {
        const v = readAscii(entryOffset, count);
        if (v) gpsRaw.lngRef = v.toUpperCase();
      } else if (tagId === 0x0004 && (fieldType === 5 || fieldType === 10) && count === 3) {
        gpsRaw.lngDms = readRationals(entryOffset, 3);
      } else if (tagId === 0x0005 && fieldType === 1 && count >= 1) {
        gpsRaw.altRef = buffer.readUInt8(entryOffset + 8);
      } else if (tagId === 0x0006 && (fieldType === 5 || fieldType === 10) && count === 1) {
        const alt = readRationals(entryOffset, 1);
        if (alt.length === 1 && Number.isFinite(alt[0])) {
          gpsRaw.altitude = Math.round(alt[0] * 10) / 10;
        }
      } else if (tagId === 0x0007 && (fieldType === 5 || fieldType === 10) && count === 3) {
        gpsRaw.gpsTimeStamp = readRationals(entryOffset, 3);
      } else if (tagId === 0x0010 && fieldType === 2) {
        const v = readAscii(entryOffset, count);
        if (v) gpsRaw.bearingRef = v.toUpperCase();
      } else if (tagId === 0x0011 && (fieldType === 5 || fieldType === 10) && count === 1) {
        const dir = readRationals(entryOffset, 1);
        if (dir.length === 1 && Number.isFinite(dir[0])) {
          gpsRaw.bearingDeg = Math.round(dir[0] * 10) / 10;
        }
      } else if (tagId === 0x001d && fieldType === 2) {
        const v = readAscii(entryOffset, count);
        if (v) gpsRaw.gpsDateStamp = v;
      } else if (tagId === 0x001f && (fieldType === 5 || fieldType === 10) && count === 1) {
        const err = readRationals(entryOffset, 1);
        if (err.length === 1 && Number.isFinite(err[0])) {
          gpsRaw.accuracyMeters = Math.round(err[0] * 10) / 10;
        }
      }
    }
  };

  let captureTimestamp: string | undefined;
  const visited = new Set<number>();
  const readIfd = (dirStart: number) => {
    if (dirStart < 0 || dirStart + 2 > buffer.length || visited.has(dirStart)) return;
    visited.add(dirStart);
    const entries = u16(dirStart);
    for (let i = 0; i < entries; i++) {
      const entryOffset = dirStart + 2 + i * 12;
      if (entryOffset + 12 > buffer.length) break;
      const tagId = u16(entryOffset);
      const fieldType = u16(entryOffset + 2);
      const count = u32(entryOffset + 4);
      if (tagId === 0x8769) {
        readIfd(tiffStart + u32(entryOffset + 8));
      } else if (tagId === 0x8825) {
        readGpsIfd(tiffStart + u32(entryOffset + 8));
      } else if (SERVER_EXIF_TAGS[tagId] && fieldType === 2) {
        const text = readAscii(entryOffset, count);
        if (text) {
          exifTags.push({tag: SERVER_EXIF_TAGS[tagId], value: text});
          if (!captureTimestamp && (tagId === 0x9003 || tagId === 0x9004 || tagId === 0x0132)) {
            captureTimestamp = normalizeExifTimestampString(text);
          }
        }
      }
    }
  };

  readIfd(tiffStart + u32(tiffStart + 4));

  if (gpsRaw.gpsDateStamp) {
    const timePart =
      gpsRaw.gpsTimeStamp && gpsRaw.gpsTimeStamp.length === 3
        ? ` ${gpsRaw.gpsTimeStamp.map((n) => String(Math.floor(n)).padStart(2, '0')).join(':')}`
        : '';
    const gpsDateFull = `${gpsRaw.gpsDateStamp}${timePart}`;
    exifTags.push({tag: 'GPS Timestamp (UTC)', value: gpsDateFull});
    const normGpsTs = normalizeExifTimestampString(gpsDateFull);
    if (normGpsTs) captureTimestamp = normGpsTs;
  }

  let gps: {lat: number; lng: number; altitude?: number; bearingDeg?: number; accuracyMeters?: number} | undefined;
  if (
    gpsRaw.latDms &&
    gpsRaw.lngDms &&
    gpsRaw.latDms.length === 3 &&
    gpsRaw.lngDms.length === 3
  ) {
    let lat = gpsRaw.latDms[0] + gpsRaw.latDms[1] / 60 + gpsRaw.latDms[2] / 3600;
    let lng = gpsRaw.lngDms[0] + gpsRaw.lngDms[1] / 60 + gpsRaw.lngDms[2] / 3600;
    if (gpsRaw.latRef.startsWith('S')) lat = -Math.abs(lat);
    if (gpsRaw.lngRef.startsWith('W')) lng = -Math.abs(lng);
    if (
      Number.isFinite(lat) &&
      Number.isFinite(lng) &&
      Math.abs(lat) <= 90 &&
      Math.abs(lng) <= 180 &&
      (lat !== 0 || lng !== 0)
    ) {
      const signedAlt =
        gpsRaw.altitude !== undefined
          ? gpsRaw.altRef === 1
            ? -Math.abs(gpsRaw.altitude)
            : gpsRaw.altitude
          : undefined;
      gps = {
        lat,
        lng,
        ...(signedAlt !== undefined ? {altitude: signedAlt} : {}),
        ...(gpsRaw.bearingDeg !== undefined ? {bearingDeg: gpsRaw.bearingDeg} : {}),
        ...(gpsRaw.accuracyMeters !== undefined ? {accuracyMeters: gpsRaw.accuracyMeters} : {}),
      };
      exifTags.push({
        tag: 'GPS Coordinates',
        value: `${lat.toFixed(6)}, ${lng.toFixed(6)}`,
      });
      if (signedAlt !== undefined) {
        exifTags.push({
          tag: 'GPS Altitude',
          value: `${signedAlt} m`,
        });
      }
      if (gpsRaw.bearingDeg !== undefined) {
        exifTags.push({
          tag: 'GPS Camera Bearing',
          value: `${gpsRaw.bearingDeg}° ${gpsRaw.bearingRef === 'M' ? 'Magnetic' : 'True'}`,
        });
      }
      if (gpsRaw.accuracyMeters !== undefined) {
        exifTags.push({
          tag: 'GPS Horizontal Accuracy',
          value: `±${gpsRaw.accuracyMeters} m`,
        });
      }
    }
  }

  return {exifTags, gps, captureTimestamp};
}

function parseXmpGpsString(raw: string, isLat: boolean): number | null {
  const cleaned = raw.trim();
  if (!cleaned) return null;
  // Format: "37,46.4958N" or "37,46,29.7N" or decimal "-122.4194"
  const xmpDms = cleaned.match(/^(-?\d{1,3}),(\d{1,2}(?:\.\d+)?)(?:,(\d{1,2}(?:\.\d+)?))?([NSEW])?$/i);
  if (xmpDms) {
    const deg = Number(xmpDms[1]);
    const min = Number(xmpDms[2]);
    const sec = xmpDms[3] ? Number(xmpDms[3]) : 0;
    const ref = (xmpDms[4] || '').toUpperCase();
    let val = Math.abs(deg) + min / 60 + sec / 3600;
    if (deg < 0 || ref === 'S' || ref === 'W') val = -val;
    const limit = isLat ? 90 : 180;
    if (Number.isFinite(val) && Math.abs(val) <= limit && val !== 0) return val;
  }
  const num = Number(cleaned);
  const limit = isLat ? 90 : 180;
  if (Number.isFinite(num) && Math.abs(num) <= limit && num !== 0) return num;
  return null;
}

function extractXmpGpsFromText(xmpText: string): {lat: number; lng: number} | undefined {
  const latAttr =
    xmpText.match(/exif:GPSLatitude\s*=\s*["']([^"']+)["']/i)?.[1] ??
    xmpText.match(/<exif:GPSLatitude>\s*([^<]+?)\s*<\/exif:GPSLatitude>/i)?.[1];
  const lngAttr =
    xmpText.match(/exif:GPSLongitude\s*=\s*["']([^"']+)["']/i)?.[1] ??
    xmpText.match(/<exif:GPSLongitude>\s*([^<]+?)\s*<\/exif:GPSLongitude>/i)?.[1];
  if (!latAttr || !lngAttr) return undefined;
  const lat = parseXmpGpsString(latAttr, true);
  const lng = parseXmpGpsString(lngAttr, false);
  if (lat === null || lng === null) return undefined;
  return {lat, lng};
}

function extractCoordinatesFromText(
  text: string
): Array<{lat: number; lng: number; label: string}> {
  const found: Array<{lat: number; lng: number; label: string}> = [];
  const seen = new Set<string>();
  const addCoord = (lat: number, lng: number, rawMatch: string) => {
    if (
      !Number.isFinite(lat) ||
      !Number.isFinite(lng) ||
      Math.abs(lat) > 90 ||
      Math.abs(lng) > 180 ||
      (lat === 0 && lng === 0)
    ) {
      return;
    }
    const key = `${lat.toFixed(4)},${lng.toFixed(4)}`;
    if (seen.has(key)) return;
    seen.add(key);
    found.push({lat, lng, label: rawMatch.trim()});
  };

  // 1. DMS coordinate pairs e.g. 37°46'29.7"N 122°25'09.9"W
  const dmsRegex =
    /(\d{1,2})\s*°\s*(\d{1,2})\s*['′]\s*(\d{1,2}(?:\.\d+)?)\s*["″]?\s*([NS])[\s,;]+(\d{1,3})\s*°\s*(\d{1,2})\s*['′]\s*(\d{1,2}(?:\.\d+)?)\s*["″]?\s*([EW])/gi;
  for (const m of text.matchAll(dmsRegex)) {
    let lat = Number(m[1]) + Number(m[2]) / 60 + Number(m[3]) / 3600;
    let lng = Number(m[5]) + Number(m[6]) / 60 + Number(m[7]) / 3600;
    if (m[4].toUpperCase() === 'S') lat = -lat;
    if (m[8].toUpperCase() === 'W') lng = -lng;
    addCoord(lat, lng, m[0]);
    if (found.length >= 6) return found;
  }

  // 2. Signed decimal lat/lng pairs with >=3 decimal places e.g. 37.77493, -122.41942 or @37.77493,-122.41942
  const decRegex =
    /(?:lat(?:itude)?\s*[:=]\s*)?(-?\d{1,2}\.\d{3,8})\s*(?:°\s*[NS])?\s*[,;\s]+(?:lon(?:g(?:itude)?)?|lng)\s*[:=]\s*(-?\d{1,3}\.\d{3,8})|([+-]?\d{1,2}\.\d{3,8})\s*,\s*([+-]?\d{1,3}\.\d{3,8})/gi;
  for (const m of text.matchAll(decRegex)) {
    const lat = Number(m[1] ?? m[3]);
    const lng = Number(m[2] ?? m[4]);
    addCoord(lat, lng, m[0]);
    if (found.length >= 6) return found;
  }

  return found;
}

function extractImageMetadataServer(
  buffer: Buffer,
  mimeType: string
): {
  exifTags: Array<{tag: string; value: string}>;
  gps?: {lat: number; lng: number; altitude?: number; bearingDeg?: number; accuracyMeters?: number};
  captureTimestamp?: string;
} {
  let exifTags: Array<{tag: string; value: string}> = [];
  let gps: {lat: number; lng: number; altitude?: number; bearingDeg?: number; accuracyMeters?: number} | undefined;
  let captureTimestamp: string | undefined;
  let xmpPacket = '';

  const mergeExif = (parsed: {
    exifTags: Array<{tag: string; value: string}>;
    gps?: {lat: number; lng: number; altitude?: number; bearingDeg?: number; accuracyMeters?: number};
    captureTimestamp?: string;
  }) => {
    if (parsed.exifTags.length > 0 && exifTags.length === 0) {
      exifTags = parsed.exifTags;
    }
    if (parsed.gps && !gps) {
      gps = parsed.gps;
    }
    if (parsed.captureTimestamp && !captureTimestamp) {
      captureTimestamp = parsed.captureTimestamp;
    }
  };

  // 1. JPEG: scan all APP1 segments (don't break on XMP APP1 before Exif APP1)
  if (buffer.length > 12 && buffer.readUInt16BE(0) === 0xffd8) {
    let offset = 2;
    while (offset + 4 < buffer.length) {
      const marker = buffer.readUInt16BE(offset);
      if (marker === 0xffda || marker === 0xffd9) break;
      if ((marker & 0xff00) !== 0xff00) break;
      const segLen = buffer.readUInt16BE(offset + 2);
      if (segLen < 2) break;
      const segEnd = Math.min(buffer.length, offset + 2 + segLen);
      if (marker === 0xffe1 && segLen > 10) {
        if (buffer.toString('ascii', offset + 4, offset + 8) === 'Exif') {
          mergeExif(parseTiffExifBuffer(buffer, offset + 10));
        } else if (
          offset + 33 <= segEnd &&
          buffer.toString('ascii', offset + 4, offset + 32).includes('ns.adobe.com/xap')
        ) {
          xmpPacket += buffer.toString('utf8', offset + 33, segEnd);
        }
      }
      offset += 2 + segLen;
    }
  }
  // 2. PNG: scan chunks for eXIf and XMP (iTXt/tEXt)
  else if (
    buffer.length > 16 &&
    buffer.readUInt32BE(0) === 0x89504e47 &&
    buffer.readUInt32BE(4) === 0x0d0a1a0a
  ) {
    let offset = 8;
    while (offset + 12 <= buffer.length) {
      const chunkLen = buffer.readUInt32BE(offset);
      const chunkType = buffer.toString('ascii', offset + 4, offset + 8);
      const dataStart = offset + 8;
      const dataEnd = Math.min(buffer.length, dataStart + chunkLen);
      if (chunkType === 'eXIf' && dataEnd - dataStart >= 8) {
        const tiffOff =
          buffer.toString('ascii', dataStart, dataStart + 4) === 'Exif'
            ? dataStart + 6
            : dataStart;
        mergeExif(parseTiffExifBuffer(buffer, tiffOff));
      } else if (chunkType === 'iTXt' || chunkType === 'tEXt') {
        const chunkText = buffer.toString('utf8', dataStart, dataEnd);
        if (chunkText.includes('GPSLatitude') || chunkText.includes('ns.adobe.com/xap')) {
          xmpPacket += chunkText;
        }
      } else if (chunkType === 'IEND') {
        break;
      }
      if (chunkLen > buffer.length) break;
      offset = dataStart + chunkLen + 4;
    }
  }
  // 3. WebP (RIFF....WEBP): scan EXIF and XMP chunks
  else if (
    buffer.length > 16 &&
    buffer.toString('ascii', 0, 4) === 'RIFF' &&
    buffer.toString('ascii', 8, 12) === 'WEBP'
  ) {
    let offset = 12;
    while (offset + 8 <= buffer.length) {
      const chunkId = buffer.toString('ascii', offset, offset + 4);
      const chunkSize = buffer.readUInt32LE(offset + 4);
      const dataStart = offset + 8;
      const dataEnd = Math.min(buffer.length, dataStart + chunkSize);
      if (chunkId === 'EXIF' && dataEnd - dataStart >= 8) {
        const tiffOff =
          buffer.toString('ascii', dataStart, dataStart + 4) === 'Exif'
            ? dataStart + 6
            : dataStart;
        mergeExif(parseTiffExifBuffer(buffer, tiffOff));
      } else if (chunkId === 'XMP ') {
        xmpPacket += buffer.toString('utf8', dataStart, dataEnd);
      }
      offset = dataStart + chunkSize + (chunkSize % 2);
    }
  }
  // 4. Raw TIFF
  else if (
    mimeType === 'image/tiff' ||
    (buffer.length > 8 &&
      (buffer.toString('ascii', 0, 4) === 'II*\0' || buffer.toString('ascii', 0, 4) === 'MM\0*'))
  ) {
    mergeExif(parseTiffExifBuffer(buffer, 0));
  }

  if (!gps && xmpPacket) {
    const xmpGps = extractXmpGpsFromText(xmpPacket);
    if (xmpGps) {
      gps = xmpGps;
      exifTags.push({
        tag: 'GPS Coordinates (XMP)',
        value: `${xmpGps.lat.toFixed(6)}, ${xmpGps.lng.toFixed(6)}`,
      });
    }
  }
  if (!captureTimestamp && xmpPacket) {
    const xmpDate =
      xmpPacket.match(/(?:exif:GPSDateTime|xmp:CreateDate|photoshop:DateCreated)\s*=\s*["']([^"']+)["']/i)?.[1] ??
      xmpPacket.match(/<(?:exif:GPSDateTime|xmp:CreateDate|photoshop:DateCreated)>\s*([^<]+?)\s*<\/(?:exif:GPSDateTime|xmp:CreateDate|photoshop:DateCreated)>/i)?.[1];
    if (xmpDate) {
      const norm = normalizeExifTimestampString(xmpDate);
      if (norm) {
        captureTimestamp = norm;
        exifTags.push({tag: 'Capture Timestamp (XMP)', value: xmpDate.trim()});
      }
    }
  }

  return {exifTags, gps, captureTimestamp};
}

function computePerceptualHash(buffer: Buffer): string {
  const sampleLength = Math.min(buffer.length, 4096);
  let hashVal = 0n;
  for (let i = 0; i < 64; i++) {
    const idx = Math.floor((i * sampleLength) / 64);
    const byte = buffer[idx] ?? 0;
    const nextByte = buffer[(idx + 1) % sampleLength] ?? 0;
    if (byte >= nextByte) {
      hashVal |= 1n << BigInt(i);
    }
  }
  return hashVal.toString(16).padStart(16, '0');
}

function generateReverseFaceSearchLinks(): ReverseFaceSearchLink[] {
  return [
    {
      engine: 'Google Lens',
      label: 'Google Lens Visual Search',
      url: 'https://lens.google.com/',
      description: 'Find matching photos, person profiles, news articles, and web appearances.',
    },
    {
      engine: 'PimEyes',
      label: 'PimEyes Public Face Index',
      url: 'https://pimeyes.com/en',
      description: 'Face recognition search engine indexing public web pages, blogs, and profiles.',
    },
    {
      engine: 'FaceCheck.ID',
      label: 'FaceCheck.ID Visual Engine',
      url: 'https://facecheck.id/',
      description: 'Search faces against open social media profiles, news, and directories.',
    },
    {
      engine: 'Yandex Visual',
      label: 'Yandex Image & Face Match',
      url: 'https://yandex.com/images/search?rpt=imageview',
      description: 'High-accuracy visual similarity and facial recognition across international websites.',
    },
    {
      engine: 'TinEye',
      label: 'TinEye Image Tracker',
      url: 'https://tineye.com/',
      description: 'Tracks earliest indexed appearance and duplicates across 60B+ web images.',
    },
    {
      engine: 'Bing Visual',
      label: 'Bing Visual Search',
      url: 'https://www.bing.com/visualsearch',
      description: 'Reverse visual matching and image source identification across web networks.',
    },
  ];
}

async function analyzeUploadedFile(params: {
  fileName: string;
  mimeType: string;
  buffer: Buffer;
}): Promise<FileAnalysisResult> {
  const {fileName, mimeType, buffer} = params;
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  const isVisionSupported = SUPPORTED_VISION_MIMES.has(mimeType);
  const isText = isTextLikeFile(fileName, mimeType);

  let deterministicTargets: ExtractedFileTarget[] = [];
  let textSnippet = '';
  if (isText) {
    textSnippet = buffer.toString('utf8', 0, Math.min(buffer.length, 32000));
    deterministicTargets = extractDeterministicTargetsFromText(textSnippet, fileName);
  } else if (!isVisionSupported) {
    const asciiStrings = buffer.toString('latin1').replace(/[^\x20-\x7E\r\n]/g, ' ');
    deterministicTargets = extractDeterministicTargetsFromText(asciiStrings.slice(0, 64000), fileName);
  }

  const imageMeta = mimeType.startsWith('image/')
    ? extractImageMetadataServer(buffer, mimeType)
    : {exifTags: [], captureTimestamp: undefined};
  const isVideo = mimeType.startsWith('video/');
  const videoMeta = isVideo ? parseVideoContainerMetadata(buffer, fileName, mimeType) : null;
  const deviceClues: string[] = [];
  const locationClues: FileLocationClue[] = [];
  const landmarkClues: ImageLandmarkClue[] = [];
  const seenCoordKeys = new Set<string>();

  if (videoMeta) {
    if (videoMeta.deviceMake || videoMeta.deviceModel) {
      deviceClues.push(
        `Camera/Device: ${[videoMeta.deviceMake, videoMeta.deviceModel].filter(Boolean).join(' ')}`
      );
    }
    if (videoMeta.softwareEncoder) {
      deviceClues.push(`Encoder: ${videoMeta.softwareEncoder}`);
    }
    if (videoMeta.gps) {
      locationClues.push({
        label: `Embedded Video GPS (${videoMeta.gps.sourceAtom}): ${videoMeta.gps.latitude.toFixed(6)}, ${videoMeta.gps.longitude.toFixed(6)}`,
        source: `Video Container Metadata (${fileName})`,
        lat: videoMeta.gps.latitude,
        lng: videoMeta.gps.longitude,
        signalType: 'exif_geotag',
        publishedAt: videoMeta.creationTimeUtc,
      });
    }
    return {
      fileName,
      mimeType,
      sizeBytes: buffer.length,
      sha256,
      summary:
        videoMeta.gps
          ? `Parsed video container (${videoMeta.majorBrand || videoMeta.containerFormat}) and extracted embedded GPS coordinates.`
          : `Parsed video container (${videoMeta.majorBrand || videoMeta.containerFormat}). No embedded GPS atom found; open OSINT Lab > Video & Visual Geo to scrub frames and run ROI visual geolocation.`,
      targets: deterministicTargets.slice(0, 20),
      exifTags: videoMeta.metadataTags,
      geotagStatus: videoMeta.gps ? 'gps_verified' : 'no_geotag',
      captureTimestamp: videoMeta.creationTimeUtc,
      deviceClues,
      locationClues,
    };
  }

  if (!isVisionSupported) {
    const passiveDecoded = decodeEncryptedPayloadServer({fileName, buffer});
    if (passiveDecoded.decrypted && passiveDecoded.extractedTargets.length > 0) {
      for (const dt of passiveDecoded.extractedTargets) {
        if (!deterministicTargets.some((t) => t.type === dt.type && t.value.toLowerCase() === dt.value.toLowerCase())) {
          deterministicTargets.push(dt);
        }
      }
      deviceClues.push(`Decoded format: ${passiveDecoded.cipherOrEncoding}`);
    } else if (passiveDecoded.requiresPassphrase) {
      deviceClues.push(
        `Encrypted container (${passiveDecoded.detectedFormat}) — open OSINT Lab > Encrypted Decoder with passphrase to decrypt`
      );
    }
    if (passiveDecoded.certificateInfo) {
      deviceClues.push(`X.509 Subject: ${passiveDecoded.certificateInfo.subject}`);
    }
  }

  const pushLocationClue = (clue: FileLocationClue) => {
    if (
      typeof clue.lat === 'number' &&
      typeof clue.lng === 'number' &&
      Number.isFinite(clue.lat) &&
      Number.isFinite(clue.lng) &&
      Math.abs(clue.lat) <= 90 &&
      Math.abs(clue.lng) <= 180 &&
      (clue.lat !== 0 || clue.lng !== 0)
    ) {
      const key = `${clue.lat.toFixed(4)},${clue.lng.toFixed(4)}`;
      if (seenCoordKeys.has(key)) return;
      seenCoordKeys.add(key);
      locationClues.push(clue);
      return;
    }
    if (!locationClues.some((c) => c.label.toLowerCase() === clue.label.toLowerCase())) {
      locationClues.push(clue);
    }
  };

  for (const tag of imageMeta.exifTags) {
    if (
      tag.tag.includes('Device') ||
      tag.tag.includes('OS') ||
      tag.tag.includes('Lens') ||
      tag.tag.includes('Owner') ||
      tag.tag.includes('Bearing') ||
      tag.tag.includes('Accuracy')
    ) {
      deviceClues.push(`${tag.tag}: ${tag.value}`);
    }
  }
  if (imageMeta.gps) {
    const gpsExtras = [
      imageMeta.gps.altitude !== undefined ? `${imageMeta.gps.altitude}m alt` : '',
      imageMeta.gps.bearingDeg !== undefined ? `${imageMeta.gps.bearingDeg}° bearing` : '',
      imageMeta.gps.accuracyMeters !== undefined ? `±${imageMeta.gps.accuracyMeters}m` : '',
    ].filter(Boolean);
    pushLocationClue({
      label: `Extracted EXIF GPS: ${imageMeta.gps.lat.toFixed(6)}, ${imageMeta.gps.lng.toFixed(6)}${
        gpsExtras.length > 0 ? ` (${gpsExtras.join(' · ')})` : ''
      }`,
      source: `Image EXIF Geotag (${fileName})`,
      lat: imageMeta.gps.lat,
      lng: imageMeta.gps.lng,
      signalType: 'exif_geotag',
      publishedAt: imageMeta.captureTimestamp,
    });
  }

  if (textSnippet) {
    for (const coord of extractCoordinatesFromText(textSnippet)) {
      pushLocationClue({
        label: `Extracted Coordinates: ${coord.lat.toFixed(6)}, ${coord.lng.toFixed(6)}`,
        source: `File Text (${fileName})`,
        lat: coord.lat,
        lng: coord.lng,
        signalType: 'written_coords',
      });
    }
  }

  const ai = getGeminiClient();
  let summary = isText
    ? `Scanned text file (${buffer.length.toLocaleString()} bytes) and extracted ${deterministicTargets.length} clue(s).`
    : `Computed SHA-256 fingerprint for ${fileName}.`;
  const aiTargets: ExtractedFileTarget[] = [];
  const parsedFaces: DetectedFaceInfo[] = [];

  if (isVisionSupported && !ai) {
    throw new Error(
      'Screenshot and PDF scanning is waiting on GEMINI_API_KEY in Settings -> Secrets.'
    );
  }

  if (ai && (isVisionSupported || (isText && textSnippet.trim().length > 0))) {
    const prompt =
      'You are an OSINT analyst assistant for FindMe following strict passive open-source intelligence rules. Inspect this uploaded file (screenshot, photo, PDF, chat export, email header, log, or document) and extract ONLY items genuinely visible or written inside it (never invent clues): (1) public research targets: usernames/gaming tags/handles, full person or brand names (type "username"), websites/domains ("domain"), full URLs ("url"), email addresses ("email"), public IP addresses ("ip"), or file hashes ("hash"). Strip leading "@" from usernames unless part of an email. (2) deviceClues: visible OS/device/browser/camera model strings shown in UI chrome or headers. (3) locationClues: strictly visible written coordinates (decimal lat/lng), street/business sign text, city names, or timezone indicators. Whenever explicit latitude and longitude coordinates are visible or written in the image or text, include numeric lat and lng fields; otherwise omit lat/lng and never guess coordinates. (4) landmarkClues (Image Intelligence): carefully inspect the background and scene for recognizable publicly visible landmarks, monuments, skylines, bridges, transit stations, commercial signage, license-plate regional styles, architectural styles, road markings, or geographical climate/terrain clues. Return each genuine visual clue with landmark, regionOrCountry, clueType ("landmark"|"signage"|"architecture"|"environment"), confidence ("high"|"medium"|"low"), and concise visual evidence. Never fabricate landmarks if none are recognizable. (5) faces: inspect if any human face or person is visible in the file. If found, list detected faces with characteristics (label, confidence "high"|"medium"|"low", estimatedAge, genderExpression, hairColor, facialHair, glasses, features). Provide a concise 1-sentence summary.';

    const parts = isVisionSupported
      ? [
          {
            inlineData: {
              mimeType,
              data: buffer.toString('base64'),
            },
          },
          {text: prompt},
        ]
      : [
          {
            text: `${prompt}\n\nFile name: ${fileName}\nContent:\n${textSnippet.slice(0, 24000)}`,
          },
        ];

    interface GeminiLocationClue {
      label?: string;
      lat?: number;
      lng?: number;
    }

    interface GeminiLandmarkClue {
      landmark?: string;
      regionOrCountry?: string;
      clueType?: string;
      confidence?: string;
      evidence?: string;
    }

    interface GeminiFace {
      label?: string;
      confidence?: string;
      estimatedAge?: string;
      genderExpression?: string;
      hairColor?: string;
      facialHair?: string;
      glasses?: string;
      features?: string[];
    }

    interface GeminiExtraction {
      summary?: string;
      targets?: Array<{
        value?: string;
        type?: string;
        reason?: string;
        confidence?: string;
      }>;
      deviceClues?: string[];
      locationClues?: Array<string | GeminiLocationClue>;
      landmarkClues?: GeminiLandmarkClue[];
      faces?: GeminiFace[];
    }

    const extractionSchema = {
      type: Type.OBJECT,
      properties: {
        summary: {
          type: Type.STRING,
          description: 'Concise 1-sentence summary of what this screenshot or document contains.',
        },
        targets: {
          type: Type.ARRAY,
          items: {
            type: Type.OBJECT,
            properties: {
              value: {type: Type.STRING},
              type: {
                type: Type.STRING,
                description: 'One of: username, domain, email, ip, url, hash',
              },
              reason: {
                type: Type.STRING,
                description: 'Short plain-English note explaining where in the file this clue appeared.',
              },
              confidence: {
                type: Type.STRING,
                description: 'One of: high, medium, low',
              },
            },
          },
        },
        deviceClues: {
          type: Type.ARRAY,
          items: {type: Type.STRING},
          description: 'Visible OS, browser, phone UI, or User-Agent device indicators strictly visible in the file.',
        },
        locationClues: {
          type: Type.ARRAY,
          items: {
            type: Type.OBJECT,
            properties: {
              label: {
                type: Type.STRING,
                description: 'Visible coordinate string, street sign, city name, or timezone.',
              },
              lat: {
                type: Type.NUMBER,
                description: 'Explicit numeric latitude ONLY if written/visible in the file.',
              },
              lng: {
                type: Type.NUMBER,
                description: 'Explicit numeric longitude ONLY if written/visible in the file.',
              },
            },
          },
          description: 'Visible GPS coordinates, street signs, city names, or timezone indicators strictly visible in the file.',
        },
        landmarkClues: {
          type: Type.ARRAY,
          items: {
            type: Type.OBJECT,
            properties: {
              landmark: {
                type: Type.STRING,
                description: 'Recognized landmark, skyline, monument, street sign, transit station, or geographic region clue.',
              },
              regionOrCountry: {
                type: Type.STRING,
                description: 'City, state, or country indicated by the landmark or geographic clue.',
              },
              clueType: {
                type: Type.STRING,
                description: 'One of: landmark, signage, architecture, environment',
              },
              confidence: {
                type: Type.STRING,
                description: 'One of: high, medium, low',
              },
              evidence: {
                type: Type.STRING,
                description: 'Specific visual details in the image supporting this geographic or landmark identification.',
              },
            },
          },
          description: 'Publicly visible landmarks and geographical clues identified in the image background or signage.',
        },
        faces: {
          type: Type.ARRAY,
          items: {
            type: Type.OBJECT,
            properties: {
              label: {type: Type.STRING, description: 'Description of the detected subject face.'},
              confidence: {type: Type.STRING, description: 'One of: high, medium, low'},
              estimatedAge: {type: Type.STRING, description: 'Estimated age range (e.g. 20-30).'},
              genderExpression: {type: Type.STRING, description: 'Gender presentation if identifiable.'},
              hairColor: {type: Type.STRING, description: 'Hair color or style.'},
              facialHair: {type: Type.STRING, description: 'Beard, mustache, or clean-shaven.'},
              glasses: {type: Type.STRING, description: 'Glasses, sunglasses, or none.'},
              features: {
                type: Type.ARRAY,
                items: {type: Type.STRING},
                description: 'Key visible facial features or identifiers.',
              },
            },
          },
          description: 'Visible human faces and person profiles identified in the image.',
        },
      },
    };

    let response: any = null;
    let geminiQuotaExceeded = false;
    try {
      response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: {parts},
        config: {
          thinkingConfig: {thinkingLevel: ThinkingLevel.LOW},
          responseMimeType: 'application/json',
          responseSchema: extractionSchema,
        },
      });
    } catch (primaryErr: any) {
      const errStr = String(primaryErr?.message || primaryErr || '');
      if (errStr.includes('429') || errStr.includes('quota') || primaryErr?.status === 429) {
        geminiQuotaExceeded = true;
        try {
          response = await ai.models.generateContent({
            model: 'gemini-3.5-flash-lite',
            contents: {parts},
            config: {
              responseMimeType: 'application/json',
              responseSchema: extractionSchema,
            },
          });
          geminiQuotaExceeded = false;
        } catch (liteErr) {
          console.warn('[Gemini AI] Free tier daily limit reached, continuing with offline forensics:', (liteErr as Error).message);
        }
      } else {
        console.warn('[Gemini AI] AI extraction skipped, using offline forensics:', errStr);
      }
    }

    if (response) {
      try {
        const rawText = (response.text ?? '').trim();
        if (rawText) {
          const parsed = JSON.parse(rawText) as GeminiExtraction;
          if (parsed.summary) summary = parsed.summary;
          const validTypes = new Set<TargetType>(['username', 'domain', 'email', 'ip', 'url', 'hash', 'mac']);
          for (const item of parsed.targets ?? []) {
            let value = typeof item.value === 'string' ? item.value.trim() : '';
            if (!value || value.length < 2 || value.length > 256) continue;
            const rawType = typeof item.type === 'string' ? item.type.toLowerCase().trim() : '';
            const targetType: TargetType = validTypes.has(rawType as TargetType)
              ? (rawType as TargetType)
              : detectTargetType(value);
            if (targetType === 'username') {
              value = value.replace(/^@+/, '').trim();
            }
            if (targetType === 'ip' && isPrivateOrReservedIp(value)) continue;
            if (targetType === 'domain' && isBlockedHostname(value)) continue;
            const conf =
              item.confidence === 'high' || item.confidence === 'medium' || item.confidence === 'low'
                ? item.confidence
                : 'medium';
            aiTargets.push({
              value,
              type: targetType,
              reason: typeof item.reason === 'string' && item.reason.trim() ? item.reason.trim() : `Detected in ${fileName}`,
              confidence: conf,
              sourceFile: fileName,
            });
          }
          for (const d of parsed.deviceClues ?? []) {
            if (typeof d === 'string' && d.trim()) {
              deviceClues.push(d.trim());
            }
          }
          for (const loc of parsed.locationClues ?? []) {
            if (typeof loc === 'string' && loc.trim()) {
              const parsedCoords = extractCoordinatesFromText(loc);
              if (parsedCoords.length > 0) {
                pushLocationClue({
                  label: loc.trim(),
                  source: `Visual / Text Clue (${fileName})`,
                  lat: parsedCoords[0].lat,
                  lng: parsedCoords[0].lng,
                  signalType: 'written_coords',
                });
              } else {
                pushLocationClue({
                  label: loc.trim(),
                  source: `Visual / Text Clue (${fileName})`,
                  signalType: 'visual_clue',
                });
              }
            } else if (loc && typeof loc === 'object' && typeof loc.label === 'string' && loc.label.trim()) {
              const lat = typeof loc.lat === 'number' && Number.isFinite(loc.lat) ? loc.lat : undefined;
              const lng = typeof loc.lng === 'number' && Number.isFinite(loc.lng) ? loc.lng : undefined;
              if (lat !== undefined && lng !== undefined) {
                pushLocationClue({
                  label: `${loc.label.trim()} (${lat.toFixed(6)}, ${lng.toFixed(6)})`,
                  source: `Visual / Text Clue (${fileName})`,
                  lat,
                  lng,
                  signalType: 'written_coords',
                });
              } else {
                const parsedCoords = extractCoordinatesFromText(loc.label);
                pushLocationClue({
                  label: loc.label.trim(),
                  source: `Visual / Text Clue (${fileName})`,
                  ...(parsedCoords[0]
                    ? {lat: parsedCoords[0].lat, lng: parsedCoords[0].lng, signalType: 'written_coords' as const}
                    : {signalType: 'visual_clue' as const}),
                });
              }
            }
          }
          for (const lm of parsed.landmarkClues ?? []) {
            if (!lm?.landmark || typeof lm.landmark !== 'string' || !lm.landmark.trim()) continue;
            const cType: ImageLandmarkClue['clueType'] =
              lm.clueType === 'signage' || lm.clueType === 'architecture' || lm.clueType === 'environment'
                ? lm.clueType
                : 'landmark';
            const conf: ImageLandmarkClue['confidence'] =
              lm.confidence === 'high' || lm.confidence === 'low' ? lm.confidence : 'medium';
            landmarkClues.push({
              landmark: lm.landmark.trim(),
              regionOrCountry: typeof lm.regionOrCountry === 'string' && lm.regionOrCountry.trim() ? lm.regionOrCountry.trim() : undefined,
              clueType: cType,
              confidence: conf,
              evidence: typeof lm.evidence === 'string' && lm.evidence.trim() ? lm.evidence.trim() : 'Visible scene / geographic feature',
            });
          }
          for (const f of parsed.faces ?? []) {
            parsedFaces.push({
              id: `face-${parsedFaces.length + 1}`,
              label: f.label || `Subject Face #${parsedFaces.length + 1}`,
              confidence: f.confidence === 'high' || f.confidence === 'low' ? f.confidence : 'medium',
              attributes: {
                estimatedAge: f.estimatedAge,
                genderExpression: f.genderExpression,
                hairColor: f.hairColor,
                facialHair: f.facialHair,
                glasses: f.glasses,
                features: f.features,
              },
              reverseSearchLinks: generateReverseFaceSearchLinks(),
            });
          }
        }
      } catch (parseErr) {
        console.warn('Failed to parse Gemini JSON output:', parseErr);
      }
    }

    // Geocode high/medium visual landmark & geographical clues so recognized places map directly inside FindMe
    if (landmarkClues.length > 0) {
      await Promise.allSettled(
        landmarkClues.slice(0, 4).map(async (lm) => {
          if (lm.confidence === 'low' && !lm.regionOrCountry) return;
          const query = [lm.landmark, lm.regionOrCountry].filter(Boolean).join(', ');
          const geo = await geocodePlaceName(query);
          if (geo) {
            lm.lat = geo.latitude;
            lm.lng = geo.longitude;
            lm.resolvedAddress = geo.resolvedAddress;
            pushLocationClue({
              label: query,
              source: `Image Landmark Intelligence (${fileName})`,
              lat: geo.latitude,
              lng: geo.longitude,
              signalType: 'landmark',
              publishedAt: imageMeta.captureTimestamp,
            });
          } else {
            pushLocationClue({
              label: query,
              source: `Image Geographic Clue (${fileName})`,
              signalType: 'landmark',
              publishedAt: imageMeta.captureTimestamp,
            });
          }
        })
      );
    }

    if (!summary) {
      if (imageMeta.exifTags.length > 0 || deterministicTargets.length > 0 || locationClues.length > 0 || landmarkClues.length > 0) {
        summary = `Extracted ${imageMeta.exifTags.length} EXIF tag(s), ${landmarkClues.length} landmark/geo clue(s), and ${deterministicTargets.length} clue(s) from ${fileName}.${geminiQuotaExceeded ? ' (Gemini free tier daily limit reached — offline forensics active).' : ''}`;
      } else {
        summary = `Analyzed file using local cryptographic SHA-256 fingerprinting.${geminiQuotaExceeded ? ' (Gemini free tier daily limit reached — offline forensics active).' : ''}`;
      }
    }
    if (geminiQuotaExceeded) {
      deviceClues.push('Note: Gemini AI daily free tier quota (20 requests/day) reached. Select a billing-enabled key in Settings > Secrets for unlimited scans.');
    }
  }

  const mergedMap = new Map<string, ExtractedFileTarget>();
  for (const t of [...aiTargets, ...deterministicTargets]) {
    const key = `${t.type}:${t.value.toLowerCase()}`;
    if (!mergedMap.has(key)) {
      mergedMap.set(key, t);
    }
  }

  // Always offer the uploaded file's SHA-256 fingerprint as a fallback hash target
  const hashKey = `hash:${sha256}`;
  if (!mergedMap.has(hashKey)) {
    mergedMap.set(hashKey, {
      value: sha256,
      type: 'hash',
      reason: `SHA-256 fingerprint of uploaded file (${fileName})`,
      confidence: mergedMap.size === 0 ? 'medium' : 'low',
      sourceFile: fileName,
    });
  }

  const confidenceRank = {high: 0, medium: 1, low: 2};
  const targets = Array.from(mergedMap.values()).sort(
    (a, b) => confidenceRank[a.confidence] - confidenceRank[b.confidence]
  );

  let faceRecognition: FaceRecognitionIntel | undefined;
  if (isVisionSupported) {
    const pHash = computePerceptualHash(buffer);
    if (parsedFaces.length === 0) {
      parsedFaces.push({
        id: 'subject-visual-1',
        label: 'Photo / Visual Subject',
        confidence: 'medium',
        attributes: {
          features: ['Visual perceptual fingerprint extracted', 'Automated web & public profile search completed'],
        },
        reverseSearchLinks: generateReverseFaceSearchLinks(),
      });
    }

    try {
      const autoSearch = await searchFaceAndSubjectAcrossWeb({
        faces: parsedFaces,
        targets,
        locationClues,
        fileName,
        imageBuffer: buffer,
        mimeType,
      });
      faceRecognition = {
        facesDetected: autoSearch.faces.length,
        faces: autoSearch.faces,
        visualPerceptualHash: pHash,
        autoSearchedAt: new Date().toISOString(),
      };
      for (const dt of autoSearch.discoveredTargets) {
        const key = `${dt.type}:${dt.value.toLowerCase()}`;
        if (!mergedMap.has(key)) {
          mergedMap.set(key, dt);
        }
      }
      if (autoSearch.summaryNote && (!summary || summary.includes('SHA-256'))) {
        summary = autoSearch.summaryNote.split('\n')[0].slice(0, 260);
      }
    } catch {
      faceRecognition = {
        facesDetected: parsedFaces.length,
        faces: parsedFaces,
        visualPerceptualHash: pHash,
      };
    }
  }

  const finalTargets = Array.from(mergedMap.values()).sort(
    (a, b) => confidenceRank[a.confidence] - confidenceRank[b.confidence]
  );

  const geotagStatus: FileAnalysisResult['geotagStatus'] = imageMeta.gps
    ? 'gps_verified'
    : locationClues.some((c) => typeof c.lat === 'number' && typeof c.lng === 'number')
      ? 'coordinates_found'
      : 'no_geotag';

  return {
    fileName,
    mimeType,
    sizeBytes: buffer.length,
    sha256,
    summary,
    targets: finalTargets,
    geotagStatus,
    ...(imageMeta.captureTimestamp ? {captureTimestamp: imageMeta.captureTimestamp} : {}),
    ...(landmarkClues.length > 0 ? {landmarkClues: landmarkClues.slice(0, 6)} : {}),
    ...(imageMeta.exifTags.length > 0 ? {exifTags: imageMeta.exifTags} : {}),
    ...(deviceClues.length > 0 ? {deviceClues: Array.from(new Set(deviceClues)).slice(0, 8)} : {}),
    ...(locationClues.length > 0 ? {locationClues: locationClues.slice(0, 8)} : {}),
    ...(faceRecognition ? {faceRecognition} : {}),
  };
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(securityHeadersMiddleware);
  app.use(globalApiRateLimiter);

  app.post(
    '/api/osint/analyze-file',
    express.json({limit: '15mb'}),
    async (req: Request, res: Response) => {
      const session = requireBurnerAuth(req, res);
      if (!session) return;
      if (!enforceAiCostQuota(session.handleNormalized, res).allowed) {
        recordAuditEvent({actor: session.handleDisplay, role: session.role, action: 'file.analyze', outcome: 'rate_limited', clientIp: getClientIpSafe(req)});
        return;
      }
      incrementUsageCounter(session.handleNormalized, 'fileAnalysis');
      recordAuditEvent({actor: session.handleDisplay, role: session.role, action: 'file.analyze', targetSummary: typeof req.body?.fileName === 'string' ? req.body.fileName : 'upload', outcome: 'success', clientIp: getClientIpSafe(req)});

      try {
        const fileName =
          typeof req.body?.fileName === 'string' ? path.basename(req.body.fileName).slice(0, 180) : 'upload.bin';
        const rawMime = typeof req.body?.mimeType === 'string' ? req.body.mimeType : '';
        const dataBase64 = typeof req.body?.dataBase64 === 'string' ? req.body.dataBase64 : '';

        if (!dataBase64) {
          res.status(400).json({error: 'No file data received.'});
          return;
        }
        const cleanedBase64 = dataBase64.replace(/^data:[^;]+;base64,/, '');
        const buffer = Buffer.from(cleanedBase64, 'base64');
        if (buffer.length === 0 || buffer.length > 10 * 1024 * 1024) {
          res.status(400).json({error: 'File must be between 1 byte and 10 MB.'});
          return;
        }

        const mimeType = normalizeMimeType(fileName, rawMime);
        const analysis = await analyzeUploadedFile({fileName, mimeType, buffer});
        const sealed = sealPayloadAes256(analysis, session.transportKey);
        res.json({sealed});
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Could not analyze uploaded file.';
        res.status(400).json({error: message});
      }
    }
  );

  app.post(
    '/api/osint/video-metadata',
    express.json({limit: '16mb'}),
    async (req: Request, res: Response) => {
      const session = requireBurnerAuth(req, res);
      if (!session) return;
      incrementUsageCounter(session.handleNormalized, 'videoMetadata');
      recordAuditEvent({actor: session.handleDisplay, role: session.role, action: 'video.metadata', targetSummary: typeof req.body?.fileName === 'string' ? req.body.fileName : 'video', outcome: 'success', clientIp: getClientIpSafe(req)});

      try {
        const fileName =
          typeof req.body?.fileName === 'string'
            ? path.basename(req.body.fileName).slice(0, 180)
            : 'video.mp4';
        const rawMime = typeof req.body?.mimeType === 'string' ? req.body.mimeType : '';
        const dataBase64 = typeof req.body?.dataBase64 === 'string' ? req.body.dataBase64 : '';
        const reportedTotalSize =
          typeof req.body?.totalSizeBytes === 'number' && Number.isFinite(req.body.totalSizeBytes)
            ? req.body.totalSizeBytes
            : undefined;

        if (!dataBase64) {
          res.status(400).json({error: 'No video bytes provided.'});
          return;
        }
        const cleanedBase64 = dataBase64.replace(/^data:[^;]+;base64,/, '');
        const buffer = Buffer.from(cleanedBase64, 'base64');
        if (buffer.length < 12 || buffer.length > 12 * 1024 * 1024) {
          res.status(400).json({error: 'Video payload slice must be between 12 bytes and 12 MB.'});
          return;
        }
        const mimeType = normalizeMimeType(fileName, rawMime);
        const meta: VideoContainerMetadata = parseVideoContainerMetadata(buffer, fileName, mimeType);
        if (reportedTotalSize && reportedTotalSize > meta.sizeBytes) {
          meta.sizeBytes = reportedTotalSize;
          meta.notes.push(
            `Parsed the leading ${(buffer.length / (1024 * 1024)).toFixed(1)} MB slice of a ${(reportedTotalSize / (1024 * 1024)).toFixed(1)} MB video.`
          );
        }
        const sealed = sealPayloadAes256(meta, session.transportKey);
        res.json({sealed});
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Failed to parse video container metadata.',
        });
      }
    }
  );

  app.post(
    '/api/osint/visual-geolocate',
    express.json({limit: '15mb'}),
    async (req: Request, res: Response) => {
      const session = requireBurnerAuth(req, res);
      if (!session) return;
      if (!enforceAiCostQuota(session.handleNormalized, res).allowed) {
        recordAuditEvent({actor: session.handleDisplay, role: session.role, action: 'visual.geolocate', outcome: 'rate_limited', clientIp: getClientIpSafe(req)});
        return;
      }
      incrementUsageCounter(session.handleNormalized, 'visualGeo');
      recordAuditEvent({actor: session.handleDisplay, role: session.role, action: 'visual.geolocate', targetSummary: req.body?.mode === 'micro_ocr' ? 'micro_ocr crop' : 'full frame', outcome: 'success', clientIp: getClientIpSafe(req)});

      const ai = getGeminiClient();
      if (!ai) {
        res.status(503).json({
          error: 'Visual geolocation requires GEMINI_API_KEY configured on the server.',
        });
        return;
      }

      try {
        const mode: 'full' | 'micro_ocr' = req.body?.mode === 'micro_ocr' ? 'micro_ocr' : 'full';
        const rawImageBase64 =
          typeof req.body?.imageBase64 === 'string' ? req.body.imageBase64 : '';
        const rawImageMime = typeof req.body?.mimeType === 'string' ? req.body.mimeType : 'image/jpeg';
        const rawCropBase64 =
          typeof req.body?.cropBase64 === 'string' ? req.body.cropBase64 : '';
        const rawCropMime =
          typeof req.body?.cropMimeType === 'string' ? req.body.cropMimeType : 'image/png';
        const userNotes =
          typeof req.body?.userNotes === 'string' ? req.body.userNotes.trim().slice(0, 600) : '';

        const imageData = rawImageBase64.replace(/^data:[^;]+;base64,/, '');
        const cropData = rawCropBase64 ? rawCropBase64.replace(/^data:[^;]+;base64,/, '') : '';
        const primaryMime = normalizeMimeType('frame.jpg', rawImageMime);
        const cropMime = normalizeMimeType('crop.png', rawCropMime);

        const allowedImgMimes = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif']);
        if (!imageData && !cropData) {
          res.status(400).json({error: 'Provide a frame image or ROI crop to analyze.'});
          return;
        }
        if (imageData && !allowedImgMimes.has(primaryMime)) {
          res.status(400).json({error: 'Unsupported image MIME type for visual geolocation.'});
          return;
        }
        if (cropData && !allowedImgMimes.has(cropMime)) {
          res.status(400).json({error: 'Unsupported ROI crop MIME type.'});
          return;
        }

        const warnings: string[] = [];

        // Step 1: Extract structured visual signature & micro-detail OCR via Gemini Interactions API
        const contentItems: Array<Record<string, unknown>> = [];
        if (imageData) {
          contentItems.push({type: 'image', data: imageData, mime_type: primaryMime});
        }
        if (cropData) {
          contentItems.push({type: 'image', data: cropData, mime_type: cropMime});
        }

        const sigPrompt =
          mode === 'micro_ocr'
            ? `You are an expert forensic visual geolocation OCR analyst. Inspect this zoomed/cropped region-of-interest closely (if two images are attached, the first is the full context frame and the second is the zoomed ROI crop).
Extract every visible micro-detail strictly based on what is actually visible (never fabricate text):
- objectType: what the cropped object/sign/label/seat/plate/structure is
- primaryColors / secondaryColors: exact distinct color pairs (e.g. "maroon", "bright yellow")
- architectureAndMaterials: surface material, rivet/fastener pattern, railing/seat/brick style, typography style
- terrainAndSky: surroundings if visible
- lightingAndTimeHint: lighting angle, shadows, indoor/outdoor, day/dusk/night
- microTextAndNumbers: ALL legible or partially legible micro-text, seat/section numbers (e.g. "3-10"), road shields, serial labels, banners, logos
- visibleHandlesOrWatermarks: social media handles, @usernames, watermarks, broadcast bugs
- candidateRegionHint: region/country clue ONLY if genuinely visible (language, outlet style, driving side, script)
- ocrTranscript: verbatim reading of text seen in the crop
- searchQueries: 2 to 4 descriptive web search queries combining the structure type, color pair, text/numbers, and visual hallmarks to locate the exact public venue or landmark.
${userNotes ? `Analyst notes: ${userNotes}` : ''}`
            : `You are an expert forensic visual geolocation analyst for public landmarks and venues. Carefully inspect this image frame (and zoomed ROI crop if a second image is provided).
Extract ONLY genuinely visible features—never guess or invent details:
- objectType: main structure/venue/feature type (e.g. "cable car gondola", "suspension bridge", "stadium seating bowl", "street intersection", "cafe storefront")
- primaryColors / secondaryColors: exact notable color pairs on structures, vehicles, roofs, seats, or signage
- architectureAndMaterials: distinctive structural shapes, glass/steel/brick/wood style, balconies, awnings, windows, railings, poles
- terrainAndSky: hills, coast, trees, vegetation type, skyline density, cloud/weather conditions
- lightingAndTimeHint: indoor vs outdoor, approximate sun angle/shadow length, day/golden hour/night
- microTextAndNumbers: any visible signage, seat/unit numbers, street names, logos, transit numbers, banners
- visibleHandlesOrWatermarks: any @usernames, TikTok/Instagram watermarks, brand credits
- candidateRegionHint: plausible country/city/region hint ONLY if strongly supported by visible clues (language, architecture, vehicle plate format, climate, driving side)
- ocrTranscript: concise transcript of notable readable text
- searchQueries: 2 to 4 highly descriptive Google Search queries combining objectType + exact color pairs + structural details + micro-text (NO vague queries).
${userNotes ? `Analyst notes: ${userNotes}` : ''}`;

        contentItems.push({type: 'text', text: sigPrompt});

        const signatureSchema = {
          type: 'object',
          properties: {
            objectType: {type: 'string'},
            primaryColors: {type: 'array', items: {type: 'string'}},
            secondaryColors: {type: 'array', items: {type: 'string'}},
            architectureAndMaterials: {type: 'array', items: {type: 'string'}},
            terrainAndSky: {type: 'string'},
            lightingAndTimeHint: {type: 'string'},
            microTextAndNumbers: {type: 'array', items: {type: 'string'}},
            visibleHandlesOrWatermarks: {type: 'array', items: {type: 'string'}},
            candidateRegionHint: {type: 'string'},
            ocrTranscript: {type: 'string'},
            searchQueries: {type: 'array', items: {type: 'string'}},
          },
          required: [
            'objectType',
            'primaryColors',
            'secondaryColors',
            'architectureAndMaterials',
            'terrainAndSky',
            'lightingAndTimeHint',
            'microTextAndNumbers',
            'visibleHandlesOrWatermarks',
            'searchQueries',
          ],
        };

        const sigInteraction = await ai.interactions.create({
          model: 'gemini-helium',
          input: [{role: 'user', content: contentItems}] as any,
          response_format: {
            type: 'text',
            mime_type: 'application/json',
            schema: signatureSchema,
          } as any,
          store: false,
        });

        let signature: VisualGeoFeatureSignature = {
          objectType: 'Unknown scene',
          primaryColors: [],
          secondaryColors: [],
          architectureAndMaterials: [],
          terrainAndSky: '',
          lightingAndTimeHint: '',
          microTextAndNumbers: [],
          visibleHandlesOrWatermarks: [],
          searchQueries: [],
        };

        try {
          const rawSig = JSON.parse(sigInteraction.output_text || '{}') as Partial<VisualGeoFeatureSignature>;
          signature = {
            objectType: typeof rawSig.objectType === 'string' && rawSig.objectType.trim() ? rawSig.objectType.trim() : 'Unclassified scene',
            primaryColors: Array.isArray(rawSig.primaryColors) ? rawSig.primaryColors.filter((s): s is string => typeof s === 'string').slice(0, 8) : [],
            secondaryColors: Array.isArray(rawSig.secondaryColors) ? rawSig.secondaryColors.filter((s): s is string => typeof s === 'string').slice(0, 8) : [],
            architectureAndMaterials: Array.isArray(rawSig.architectureAndMaterials) ? rawSig.architectureAndMaterials.filter((s): s is string => typeof s === 'string').slice(0, 12) : [],
            terrainAndSky: typeof rawSig.terrainAndSky === 'string' ? rawSig.terrainAndSky.trim() : '',
            lightingAndTimeHint: typeof rawSig.lightingAndTimeHint === 'string' ? rawSig.lightingAndTimeHint.trim() : '',
            microTextAndNumbers: Array.isArray(rawSig.microTextAndNumbers) ? rawSig.microTextAndNumbers.filter((s): s is string => typeof s === 'string').slice(0, 20) : [],
            visibleHandlesOrWatermarks: Array.isArray(rawSig.visibleHandlesOrWatermarks) ? rawSig.visibleHandlesOrWatermarks.filter((s): s is string => typeof s === 'string').slice(0, 10) : [],
            candidateRegionHint: typeof rawSig.candidateRegionHint === 'string' && rawSig.candidateRegionHint.trim() ? rawSig.candidateRegionHint.trim() : undefined,
            ocrTranscript: typeof rawSig.ocrTranscript === 'string' && rawSig.ocrTranscript.trim() ? rawSig.ocrTranscript.trim() : undefined,
            searchQueries: Array.isArray(rawSig.searchQueries) ? rawSig.searchQueries.filter((s): s is string => typeof s === 'string' && s.trim().length > 2).slice(0, 5) : [],
          };
        } catch {
          warnings.push('Structured feature JSON parse fell back to partial signature.');
        }

        // Step 2: Grounded Google Search using the extracted descriptive signature
        const citations: VisualGeoCitation[] = [];
        const seenCitationUrls = new Set<string>();
        const rawCandidates: Array<{
          name?: string;
          cityOrRegion?: string;
          country?: string;
          confidence?: string;
          reasoning?: string;
          matchingClues?: string[];
          referenceUrl?: string;
        }> = [];
        let groundingSummary: string | undefined;

        const shouldRunWebSearch =
          signature.searchQueries.length > 0 ||
          signature.microTextAndNumbers.length > 0 ||
          Boolean(userNotes);

        if (shouldRunWebSearch) {
          try {
            const searchPrompt = `Use Google Search to identify the most likely real-world public venue, landmark, attraction, or structure matching this visual forensic signature.
Do NOT guess private residences or private individuals. Only return verifiable public landmarks, transit systems, attractions, venues, stadiums, businesses, or streets.

Visual Signature:
- Structure / Object: ${signature.objectType}
- Primary Colors: ${signature.primaryColors.join(', ') || 'not specified'}
- Secondary Colors: ${signature.secondaryColors.join(', ') || 'not specified'}
- Architecture / Materials: ${signature.architectureAndMaterials.join(', ') || 'not specified'}
- Terrain / Sky: ${signature.terrainAndSky || 'not specified'}
- Micro-Text / Numbers: ${signature.microTextAndNumbers.join(' | ') || 'none'}
- Region Hint: ${signature.candidateRegionHint || 'unspecified'}
- Analyst Notes: ${userNotes || 'none'}
- Suggested Descriptive Queries: ${signature.searchQueries.join(' ; ')}

Respond ONLY with a valid JSON object (no markdown fences) matching:
{
  "summary": "1-2 sentence forensic synthesis explaining the strongest match or uncertainty",
  "candidates": [
    {
      "name": "Exact public venue/landmark name",
      "cityOrRegion": "City / Region",
      "country": "Country",
      "confidence": "high" | "medium" | "low",
      "reasoning": "Why the visual features and colors match",
      "matchingClues": ["clue 1", "clue 2"],
      "referenceUrl": "https://..."
    }
  ]
}
Include up to 4 strongest verifiable candidates.`;

            const groundInteraction = await ai.interactions.create({
              model: 'gemini-helium',
              input: searchPrompt,
              tools: [{type: 'google_search'}],
              store: false,
            });

            // Extract real url_citation annotations from model_output steps
            for (const step of (groundInteraction.steps ?? []) as any[]) {
              if (step?.type === 'model_output') {
                for (const block of step.content ?? []) {
                  if (block?.type === 'text') {
                    for (const ann of block.annotations ?? []) {
                      if (
                        ann?.type === 'url_citation' &&
                        typeof ann.url === 'string' &&
                        /^https?:\/\//i.test(ann.url) &&
                        !seenCitationUrls.has(ann.url)
                      ) {
                        seenCitationUrls.add(ann.url);
                        let host = 'Web Source';
                        try {
                          host = new URL(ann.url).hostname.replace(/^www\./, '');
                        } catch {
                          // ignore
                        }
                        citations.push({
                          title: typeof ann.title === 'string' && ann.title.trim() ? ann.title.trim() : host,
                          url: ann.url,
                          source: host,
                        });
                      }
                    }
                  }
                }
              }
            }

            const rawText = (groundInteraction.output_text || '').trim();
            const firstBrace = rawText.indexOf('{');
            const lastBrace = rawText.lastIndexOf('}');
            if (firstBrace >= 0 && lastBrace > firstBrace) {
              const parsed = JSON.parse(rawText.slice(firstBrace, lastBrace + 1)) as {
                summary?: string;
                candidates?: typeof rawCandidates;
              };
              if (typeof parsed.summary === 'string' && parsed.summary.trim()) {
                groundingSummary = parsed.summary.trim();
              }
              if (Array.isArray(parsed.candidates)) {
                rawCandidates.push(...parsed.candidates.slice(0, 5));
              }
            } else if (rawText) {
              groundingSummary = rawText.slice(0, 600);
            }
          } catch (searchErr) {
            warnings.push(
              `Grounded web search was skipped: ${
                searchErr instanceof Error ? searchErr.message : 'search tool unavailable'
              }`
            );
          }
        }

        // Step 3: Geocode candidate venues via OpenStreetMap Nominatim for instant Satellite verification
        const candidates: VisualGeoCandidate[] = [];
        for (const [idx, cand] of rawCandidates.entries()) {
          const name = typeof cand.name === 'string' ? cand.name.trim() : '';
          if (!name) continue;
          const cityOrRegion = typeof cand.cityOrRegion === 'string' ? cand.cityOrRegion.trim() : undefined;
          const country = typeof cand.country === 'string' ? cand.country.trim() : undefined;
          const conf =
            cand.confidence === 'high' || cand.confidence === 'medium' || cand.confidence === 'low'
              ? cand.confidence
              : 'low';
          const query = [name, cityOrRegion, country].filter(Boolean).join(', ');
          let lat: number | undefined;
          let lng: number | undefined;
          let resolvedAddress: string | undefined;

          try {
            const geo =
              (await geocodePlaceName(query)) ||
              (cityOrRegion || country
                ? await geocodePlaceName([cityOrRegion, country].filter(Boolean).join(', '))
                : null);
            if (geo) {
              lat = geo.latitude;
              lng = geo.longitude;
              resolvedAddress = geo.resolvedAddress;
            }
          } catch {
            // Leave coordinates undefined if Nominatim cannot resolve
          }

          const safeRef =
            typeof cand.referenceUrl === 'string' && /^https?:\/\//i.test(cand.referenceUrl)
              ? cand.referenceUrl
              : undefined;

          candidates.push({
            id: `vgeo-${Date.now()}-${idx}`,
            name,
            cityOrRegion,
            country,
            confidence: conf,
            reasoning: typeof cand.reasoning === 'string' ? cand.reasoning.trim() : '',
            matchingClues: Array.isArray(cand.matchingClues)
              ? cand.matchingClues.filter((c): c is string => typeof c === 'string').slice(0, 6)
              : [],
            referenceUrl: safeRef,
            lat,
            lng,
            resolvedAddress,
          });
        }

        const result: VisualGeoAnalysisResult = {
          mode,
          analyzedAt: new Date().toISOString(),
          signature,
          candidates,
          citations: citations.slice(0, 12),
          queriesExecuted: signature.searchQueries,
          groundingSummary,
          warnings,
        };

        const sealed = sealPayloadAes256(result, session.transportKey);
        res.json({sealed});
      } catch (err) {
        const message =
          err instanceof Error ? err.message : 'Visual geolocation analysis failed.';
        const status = /quota|429/i.test(message) ? 429 : 502;
        res.status(status).json({error: message});
      }
    }
  );

  app.post(
    '/api/osint/decode-encrypted',
    express.json({limit: '15mb'}),
    async (req: Request, res: Response) => {
      const session = requireBurnerAuth(req, res);
      if (!session) return;

      try {
        const fileName =
          typeof req.body?.fileName === 'string' ? path.basename(req.body.fileName).slice(0, 180) : 'payload.bin';
        const dataBase64 = typeof req.body?.dataBase64 === 'string' ? req.body.dataBase64 : '';
        const textPayload = typeof req.body?.textPayload === 'string' ? req.body.textPayload : '';
        const passphrase = typeof req.body?.passphrase === 'string' ? req.body.passphrase.slice(0, 256) : '';
        const keyHex = typeof req.body?.keyHex === 'string' ? req.body.keyHex.slice(0, 128) : '';
        const ivHex = typeof req.body?.ivHex === 'string' ? req.body.ivHex.slice(0, 64) : '';

        let buffer: Buffer;
        if (dataBase64) {
          const cleaned = dataBase64.replace(/^data:[^;]+;base64,/, '');
          buffer = Buffer.from(cleaned, 'base64');
        } else if (textPayload) {
          buffer = Buffer.from(textPayload, 'utf8');
        } else {
          res.status(400).json({error: 'Provide an encrypted file or text/ciphertext payload to decode.'});
          return;
        }

        if (buffer.length === 0 || buffer.length > 10 * 1024 * 1024) {
          res.status(400).json({error: 'Payload must be between 1 byte and 10 MB.'});
          return;
        }

        const decoded = decodeEncryptedPayloadServer({
          fileName,
          buffer,
          passphrase,
          keyHex,
          ivHex,
        });
        const sealed = sealPayloadAes256(decoded, session.transportKey);
        res.json({sealed});
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Failed to decode encrypted payload.';
        res.status(400).json({error: message});
      }
    }
  );

  // Larger JSON body limit (15 MB) so integrated Face / Photo uploads in Advanced Filters succeed cleanly
  app.post(
    '/api/osint/investigate',
    express.json({limit: '15mb'}),
    async (req: Request, res: Response) => {
      const session = requireBurnerAuth(req, res);
      if (!session) return;
      if (!enforceAiCostQuota(session.handleNormalized, res).allowed) {
        recordAuditEvent({actor: session.handleDisplay, role: session.role, action: 'osint.investigate', outcome: 'rate_limited', clientIp: getClientIpSafe(req)});
        return;
      }
      incrementUsageCounter(session.handleNormalized, 'investigations');
      recordAuditEvent({
        actor: session.handleDisplay,
        role: session.role,
        action: 'osint.investigate',
        targetSummary: typeof req.body?.target === 'string' ? req.body.target.slice(0, 80) : '',
        outcome: 'success',
        clientIp: getClientIpSafe(req),
      });

      try {
        const rawTarget = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
        const rawType = typeof req.body?.type === 'string' ? req.body.type : undefined;
        const rawCorrelatedIps = Array.isArray(req.body?.correlatedIps)
          ? req.body.correlatedIps
              .filter(
                (ip: unknown): ip is string =>
                  typeof ip === 'string' && net.isIP(ip.trim()) !== 0 && !isPrivateOrReservedIp(ip.trim())
              )
              .slice(0, 5)
          : [];

        const rawHints = req.body?.hints;
        let sanitizedHints: SearchTargetHints | undefined;
        if (rawHints && typeof rawHints === 'object') {
          const nextHints: SearchTargetHints = {};
          if (typeof rawHints.targetName === 'string' && rawHints.targetName.trim()) {
            nextHints.targetName = rawHints.targetName.trim().slice(0, 120);
          }
          if (typeof rawHints.preferredSite === 'string' && rawHints.preferredSite.trim()) {
            nextHints.preferredSite = rawHints.preferredSite
              .trim()
              .replace(/^https?:\/\//i, '')
              .split('/')[0]
              .slice(0, 120);
          }
          if (typeof rawHints.locationHint === 'string' && rawHints.locationHint.trim()) {
            nextHints.locationHint = rawHints.locationHint.trim().slice(0, 120);
          }
          if (typeof rawHints.ipAddress === 'string' && rawHints.ipAddress.trim()) {
            const candidateIp = rawHints.ipAddress.trim();
            if (net.isIP(candidateIp) === 0 || isPrivateOrReservedIp(candidateIp)) {
              res.status(400).json({
                error: 'Known IP Address filter must be a valid public IPv4 or IPv6 address.',
              });
              return;
            }
            nextHints.ipAddress = candidateIp;
          }
          if (Array.isArray(rawHints.metaUsernames)) {
            const cleanedMeta = rawHints.metaUsernames
              .filter((u: unknown): u is string => typeof u === 'string' && u.trim().length > 0)
              .map((u: string) => u.trim().slice(0, 100))
              .slice(0, 15);
            if (cleanedMeta.length > 0) {
              nextHints.metaUsernames = cleanedMeta;
            }
          } else if (typeof rawHints.metaUsernames === 'string' && rawHints.metaUsernames.trim()) {
            nextHints.metaUsernames = rawHints.metaUsernames
              .split(/[\n,;]+/)
              .map((s: string) => s.trim().slice(0, 100))
              .filter(Boolean)
              .slice(0, 15);
          }
          if (
            rawHints.facePhoto &&
            typeof rawHints.facePhoto === 'object' &&
            typeof rawHints.facePhoto.dataBase64 === 'string' &&
            rawHints.facePhoto.dataBase64.length > 0
          ) {
            nextHints.facePhoto = {
              fileName:
                typeof rawHints.facePhoto.fileName === 'string'
                  ? path.basename(rawHints.facePhoto.fileName).slice(0, 140)
                  : 'face-query.jpg',
              mimeType:
                typeof rawHints.facePhoto.mimeType === 'string'
                  ? rawHints.facePhoto.mimeType.slice(0, 64)
                  : 'image/jpeg',
              dataBase64: rawHints.facePhoto.dataBase64,
            };
          }
          if (typeof rawHints.autoPilot === 'boolean') {
            nextHints.autoPilot = rawHints.autoPilot;
          }
          if (Object.keys(nextHints).length > 0) {
            sanitizedHints = nextHints;
          }
        }

        const hasPhotoOrHints = Boolean(
          sanitizedHints?.facePhoto?.dataBase64 ||
            sanitizedHints?.targetName ||
            sanitizedHints?.ipAddress
        );
        if ((!rawTarget && !hasPhotoOrHints) || rawTarget.length > 512) {
          res.status(400).json({
            error: 'Provide a target identifier, public IP, name, or face photo (max 512 chars).',
          });
          return;
        }

        const validTypes: TargetType[] = [
          'domain',
          'ip',
          'email',
          'username',
          'hash',
          'url',
          'phone',
          'mpesa',
          'mac',
        ];
        const explicitType =
          rawType && validTypes.includes(rawType as TargetType)
            ? (rawType as TargetType)
            : undefined;

        const result = await investigateTarget(rawTarget, explicitType, rawCorrelatedIps, sanitizedHints);
        const sealed = sealPayloadAes256(result, session.transportKey);
        res.json({sealed});
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Investigation failed.';
        res.status(400).json({error: message});
      }
    }
  );

  app.use(express.json({limit: '100kb'}));

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      ok: true,
      service: 'findme-osint',
      encryption: 'AES-256-GCM',
      persistence: process.env.FIRESTORE_ENABLED === 'true' ? 'cloud_firestore' : 'ephemeral_memory',
      auditChainActive: true,
    });
  });

  app.post('/api/auth/burner/register', (req: Request, res: Response) => {
    if (!enforceAuthRateLimit(req, res)) return;
    const rawHandle = typeof req.body?.handle === 'string' ? req.body.handle.trim() : '';
    const passphrase = typeof req.body?.passphrase === 'string' ? req.body.passphrase : '';

    if (!BURNER_HANDLE_REGEX.test(rawHandle)) {
      res.status(400).json({
        error: 'Burner name must be 3 to 32 characters (letters, numbers, dots, hyphens, underscores).',
      });
      return;
    }
    if (passphrase.length < 6 || passphrase.length > 128) {
      res.status(400).json({error: 'Passphrase must be between 6 and 128 characters.'});
      return;
    }

    const handleNormalized = rawHandle.toLowerCase();
    if (burnerAccounts.has(handleNormalized)) {
      res.status(409).json({
        error: 'That burner name is already active. Switch to Sign In or pick a new burner name.',
      });
      return;
    }

    const saltHex = crypto.randomBytes(16).toString('hex');
    const passwordHashHex = crypto.scryptSync(passphrase, saltHex, 64).toString('hex');
    // First operator account in workspace becomes admin; subsequent accounts start as analyst
    const assignedRole: WorkspaceRole = burnerAccounts.size === 0 ? 'admin' : 'analyst';
    const account: BurnerAccountRecord = {
      handleNormalized,
      handleDisplay: rawHandle,
      saltHex,
      passwordHashHex,
      role: assignedRole,
      createdAt: Date.now(),
    };
    burnerAccounts.set(handleNormalized, account);

    const session = createBurnerSession(account);
    recordAuditEvent({
      actor: rawHandle,
      role: assignedRole,
      action: 'auth.register',
      targetSummary: `role=${assignedRole}`,
      outcome: 'success',
      clientIp: getClientIpSafe(req),
    });
    res.status(201).json({...session, alg: 'AES-256-GCM'});
  });

  app.post('/api/auth/burner/login', (req: Request, res: Response) => {
    if (!enforceAuthRateLimit(req, res)) return;
    const rawHandle = typeof req.body?.handle === 'string' ? req.body.handle.trim() : '';
    const passphrase = typeof req.body?.passphrase === 'string' ? req.body.passphrase : '';
    if (!rawHandle || !passphrase) {
      res.status(400).json({error: 'Burner name and passphrase are required.'});
      return;
    }

    const handleNormalized = rawHandle.toLowerCase();
    const account = burnerAccounts.get(handleNormalized);
    if (!account) {
      recordAuditEvent({actor: rawHandle || 'unknown', role: 'viewer', action: 'auth.login', outcome: 'denied', clientIp: getClientIpSafe(req)});
      res.status(401).json({error: 'Invalid burner name or passphrase.'});
      return;
    }

    const derived = crypto.scryptSync(passphrase, account.saltHex, 64);
    const stored = Buffer.from(account.passwordHashHex, 'hex');
    if (derived.length !== stored.length || !crypto.timingSafeEqual(derived, stored)) {
      recordAuditEvent({actor: account.handleDisplay, role: account.role, action: 'auth.login', outcome: 'denied', clientIp: getClientIpSafe(req)});
      res.status(401).json({error: 'Invalid burner name or passphrase.'});
      return;
    }

    const session = createBurnerSession(account);
    recordAuditEvent({actor: account.handleDisplay, role: account.role, action: 'auth.login', outcome: 'success', clientIp: getClientIpSafe(req)});
    res.json({...session, alg: 'AES-256-GCM'});
  });

  app.post('/api/auth/burner/terminate', (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;

    for (const [sid, s] of burnerSessions.entries()) {
      if (s.handleNormalized === session.handleNormalized) {
        s.transportKey.fill(0);
        burnerSessions.delete(sid);
      }
    }
    burnerAccounts.delete(session.handleNormalized);
    recordAuditEvent({actor: session.handleDisplay, role: session.role, action: 'auth.terminate', outcome: 'success', clientIp: getClientIpSafe(req)});
    res.json({terminated: true});
  });

  // Unified Google Sign-In SSO -> AES-256-GCM backend session exchange (verifyIdToken only, no IAM required)
  const getFirebaseAdminProjectId = (): string | null => {
    try {
      const cfgPath = path.join(path.dirname(fileURLToPath(import.meta.url)), 'firebase-applet-config.json');
      const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as {projectId?: string};
      const pid = parsed.projectId?.trim();
      if (!pid || pid === 'remixed-project-id') return null;
      return pid;
    } catch {
      return null;
    }
  };

  app.post('/api/auth/google', async (req: Request, res: Response) => {
    if (!enforceAuthRateLimit(req, res)) return;
    const idToken = typeof req.body?.idToken === 'string' ? req.body.idToken.trim() : '';
    if (!idToken || idToken.length > 8192) {
      res.status(400).json({error: 'Valid Firebase ID token is required.'});
      return;
    }

    const projectId = getFirebaseAdminProjectId();
    if (!projectId) {
      res.status(503).json({error: 'Google SSO verification is not configured on this server.'});
      return;
    }

    try {
      const adminApp = getApps().length ? getApp() : initializeAdminApp({projectId});
      const decoded = await getAdminAuth(adminApp).verifyIdToken(idToken);
      if (!decoded.email || decoded.email_verified !== true) {
        recordAuditEvent({
          actor: decoded.uid || 'google-unverified',
          role: 'viewer',
          action: 'auth.google_sso',
          targetSummary: 'unverified email rejected',
          outcome: 'denied',
          clientIp: getClientIpSafe(req),
        });
        res.status(403).json({error: 'Verified Google email address is required.'});
        return;
      }

      const emailLower = decoded.email.toLowerCase();
      const rawPrefix = (emailLower.split('@')[0] || 'operator').replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 18);
      const shortUid = decoded.uid.replace(/[^a-zA-Z0-9]/g, '').slice(0, 6).toLowerCase();
      const handleDisplay = `${rawPrefix}-${shortUid}`.slice(0, 32);
      const handleNormalized = handleDisplay.toLowerCase();

      let account = burnerAccounts.get(handleNormalized);
      if (!account) {
        const isBootstrappedAdmin = emailLower === 'd.4.v.i.n.s.c.i@gmail.com' || burnerAccounts.size === 0;
        const saltHex = crypto.randomBytes(16).toString('hex');
        const passwordHashHex = crypto.scryptSync(crypto.randomBytes(32).toString('hex'), saltHex, 64).toString('hex');
        account = {
          handleNormalized,
          handleDisplay,
          saltHex,
          passwordHashHex,
          role: isBootstrappedAdmin ? 'admin' : 'analyst',
          createdAt: Date.now(),
        };
        burnerAccounts.set(handleNormalized, account);
      }

      const session = createBurnerSession(account);
      recordAuditEvent({
        actor: account.handleDisplay,
        role: account.role,
        action: 'auth.google_sso',
        targetSummary: `uid=${decoded.uid.slice(0, 12)} role=${account.role}`,
        outcome: 'success',
        clientIp: getClientIpSafe(req),
      });
      res.json({
        ...session,
        alg: 'AES-256-GCM',
        authMethod: 'google_sso',
        email: decoded.email,
        displayName: decoded.name || handleDisplay,
      });
    } catch {
      recordAuditEvent({
        actor: 'google-invalid',
        role: 'viewer',
        action: 'auth.google_sso',
        targetSummary: 'token verification failed',
        outcome: 'denied',
        clientIp: getClientIpSafe(req),
      });
      res.status(401).json({error: 'Invalid or expired Google sign-in token.'});
    }
  });

  // Compliance, Audit Chain, Usage Quotas & Workspace RBAC Endpoints
  app.get('/api/compliance/audit-logs', (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;
    const limitParam = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 200;
    const data = getAuditLogsForActor({
      actor: session.handleDisplay,
      role: session.role,
      limit: Number.isFinite(limitParam) ? limitParam : 200,
    });
    const sealed = sealPayloadAes256(data, session.transportKey);
    res.json({sealed});
  });

  app.get('/api/compliance/audit-logs/export', (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;
    const data = getAuditLogsForActor({actor: session.handleDisplay, role: session.role, limit: 500});
    const bundle = {
      schema: 'findme-audit-chain-v1',
      exportedAt: new Date().toISOString(),
      exportedBy: session.handleDisplay,
      scope: session.role === 'admin' ? 'workspace' : 'account',
      chainStatus: data.chainStatus,
      entries: data.entries,
    };
    const digest = crypto.createHash('sha256').update(JSON.stringify(bundle)).digest('hex');
    recordAuditEvent({actor: session.handleDisplay, role: session.role, action: 'compliance.audit_export', targetSummary: `${data.entries.length} entries`, outcome: 'success', clientIp: getClientIpSafe(req)});
    const sealed = sealPayloadAes256({...bundle, bundleSha256: digest}, session.transportKey);
    res.json({sealed});
  });

  app.get('/api/compliance/usage', (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;
    const summary = getUsageSummaryForActor(session.handleNormalized, session.role);
    const sealed = sealPayloadAes256(summary, session.transportKey);
    res.json({sealed});
  });

  app.post('/api/compliance/accept-policy', (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;
    const account = burnerAccounts.get(session.handleNormalized);
    const acceptedAt = new Date().toISOString();
    if (account) {
      account.policyAcceptedAt = acceptedAt;
    }
    recordAuditEvent({
      actor: session.handleDisplay,
      role: session.role,
      action: 'compliance.aup_accepted',
      targetSummary: 'Acceptable Use Policy v1.0',
      outcome: 'success',
      clientIp: getClientIpSafe(req),
    });
    const sealed = sealPayloadAes256({acceptedAt, version: 'v1.0'}, session.transportKey);
    res.json({sealed});
  });

  app.get('/api/workspace/members', (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;
    if (session.role !== 'admin') {
      recordAuditEvent({actor: session.handleDisplay, role: session.role, action: 'workspace.members_list', outcome: 'denied', clientIp: getClientIpSafe(req)});
      res.status(403).json({error: 'Admin role required to view workspace members.'});
      return;
    }
    const activeCounts = new Map<string, number>();
    for (const s of burnerSessions.values()) {
      activeCounts.set(s.handleNormalized, (activeCounts.get(s.handleNormalized) ?? 0) + 1);
    }
    const members: WorkspaceMemberSummary[] = Array.from(burnerAccounts.values()).map((acc) => ({
      handle: acc.handleDisplay,
      role: acc.role,
      createdAt: new Date(acc.createdAt).toISOString(),
      policyAcceptedAt: acc.policyAcceptedAt,
      activeSessions: activeCounts.get(acc.handleNormalized) ?? 0,
    }));
    const sealed = sealPayloadAes256({members}, session.transportKey);
    res.json({sealed});
  });

  app.post('/api/workspace/members/role', (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;
    if (session.role !== 'admin') {
      recordAuditEvent({actor: session.handleDisplay, role: session.role, action: 'workspace.role_update', outcome: 'denied', clientIp: getClientIpSafe(req)});
      res.status(403).json({error: 'Admin role required to modify member roles.'});
      return;
    }
    const targetHandle = typeof req.body?.handle === 'string' ? req.body.handle.trim().toLowerCase() : '';
    const nextRole = req.body?.role;
    if (!targetHandle || (nextRole !== 'admin' && nextRole !== 'analyst' && nextRole !== 'viewer')) {
      res.status(400).json({error: 'Valid handle and role (admin, analyst, viewer) required.'});
      return;
    }
    const targetAcc = burnerAccounts.get(targetHandle);
    if (!targetAcc) {
      res.status(404).json({error: 'Workspace member not found.'});
      return;
    }
    if (targetHandle === session.handleNormalized && nextRole !== 'admin') {
      res.status(400).json({error: 'Admins cannot demote themselves while holding the active session.'});
      return;
    }
    targetAcc.role = nextRole;
    for (const s of burnerSessions.values()) {
      if (s.handleNormalized === targetHandle) {
        s.role = nextRole;
      }
    }
    recordAuditEvent({
      actor: session.handleDisplay,
      role: session.role,
      action: 'workspace.role_update',
      targetSummary: `${targetAcc.handleDisplay} -> ${nextRole}`,
      outcome: 'success',
      clientIp: getClientIpSafe(req),
    });
    const sealed = sealPayloadAes256({handle: targetAcc.handleDisplay, role: targetAcc.role}, session.transportKey);
    res.json({sealed});
  });

  app.post('/api/osint/trace-headers', async (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;

    try {
      const rawHeaders: string =
        typeof req.body?.rawHeaders === 'string' ? req.body.rawHeaders : '';
      if (!rawHeaders.trim() || rawHeaders.length > 100_000) {
        res.status(400).json({error: 'Provide raw email headers (up to 100 KB).'});
        return;
      }

      const unfolded = rawHeaders.replace(/\r?\n[ \t]+/g, ' ');
      const lines = unfolded.split(/\r?\n/);
      const getHeader = (name: string) => {
        const prefix = `${name.toLowerCase()}:`;
        const match = lines.find((l) => l.toLowerCase().startsWith(prefix));
        return match ? match.slice(prefix.length).trim() : undefined;
      };

      const from = getHeader('from');
      const returnPath = getHeader('return-path');
      const authenticationResults = getHeader('authentication-results');
      const xOrig = getHeader('x-originating-ip') ?? getHeader('x-sender-ip');

      const ipv4Matches = (text: string) => text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
      const candidateEntries: Array<{ip: string; isExplicitClient: boolean; rawHopSnippet: string}> = [];
      const seenIps = new Set<string>();

      const pushIp = (ip: string, isExplicitClient: boolean, rawHopSnippet: string) => {
        if (net.isIP(ip) === 0 || isPrivateOrReservedIp(ip) || seenIps.has(ip)) return;
        seenIps.add(ip);
        candidateEntries.push({ip, isExplicitClient, rawHopSnippet: rawHopSnippet.slice(0, 220)});
      };

      if (xOrig) {
        for (const ip of ipv4Matches(xOrig)) {
          pushIp(ip, true, `X-Originating-IP: ${xOrig}`);
        }
      }
      if (authenticationResults) {
        const clientIpMatch = authenticationResults.match(/(?:client-ip|sender ip is)=([0-9a-fA-F.:]+)/i);
        if (clientIpMatch?.[1]) {
          pushIp(clientIpMatch[1], true, `Authentication-Results: ${authenticationResults}`);
        }
      }

      const receivedLines = lines.filter((l) => l.toLowerCase().startsWith('received:'));
      receivedLines.reverse().forEach((line) => {
        const val = line.slice('received:'.length).trim();
        for (const ip of ipv4Matches(val)) {
          pushIp(ip, false, val);
        }
      });

      const capped = candidateEntries.slice(0, 6);
      const tracedHops: EmailHeaderHopTrace[] = await Promise.all(
        capped.map(async (entry): Promise<EmailHeaderHopTrace> => {
          const [geoRes, rdapRes] = await Promise.allSettled([
            lookupGeoIp(entry.ip),
            lookupRdapIp(entry.ip),
          ]);
          const geoIp = geoRes.status === 'fulfilled' ? geoRes.value : undefined;
          const rdap = rdapRes.status === 'fulfilled' ? rdapRes.value : undefined;
          const ptr = (geoIp?.reverseDns ?? '').toLowerCase();
          const org = (geoIp?.org ?? geoIp?.isp ?? '').toLowerCase();
          const isGoogleRelay =
            ptr.endsWith('.google.com') ||
            ptr.endsWith('.1e100.net') ||
            geoIp?.asn === 'AS15169' ||
            org.includes('google');

          const role: EmailHeaderHopTrace['role'] = isGoogleRelay
            ? 'Google / Gmail Outbound Relay'
            : entry.isExplicitClient
              ? 'External / Client Relay'
              : 'Mail Gateway Hop';

          return {
            ip: entry.ip,
            role,
            geoIp,
            cidr: rdap?.cidr,
            rawHopSnippet: entry.rawHopSnippet,
          };
        })
      );

      const hasGoogleRelay = tracedHops.some((h) => h.role === 'Google / Gmail Outbound Relay');
      const hasExternalClient = tracedHops.some((h) => h.role === 'External / Client Relay');
      const gmailStrippedNote =
        hasGoogleRelay && !hasExternalClient
          ? 'Google / Gmail outbound relay detected: Gmail strips the sender’s personal home/device IP from standard webmail headers, so the earliest visible IP is Google’s outbound mail server.'
          : undefined;

      const payload: HeaderTraceResponse = {
        from,
        returnPath,
        authenticationResults,
        gmailStrippedNote,
        hops: tracedHops,
      };
      const sealed = sealPayloadAes256(payload, session.transportKey);
      res.json({sealed});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to trace email headers.';
      res.status(400).json({error: message});
    }
  });

  app.get('/api/osint/my-ip', async (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;

    try {
      const headerCandidates: string[] = [];
      for (const hdr of ['cf-connecting-ip', 'true-client-ip', 'x-client-ip', 'x-real-ip']) {
        const val = req.headers[hdr];
        if (typeof val === 'string' && val.trim()) {
          headerCandidates.push(val.trim());
        }
      }
      if (typeof req.headers['x-forwarded-for'] === 'string') {
        for (const entry of req.headers['x-forwarded-for'].split(',')) {
          const cleaned = entry.replace(/^::ffff:/, '').trim();
          if (cleaned) headerCandidates.push(cleaned);
        }
      }
      const sockAddr = (req.socket.remoteAddress ?? '').replace(/^::ffff:/, '').trim();
      const firstPublicClientIp = headerCandidates.find(
        (candidate) => net.isIP(candidate) !== 0 && !isPrivateOrReservedIp(candidate)
      );

      let ip = firstPublicClientIp || (net.isIP(sockAddr) !== 0 && !isPrivateOrReservedIp(sockAddr) ? sockAddr : '');
      let observationSource: MyIpTelemetry['observationSource'] = 'Client Request Header';

      if (!ip) {
        const ipify = await fetchJsonWithTimeout<{ip?: string}>('https://api.ipify.org?format=json');
        if (ipify?.ip && net.isIP(ipify.ip) !== 0 && !isPrivateOrReservedIp(ipify.ip)) {
          ip = ipify.ip;
          observationSource = 'Server Public Egress';
        }
      }

      if (!ip || net.isIP(ip) === 0 || isPrivateOrReservedIp(ip)) {
        res.status(400).json({error: 'Unable to determine a public IP address.'});
        return;
      }

      const [geoSettled, rdapSettled] = await Promise.allSettled([
        lookupGeoIp(ip),
        lookupRdapIp(ip),
      ]);
      const geoIp = geoSettled.status === 'fulfilled' ? geoSettled.value : undefined;
      const rdap = rdapSettled.status === 'fulfilled' ? rdapSettled.value : undefined;
      const ipOsint = await lookupIpOsint(ip, geoIp);

      const telemetry: MyIpTelemetry = {
        ip,
        observationSource,
        geoIp,
        ipOsint,
        rdap,
        checkedAt: new Date().toISOString(),
      };
      const sealed = sealPayloadAes256(telemetry, session.transportKey);
      res.json({sealed});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to inspect public IP.';
      res.status(400).json({error: message});
    }
  });

  app.post('/api/osint/face-search', async (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;
    if (!enforceAiCostQuota(session.handleNormalized, res).allowed) return;
    incrementUsageCounter(session.handleNormalized, 'faceSearches');
    recordAuditEvent({actor: session.handleDisplay, role: session.role, action: 'face.search', targetSummary: typeof req.body?.query === 'string' ? req.body.query.slice(0, 60) : '', outcome: 'success', clientIp: getClientIpSafe(req)});

    try {
      const query = typeof req.body?.query === 'string' ? req.body.query.trim() : '';
      const fileName = typeof req.body?.fileName === 'string' ? req.body.fileName.trim() : 'photo.jpg';
      if (!query || query.length < 2 || query.length > 200) {
        res.status(400).json({error: 'Provide a visual subject name, handle, or clue to search.'});
        return;
      }

      const searchResult = await searchFaceAndSubjectAcrossWeb({
        faces: [
          {
            id: 'manual-face-query',
            label: query,
            confidence: 'medium',
            reverseSearchLinks: generateReverseFaceSearchLinks(),
          },
        ],
        targets: [
          {
            value: query,
            type: detectTargetType(query),
            reason: 'Subject face/keyword search',
            confidence: 'high',
            sourceFile: fileName,
          },
        ],
        locationClues: [],
        fileName,
      });

      const payload = {
        pulledResults: searchResult.faces[0]?.pulledResults ?? [],
        searchQueriesUsed: searchResult.faces[0]?.searchQueriesUsed ?? [query],
      };
      const sealed = sealPayloadAes256(payload, session.transportKey);
      res.json({sealed});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Face search failed.';
      res.status(400).json({error: message});
    }
  });

  app.get('/api/osint/threat-intel', async (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;

    try {
      const query = typeof req.query?.query === 'string' ? req.query.query.trim().slice(0, 120) : '';
      const feed = typeof req.query?.feed === 'string' ? req.query.feed.trim().slice(0, 60) : 'all';
      const limitRaw = typeof req.query?.limit === 'string' ? Number(req.query.limit) : 60;
      const limit = Number.isFinite(limitRaw) ? limitRaw : 60;

      const catalog = await getLiveThreatFeedCatalog({query, feed, limit});
      const sealed = sealPayloadAes256(catalog, session.transportKey);
      res.json({sealed});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to load live threat feeds.';
      res.status(400).json({error: message});
    }
  });

  app.post('/api/osint/threat-intel', async (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;

    try {
      const ips: string[] = Array.isArray(req.body?.ips)
        ? req.body.ips.filter((x: unknown): x is string => typeof x === 'string')
        : [];
      const domains: string[] = Array.isArray(req.body?.domains)
        ? req.body.domains.filter((x: unknown): x is string => typeof x === 'string')
        : [];
      const urls: string[] = Array.isArray(req.body?.urls)
        ? req.body.urls.filter((x: unknown): x is string => typeof x === 'string')
        : [];
      const hashes: string[] = Array.isArray(req.body?.hashes)
        ? req.body.hashes.filter((x: unknown): x is string => typeof x === 'string')
        : [];
      const cves: string[] = Array.isArray(req.body?.cves)
        ? req.body.cves.filter((x: unknown): x is string => typeof x === 'string')
        : [];

      const rawIndicators: string[] = Array.isArray(req.body?.indicators)
        ? req.body.indicators.filter((x: unknown): x is string => typeof x === 'string')
        : typeof req.body?.text === 'string'
          ? req.body.text.split(/[\s,;]+/).filter(Boolean)
          : [];

      for (const raw of rawIndicators.slice(0, 40)) {
        const v = raw.trim();
        if (!v) continue;
        if (net.isIP(v) !== 0 && !isPrivateOrReservedIp(v)) {
          ips.push(v);
        } else if (/^CVE-\d{4}-\d{4,}$/i.test(v)) {
          cves.push(v.toUpperCase());
        } else if (/^https?:\/\//i.test(v)) {
          urls.push(v);
          try {
            const host = new URL(v).hostname;
            if (host && !isBlockedHostname(host)) domains.push(host);
          } catch {
            // ignore
          }
        } else if (/^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/.test(v)) {
          hashes.push(v.toLowerCase());
        } else if (DOMAIN_REGEX.test(v) && !isBlockedHostname(v)) {
          domains.push(v.toLowerCase());
        }
      }

      if (ips.length + domains.length + urls.length + hashes.length + cves.length === 0) {
        res.status(400).json({
          error: 'Provide at least one public IP, domain, URL, MD5/SHA-256 hash, or CVE to correlate.',
        });
        return;
      }

      const report = await correlateIocsWithThreatFeeds({ips, domains, urls, hashes, cves});
      const sealed = sealPayloadAes256(report, session.transportKey);
      res.json({sealed});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Threat feed correlation failed.';
      res.status(400).json({error: message});
    }
  });

  app.post('/api/osint/global-research', async (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;

    try {
      const query = typeof req.body?.query === 'string' ? req.body.query.trim() : '';
      const rawSector = typeof req.body?.sector === 'string' ? req.body.sector : 'all';
      if (!query || query.length < 2 || query.length > 200) {
        res.status(400).json({error: 'Provide a research query between 2 and 200 characters.'});
        return;
      }
      const validSectors: Array<GlobalSectorId | 'all'> = [
        'all',
        'organizations',
        'economics',
        'businesses',
        'technology',
        'cybersecurity',
        'geographic',
      ];
      const sector = validSectors.includes(rawSector as GlobalSectorId | 'all')
        ? (rawSector as GlobalSectorId | 'all')
        : 'all';

      const data = await runGlobalSectorResearch({
        query,
        sector,
        aiClient: getGeminiClient(),
      });
      const sealed = sealPayloadAes256(data, session.transportKey);
      res.json({sealed});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Global sector research failed.';
      res.status(400).json({error: message});
    }
  });

  app.post('/api/osint/geo-overwatch', async (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;

    try {
      const rawLat = req.body?.lat;
      const rawLng = req.body?.lng;
      const rawQuery = typeof req.body?.query === 'string' ? req.body.query.trim().slice(0, 140) : '';
      const label = typeof req.body?.label === 'string' ? req.body.label.trim().slice(0, 160) : '';
      const source = typeof req.body?.source === 'string' ? req.body.source.trim().slice(0, 120) : '';
      const rawRadius = typeof req.body?.radiusKm === 'number' ? req.body.radiusKm : 5;
      const radiusKm = Number.isFinite(rawRadius) ? Math.min(25, Math.max(0.5, rawRadius)) : 5;

      let lat = typeof rawLat === 'number' ? rawLat : Number.NaN;
      let lng = typeof rawLng === 'number' ? rawLng : Number.NaN;
      let resolvedLabel = label;
      let resolvedSource = source;

      if ((!Number.isFinite(lat) || !Number.isFinite(lng)) && rawQuery) {
        const geo = await geocodePlaceName(rawQuery);
        if (!geo) {
          res.status(404).json({error: `Could not resolve coordinates for "${rawQuery}".`});
          return;
        }
        lat = geo.latitude;
        lng = geo.longitude;
        resolvedLabel = resolvedLabel || geo.resolvedAddress || rawQuery;
        resolvedSource = resolvedSource || `Location Query (${rawQuery})`;
      }

      if (
        !Number.isFinite(lat) ||
        !Number.isFinite(lng) ||
        Math.abs(lat) > 90 ||
        Math.abs(lng) > 180
      ) {
        res.status(400).json({
          error: 'Provide valid latitude/longitude coordinates or a city/address to monitor.',
        });
        return;
      }

      const report = await runGeoOverwatch({
        lat,
        lng,
        label: resolvedLabel,
        source: resolvedSource,
        radiusKm,
        aiClient: getGeminiClient(),
      });
      const sealed = sealPayloadAes256(report, session.transportKey);
      res.json({sealed});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Camera and satellite monitor scan failed.';
      res.status(400).json({error: message});
    }
  });

  // =============================================================
  // FINDME CENTRAL GEOSPATIAL ENGINE API (DIRECTIVE 13)
  // =============================================================

  // POST /api/geo/events - Ingest, validate and store location events
  app.post('/api/geo/events', async (req: Request, res: Response) => {
    try {
      const session = verifyBearerToken(req.headers.authorization);
      const body = req.body || {};
      const ownerId = session?.handleNormalized || (typeof body.owner_id === 'string' ? body.owner_id : 'anonymous');
      
      // Auto-register device if needed
      if (body.device_id && body.source === 'device_gps') {
        geoEngine.registerDevice(body.device_id, ownerId, typeof body.device_name === 'string' ? body.device_name : 'Browser GPS');
        if (body.consent_status === 'authorized' || body.consentGranted) {
          geoEngine.startSharing(body.device_id, ownerId, 120);
        }
      }

      const result = geoEngine.ingestEvent({
        event_id: typeof body.event_id === 'string' ? body.event_id : undefined,
        entity_id: typeof body.entity_id === 'string' ? body.entity_id : `entity-${ownerId}`,
        device_id: typeof body.device_id === 'string' ? body.device_id : `dev-${ownerId}`,
        source: body.source || 'user_share',
        source_provider: typeof body.source_provider === 'string' ? body.source_provider : 'FindMe Ingestion Gateway',
        latitude: Number(body.latitude ?? body.lat),
        longitude: Number(body.longitude ?? body.lng),
        accuracy_meters: typeof body.accuracy_meters === 'number' ? body.accuracy_meters : typeof body.accuracyMeters === 'number' ? body.accuracyMeters : undefined,
        altitude_meters: typeof body.altitude_meters === 'number' ? body.altitude_meters : undefined,
        heading_deg: typeof body.heading_deg === 'number' ? body.heading_deg : undefined,
        speed_mps: typeof body.speed_mps === 'number' ? body.speed_mps : undefined,
        source_timestamp: typeof body.source_timestamp === 'string' ? body.source_timestamp : new Date().toISOString(),
        verification_status: body.verification_status,
        consent_status: body.consent_status || (body.consentGranted ? 'authorized' : undefined),
        metadata: typeof body.metadata === 'object' && body.metadata ? body.metadata : {},
      });

      if (!result.success) {
        res.status(400).json({error: result.error});
        return;
      }

      if (session) {
        const sealed = sealPayloadAes256(result.event, session.transportKey);
        res.status(201).json({ok: true, event: result.event, sealed});
      } else {
        res.status(201).json({ok: true, event: result.event});
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Event ingestion failed.';
      res.status(400).json({error: message});
    }
  });

  // GET /api/geo/entities - List all tracked entities and latest locations
  app.get('/api/geo/entities', (_req: Request, res: Response) => {
    const entities = geoEngine.getEntities();
    res.json({entities});
  });

  // GET /api/geo/entities/:id/location - Return latest location for entity
  app.get('/api/geo/entities/:id/location', (req: Request, res: Response) => {
    const location = geoEngine.getEntityLocation(req.params.id);
    if (!location) {
      res.status(404).json({error: `No location found for entity ${req.params.id}`});
      return;
    }
    res.json({entity_id: req.params.id, location});
  });

  // GET /api/geo/entities/:id/history - Return historical location timeline
  app.get('/api/geo/entities/:id/history', (req: Request, res: Response) => {
    const limit = Number(req.query.limit) || 50;
    const history = geoEngine.getEntityHistory(req.params.id, limit);
    res.json({entity_id: req.params.id, count: history.length, history});
  });

  // POST /api/geo/devices/register - Register device for tracking
  app.post('/api/geo/devices/register', (req: Request, res: Response) => {
    const session = verifyBearerToken(req.headers.authorization);
    const deviceId = typeof req.body?.device_id === 'string' ? req.body.device_id.trim() : '';
    const ownerId = session?.handleNormalized || (typeof req.body?.owner_id === 'string' ? req.body.owner_id.trim() : 'anonymous');
    const deviceName = typeof req.body?.device_name === 'string' ? req.body.device_name.trim() : `Device-${deviceId.slice(0, 6)}`;

    if (!deviceId) {
      res.status(400).json({error: 'device_id is required'});
      return;
    }
    const device = geoEngine.registerDevice(deviceId, ownerId, deviceName);
    res.json({ok: true, device});
  });

  // POST /api/geo/sharing/start - Authorize location sharing session
  app.post('/api/geo/sharing/start', (req: Request, res: Response) => {
    const session = verifyBearerToken(req.headers.authorization);
    const deviceId = typeof req.body?.device_id === 'string' ? req.body.device_id.trim() : '';
    const ownerId = session?.handleNormalized || (typeof req.body?.owner_id === 'string' ? req.body.owner_id.trim() : 'anonymous');
    const duration = typeof req.body?.duration_minutes === 'number' ? req.body.duration_minutes : 60;

    if (!deviceId) {
      res.status(400).json({error: 'device_id is required'});
      return;
    }
    const outcome = geoEngine.startSharing(deviceId, ownerId, duration);
    if (!outcome.success) {
      res.status(400).json({error: outcome.error});
      return;
    }
    res.json({ok: true, device_id: deviceId, expires_at: outcome.expiresAt});
  });

  // POST /api/geo/sharing/stop - Revoke location sharing session
  app.post('/api/geo/sharing/stop', (req: Request, res: Response) => {
    const session = verifyBearerToken(req.headers.authorization);
    const deviceId = typeof req.body?.device_id === 'string' ? req.body.device_id.trim() : '';
    const ownerId = session?.handleNormalized || (typeof req.body?.owner_id === 'string' ? req.body.owner_id.trim() : 'anonymous');

    if (!deviceId) {
      res.status(400).json({error: 'device_id is required'});
      return;
    }
    const outcome = geoEngine.stopSharing(deviceId, ownerId);
    if (!outcome.success) {
      res.status(400).json({error: outcome.error});
      return;
    }
    res.json({ok: true, revoked_device_id: deviceId});
  });

  // GET /api/geo/sources - Provider connection health
  app.get('/api/geo/sources', (_req: Request, res: Response) => {
    res.json({sources: geoEngine.getSourceStatuses()});
  });

  // GET /api/geo/health - GeoEngine system health
  app.get('/api/geo/health', (_req: Request, res: Response) => {
    res.json({ok: true, ...geoEngine.getHealth()});
  });

  // GET /api/geo/events/stream - Real-time Server-Sent Events (SSE) pipeline
  app.get('/api/geo/events/stream', (req: Request, res: Response) => {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    res.write('event: ready\ndata: {"status":"connected","engine":"FindMeGeoEngine"}\n\n');

    // Send latest known events initially
    const latest = geoEngine.getAllLatestEvents();
    if (latest.length > 0) {
      res.write(`event: snapshot\ndata: ${JSON.stringify({events: latest})}\n\n`);
    }

    const unsubscribe = geoEngine.subscribe((event) => {
      res.write(`event: location\ndata: ${JSON.stringify(event)}\n\n`);
    });

    const keepAlive = setInterval(() => {
      res.write(': keepalive\n\n');
    }, 20000);

    req.on('close', () => {
      clearInterval(keepAlive);
      unsubscribe();
    });
  });

  // Inbuilt 24/7 Secure IP Geolocator endpoint (supports public IPv4/IPv6, domains, or URLs)
  app.post('/api/geo/ip-lookup', async (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;
    incrementUsageCounter(session.handleNormalized, 'ipLookups');
    recordAuditEvent({actor: session.handleDisplay, role: session.role, action: 'geo.ip_lookup', targetSummary: typeof req.body?.query === 'string' ? req.body.query.slice(0, 80) : '', outcome: 'success', clientIp: getClientIpSafe(req)});

    try {
      const query = typeof req.body?.query === 'string' ? req.body.query.trim() : '';
      if (!query) {
        res.status(400).json({error: 'Provide a public IP address, domain, or URL to geolocate.'});
        return;
      }

      const lookup = await resolveTargetIpGeolocationSecure(query);

      if (typeof lookup.geoIp.latitude === 'number' && typeof lookup.geoIp.longitude === 'number') {
        geoEngine.ingestIpLocation({
          entityId: `ip-lookup-${lookup.resolvedIp}`,
          ip: lookup.resolvedIp,
          lat: lookup.geoIp.latitude,
          lng: lookup.geoIp.longitude,
          city: lookup.geoIp.city,
          country: lookup.geoIp.country,
          org: lookup.geoIp.org ?? lookup.geoIp.isp,
        });
      }

      const sealed = sealPayloadAes256(lookup, session.transportKey);
      res.json({ok: true, sealed});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Secure IP geolocation lookup failed.';
      res.status(400).json({error: message});
    }
  });

  // Consent-based Live Location Sharing & Authorized Sessions
  app.post('/api/geo/share-location', async (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;

    try {
      const consent = Boolean(req.body?.consentGranted);
      const lat = Number(req.body?.lat);
      const lng = Number(req.body?.lng);
      const accuracyMeters = typeof req.body?.accuracyMeters === 'number' ? req.body.accuracyMeters : undefined;
      const displayName = typeof req.body?.displayName === 'string' ? req.body.displayName.trim().slice(0, 80) : session.handleDisplay;
      const sessionId = typeof req.body?.sessionId === 'string' && req.body.sessionId.trim() ? req.body.sessionId.trim() : `session-${session.handleNormalized}`;

      if (!consent) {
        res.status(400).json({error: 'Explicit user consent is required to share GPS location.'});
        return;
      }

      geoEngine.registerDevice(sessionId, session.handleNormalized, displayName);
      geoEngine.startSharing(sessionId, session.handleNormalized, 60);

      const result = geoEngine.ingestDeviceGps({
        deviceId: sessionId,
        ownerId: session.handleNormalized,
        lat,
        lng,
        accuracy: accuracyMeters,
        displayName,
      });

      if (!result.success) {
        res.status(400).json({error: result.error});
        return;
      }

      const sealed = sealPayloadAes256(result.event, session.transportKey);
      res.json({ok: true, event: result.event, sealed});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Location sharing update failed.';
      res.status(400).json({error: message});
    }
  });

  app.get('/api/geo/sessions', async (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;

    try {
      const events = geoEngine
        .getAllLatestEvents()
        .filter(
          (e) =>
            (e.source === 'device_gps' || e.source === 'user_share') &&
            e.consent_status === 'authorized'
        );

      const seenSessionIds = new Set<string>();
      const sessions = [];
      for (const e of events) {
        const sid = e.device_id || e.entity_id;
        if (seenSessionIds.has(sid)) continue;
        seenSessionIds.add(sid);
        sessions.push({
          sessionId: sid,
          userId: e.entity_id,
          displayName: typeof e.metadata?.display_name === 'string' ? e.metadata.display_name : e.entity_id,
          lat: e.latitude,
          lng: e.longitude,
          accuracyMeters: e.accuracy_meters ?? undefined,
          capturedAt: e.source_timestamp,
          expiresAt: new Date(Date.parse(e.received_timestamp) + 30 * 60 * 1000).toISOString(),
          status: e.freshness_status === 'current' ? ('live' as const) : ('stale' as const),
          consentGranted: e.consent_status === 'authorized',
        });
      }

      const sealed = sealPayloadAes256({sessions}, session.transportKey);
      res.json({sessions, sealed});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not retrieve location sessions.';
      res.status(400).json({error: message});
    }
  });

  app.post('/api/geo/revoke-session', async (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;

    try {
      const sessionId = typeof req.body?.sessionId === 'string' ? req.body.sessionId.trim() : '';
      if (sessionId) {
        geoEngine.stopSharing(sessionId, session.handleNormalized);
      }
      const sealed = sealPayloadAes256({ok: true, revokedSessionId: sessionId}, session.transportKey);
      res.json({ok: true, revokedSessionId: sessionId, sealed});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not revoke session.';
      res.status(400).json({error: message});
    }
  });

  // Open-Source Public Environment Feeds (USGS, NASA EONET, NOAA, Open-Meteo, OpenSky, CelesTrak, OSM)
  app.get('/api/geo/environment', async (req: Request, res: Response) => {
    try {
      const lat = Number(req.query.lat ?? 51.5074);
      const lng = Number(req.query.lng ?? -0.1278);
      const radiusKm = Number(req.query.radiusKm ?? 25);
      const bundle = await getPublicEnvironmentBundle({lat, lng, radiusKm});

      for (const eq of bundle.earthquakes.slice(0, 20)) {
        geoEngine.ingestEvent({
          entity_id: `usgs-eq-${eq.id}`,
          device_id: 'usgs-seismic-network',
          source: 'earthquake_usgs',
          source_provider: 'USGS Earthquake Hazards Program (Public)',
          latitude: eq.lat,
          longitude: eq.lng,
          source_timestamp: eq.time,
          metadata: {
            magnitude: eq.mag,
            place: eq.place,
            depthKm: eq.depthKm,
            alert: eq.alert,
            tsunami: eq.tsunami,
          },
        });
      }

      for (const hz of bundle.hazards.slice(0, 20)) {
        geoEngine.ingestEvent({
          entity_id: `nasa-hz-${hz.id}`,
          device_id: 'nasa-eonet',
          source: 'hazard_eonet',
          source_provider: 'NASA Earth Observatory EONET (Public)',
          latitude: hz.lat,
          longitude: hz.lng,
          source_timestamp: hz.date,
          metadata: {
            title: hz.title,
            category: hz.category,
            source: hz.source,
            url: hz.url,
          },
        });
      }

      for (const w of bundle.weatherAlerts.slice(0, 15)) {
        geoEngine.ingestEvent({
          entity_id: `noaa-alert-${w.id}`,
          device_id: 'noaa-nws-alerts',
          source: 'weather_noaa',
          source_provider: 'NOAA National Weather Service (Public)',
          latitude: w.lat,
          longitude: w.lng,
          source_timestamp: w.effective,
          metadata: {
            event: w.event,
            severity: w.severity,
            urgency: w.urgency,
            headline: w.headline,
            areaDesc: w.areaDesc,
          },
        });
      }

      res.json(bundle);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not retrieve public environment telemetry.';
      res.status(500).json({error: message});
    }
  });

  app.get('/api/geo/earthquakes', async (_req: Request, res: Response) => {
    try {
      const result = await fetchUsgsEarthquakes();
      res.json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'USGS earthquake fetch failed.';
      res.status(500).json({error: message});
    }
  });

  app.get('/api/geo/hazards', async (_req: Request, res: Response) => {
    try {
      const result = await fetchNasaEonetHazards();
      res.json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'NASA EONET hazard fetch failed.';
      res.status(500).json({error: message});
    }
  });

  app.get('/api/geo/weather-alerts', async (_req: Request, res: Response) => {
    try {
      const result = await fetchNoaaWeatherAlerts();
      res.json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'NOAA weather alert fetch failed.';
      res.status(500).json({error: message});
    }
  });

  app.get('/api/geo/weather', async (req: Request, res: Response) => {
    try {
      const lat = Number(req.query.lat ?? 51.5074);
      const lng = Number(req.query.lng ?? -0.1278);
      const result = await fetchOpenMeteoWeather(lat, lng);
      res.json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Open-Meteo weather fetch failed.';
      res.status(500).json({error: message});
    }
  });

  app.post('/api/osint/activity-watch', async (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;

    try {
      const rawTargets = Array.isArray(req.body?.targets)
        ? (req.body.targets as ActivityWatchTarget[])
        : [];
      if (rawTargets.length === 0) {
        res.status(400).json({error: 'Select or add at least one public social handle to watch.'});
        return;
      }
      const previousSnapshots =
        req.body?.previousSnapshots && typeof req.body.previousSnapshots === 'object'
          ? (req.body.previousSnapshots as Record<string, ActivitySnapshot>)
          : undefined;

      const report = await runActivityWatchCheck({
        targets: rawTargets,
        previousSnapshots,
      });
      const sealed = sealPayloadAes256(report, session.transportKey);
      res.json({sealed});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Public activity watch check failed.';
      res.status(400).json({error: message});
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const viteReady = import('vite').then(({createServer: createViteServer}) =>
      createViteServer({
        server: {
          middlewareMode: true,
          allowedHosts: true,
        },
        appType: 'spa',
      })
    );
    viteReady.catch((err) => {
      console.error('Failed to initialize Vite dev middleware:', err);
    });
    app.use((req, res, next) => {
      viteReady
        .then((vite) => vite.middlewares(req, res, next))
        .catch(next);
    });
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, HOST, () => {
    console.log(`FindMe running on http://${HOST}:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start FindMe server:', err);
  process.exit(1);
});
