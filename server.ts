import 'dotenv/config';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {GoogleGenAI, ThinkingLevel, Type} from '@google/genai';
import express, {type Request, type Response} from 'express';
import type {
  DiscoveredSiteMatch,
  DnsRecordItem,
  EmailHeaderHopTrace,
  EmailIntelSummary,
  ExtractedFileTarget,
  FileAnalysisResult,
  FileLocationClue,
  GeoIpSummary,
  GlobalSectorId,
  HashIntelSummary,
  HeaderTraceResponse,
  HttpSurfaceSummary,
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
  SubdomainRecord,
  SubjectPortrait,
  TargetType,
  ThreatAssessment,
  MultiHopNode,
  TransactionIntel,
  UsernameLocationClue,
  WaybackSummary,
  WebMentionItem,
} from './src/types/osint.ts';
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

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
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

async function probeHttpSurface(targetUrl: string): Promise<HttpSurfaceSummary | undefined> {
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
      while (html.length < 24000) {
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

interface CheckUsernameIoItem {
  id: string;
  name: string;
  category?: string;
  status: 'taken' | 'available' | 'check_link' | 'invalid' | string;
  profileUrl: string | null;
  provider?: string;
}

interface CheckUsernameIoResponse {
  username?: string;
  totalPlatforms?: number;
  results?: CheckUsernameIoItem[];
}

const CHECKUSERNAME_ALLOWED_CATEGORIES = new Set<PlatformPresence['category']>([
  'Developer',
  'Social',
  'Gaming',
  'Community',
  'Identity',
  'Video',
  'Streaming',
  'Chat',
  'Professional',
  'Creator',
  'Publishing',
  'Audio',
  'Design',
  'Tech',
  'Fediverse',
  'Security',
]);

const DIRECT_TO_CHECKUSERNAME_ID: Record<string, string> = {
  GitHub: 'github',
  GitLab: 'gitlab',
  'Hacker News': 'hackernews',
  Reddit: 'reddit',
  'DEV Community': 'devto',
  Keybase: 'keybase',
  PyPI: 'pypi',
  'npm Registry': 'npm',
  'Docker Hub': 'dockerhub',
  'Mastodon.social': 'mastodon',
  YouTube: 'youtube',
  Linktree: 'linktree',
  Substack: 'sub_stack',
  Steam: 'steam',
  Instagram: 'instagram',
};

async function fetchCheckUsernameIo(encodedUsername: string): Promise<CheckUsernameIoItem[]> {
  try {
    const res = await fetch(`https://checkusername.io/api/social?username=${encodedUsername}`, {
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; FindMeOSINT/1.0)',
        Referer: 'https://checkusername.io/',
        Accept: 'application/json',
      },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!res.ok) return [];
    const data = (await res.json()) as CheckUsernameIoResponse;
    return Array.isArray(data.results) ? data.results : [];
  } catch {
    return [];
  }
}

async function lookupUsernamePlatforms(username: string): Promise<PlatformPresence[]> {
  if (!USERNAME_REGEX.test(username)) return [];
  const encoded = encodeURIComponent(username);

  const checkUsernamePromise = fetchCheckUsernameIo(encoded);

  const checks: Array<Promise<PlatformPresence>> = [
    // GitHub
    (async (): Promise<PlatformPresence> => {
      interface GhUser {
        login: string;
        name?: string;
        bio?: string;
        company?: string;
        location?: string;
        blog?: string;
        public_repos?: number;
        followers?: number;
        following?: number;
        created_at?: string;
        avatar_url?: string;
        html_url: string;
      }
      try {
        const res = await fetch(`https://api.github.com/users/${encoded}`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0', Accept: 'application/vnd.github+json'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'GitHub', category: 'Developer', status: 'not_found', url: `https://github.com/${encoded}`};
        }
        if (res.status === 403 || res.status === 429) {
          return {platform: 'GitHub', category: 'Developer', status: 'rate_limited', url: `https://github.com/${encoded}`};
        }
        if (!res.ok) {
          return {platform: 'GitHub', category: 'Developer', status: 'error', url: `https://github.com/${encoded}`};
        }
        const data = (await res.json()) as GhUser;
        return {
          platform: 'GitHub',
          category: 'Developer',
          status: 'found',
          url: data.html_url,
          avatarUrl: data.avatar_url,
          summary: [data.name, data.bio, data.location].filter(Boolean).join(' · ') || 'Active GitHub profile',
          metadata: {
            ...(data.name ? {Name: data.name} : {}),
            ...(data.company ? {Company: data.company} : {}),
            ...(data.location ? {Location: data.location} : {}),
            ...(data.blog ? {Website: data.blog} : {}),
            ...(data.bio ? {Bio: data.bio} : {}),
            Repos: data.public_repos ?? 0,
            Followers: data.followers ?? 0,
            Following: data.following ?? 0,
            ...(data.created_at ? {Joined: data.created_at.slice(0, 10)} : {}),
          },
        };
      } catch {
        return {platform: 'GitHub', category: 'Developer', status: 'error', url: `https://github.com/${encoded}`};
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
          return {platform: 'GitLab', category: 'Developer', status: 'error', url: `https://gitlab.com/${encoded}`};
        }
        const users = (await res.json()) as GlUser[];
        if (!Array.isArray(users) || users.length === 0) {
          return {platform: 'GitLab', category: 'Developer', status: 'not_found', url: `https://gitlab.com/${encoded}`};
        }
        const u = users[0];
        return {
          platform: 'GitLab',
          category: 'Developer',
          status: 'found',
          url: u.web_url,
          avatarUrl: u.avatar_url,
          summary: u.name ? `${u.name} (${u.state ?? 'active'})` : 'Active GitLab account',
          metadata: {
            ...(u.name ? {Name: u.name} : {}),
          },
        };
      } catch {
        return {platform: 'GitLab', category: 'Developer', status: 'error', url: `https://gitlab.com/${encoded}`};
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
          return {platform: 'Hacker News', category: 'Community', status: 'error', url: `https://news.ycombinator.com/user?id=${encoded}`};
        }
        const data = (await res.json()) as HnUser | null;
        if (!data) {
          return {platform: 'Hacker News', category: 'Community', status: 'not_found', url: `https://news.ycombinator.com/user?id=${encoded}`};
        }
        return {
          platform: 'Hacker News',
          category: 'Community',
          status: 'found',
          url: `https://news.ycombinator.com/user?id=${encoded}`,
          summary: `Karma ${data.karma ?? 0}${data.created ? ` · Joined ${new Date(data.created * 1000).toISOString().slice(0, 10)}` : ''}`,
          metadata: {
            Karma: data.karma ?? 0,
          },
        };
      } catch {
        return {platform: 'Hacker News', category: 'Community', status: 'error', url: `https://news.ycombinator.com/user?id=${encoded}`};
      }
    })(),

    // Reddit
    (async (): Promise<PlatformPresence> => {
      interface RedditAbout {
        data?: {
          name?: string;
          total_karma?: number;
          created_utc?: number;
          icon_img?: string;
          is_suspended?: boolean;
        };
      }
      try {
        const res = await fetch(`https://www.reddit.com/user/${encoded}/about.json`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'Reddit', category: 'Social', status: 'not_found', url: `https://www.reddit.com/user/${encoded}`};
        }
        if (res.status === 429 || res.status === 403) {
          return {platform: 'Reddit', category: 'Social', status: 'rate_limited', url: `https://www.reddit.com/user/${encoded}`};
        }
        if (!res.ok) {
          return {platform: 'Reddit', category: 'Social', status: 'error', url: `https://www.reddit.com/user/${encoded}`};
        }
        const body = (await res.json()) as RedditAbout;
        const d = body.data;
        if (!d) {
          return {platform: 'Reddit', category: 'Social', status: 'not_found', url: `https://www.reddit.com/user/${encoded}`};
        }
        return {
          platform: 'Reddit',
          category: 'Social',
          status: 'found',
          url: `https://www.reddit.com/user/${encoded}`,
          summary: d.is_suspended
            ? 'Account suspended'
            : `Total Karma ${d.total_karma ?? 0}${d.created_utc ? ` · Created ${new Date(d.created_utc * 1000).toISOString().slice(0, 10)}` : ''}`,
          metadata: {
            Karma: d.total_karma ?? 0,
          },
        };
      } catch {
        return {platform: 'Reddit', category: 'Social', status: 'error', url: `https://www.reddit.com/user/${encoded}`};
      }
    })(),

    // Dev.to
    (async (): Promise<PlatformPresence> => {
      interface DevToUser {
        username?: string;
        name?: string;
        summary?: string;
        location?: string;
        profile_image?: string;
        joined_at?: string;
      }
      try {
        const res = await fetch(`https://dev.to/api/users/by_username?url=${encoded}`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'DEV Community', category: 'Community', status: 'not_found', url: `https://dev.to/${encoded}`};
        }
        if (!res.ok) {
          return {platform: 'DEV Community', category: 'Community', status: 'error', url: `https://dev.to/${encoded}`};
        }
        interface DevToUserExtended extends DevToUser {
          website_url?: string;
        }
        const dev = (await res.json()) as DevToUserExtended;
        return {
          platform: 'DEV Community',
          category: 'Community',
          status: 'found',
          url: `https://dev.to/${encoded}`,
          avatarUrl: dev.profile_image,
          summary: [dev.name, dev.location, dev.summary].filter(Boolean).join(' · ') || 'Active DEV profile',
          metadata: {
            ...(dev.name ? {Name: dev.name} : {}),
            ...(dev.location ? {Location: dev.location} : {}),
            ...(dev.website_url ? {Website: dev.website_url} : {}),
            ...(dev.summary ? {Bio: dev.summary} : {}),
          },
        };
      } catch {
        return {platform: 'DEV Community', category: 'Community', status: 'error', url: `https://dev.to/${encoded}`};
      }
    })(),

    // Keybase
    (async (): Promise<PlatformPresence> => {
      interface KeybaseResp {
        them?: Array<{
          id?: string;
          basics?: {username?: string};
          profile?: {full_name?: string; location?: string; bio?: string};
        } | null>;
      }
      try {
        const res = await fetch(`https://keybase.io/_/api/1.0/user/lookup.json?usernames=${encoded}`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (!res.ok) {
          return {platform: 'Keybase', category: 'Identity', status: 'error', url: `https://keybase.io/${encoded}`};
        }
        const data = (await res.json()) as KeybaseResp;
        const user = data.them?.[0];
        if (!user) {
          return {platform: 'Keybase', category: 'Identity', status: 'not_found', url: `https://keybase.io/${encoded}`};
        }
        return {
          platform: 'Keybase',
          category: 'Identity',
          status: 'found',
          url: `https://keybase.io/${encoded}`,
          summary: [user.profile?.full_name, user.profile?.location, user.profile?.bio].filter(Boolean).join(' · ') || 'Verified Keybase identity',
          metadata: {
            ...(user.profile?.full_name ? {Name: user.profile.full_name} : {}),
            ...(user.profile?.location ? {Location: user.profile.location} : {}),
            ...(user.profile?.bio ? {Bio: user.profile.bio} : {}),
          },
        };
      } catch {
        return {platform: 'Keybase', category: 'Identity', status: 'error', url: `https://keybase.io/${encoded}`};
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
          return {platform: 'PyPI', category: 'Developer', status: 'not_found', url: `https://pypi.org/user/${encoded}/`};
        }
        if (res.status === 200) {
          const html = await res.text();
          if (html.includes(`<title>Profile of ${username}`) || html.includes('author-profile')) {
            return {platform: 'PyPI', category: 'Developer', status: 'found', url: `https://pypi.org/user/${encoded}/`, summary: 'Maintainer profile exists'};
          }
          if (html.includes('Page Not Found')) {
            return {platform: 'PyPI', category: 'Developer', status: 'not_found', url: `https://pypi.org/user/${encoded}/`};
          }
        }
        return {platform: 'PyPI', category: 'Developer', status: 'rate_limited', url: `https://pypi.org/user/${encoded}/`};
      } catch {
        return {platform: 'PyPI', category: 'Developer', status: 'error', url: `https://pypi.org/user/${encoded}/`};
      }
    })(),

    // npm
    (async (): Promise<PlatformPresence> => {
      interface NpmSearch {
        total?: number;
      }
      try {
        const res = await fetch(`https://registry.npmjs.org/-/v1/search?text=maintainer:${encoded}&size=1`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (!res.ok) {
          return {platform: 'npm Registry', category: 'Developer', status: 'error', url: `https://www.npmjs.com/~${encoded}`};
        }
        const data = (await res.json()) as NpmSearch;
        if ((data.total ?? 0) > 0) {
          return {
            platform: 'npm Registry',
            category: 'Developer',
            status: 'found',
            url: `https://www.npmjs.com/~${encoded}`,
            summary: `${data.total} published package(s)`,
            metadata: {Packages: data.total ?? 0},
          };
        }
        return {platform: 'npm Registry', category: 'Developer', status: 'not_found', url: `https://www.npmjs.com/~${encoded}`};
      } catch {
        return {platform: 'npm Registry', category: 'Developer', status: 'error', url: `https://www.npmjs.com/~${encoded}`};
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
          return {platform: 'Codeberg', category: 'Developer', status: 'not_found', url: `https://codeberg.org/${encoded}`};
        }
        if (!res.ok) {
          return {platform: 'Codeberg', category: 'Developer', status: 'error', url: `https://codeberg.org/${encoded}`};
        }
        const data = (await res.json()) as CodebergUser;
        return {
          platform: 'Codeberg',
          category: 'Developer',
          status: 'found',
          url: `https://codeberg.org/${encoded}`,
          avatarUrl: data.avatar_url,
          summary: [data.full_name, data.created ? `Joined ${data.created.slice(0, 10)}` : ''].filter(Boolean).join(' · ') || 'Active Codeberg user',
        };
      } catch {
        return {platform: 'Codeberg', category: 'Developer', status: 'error', url: `https://codeberg.org/${encoded}`};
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
          return {platform: 'Docker Hub', category: 'Developer', status: 'not_found', url: `https://hub.docker.com/u/${encoded}`};
        }
        if (!res.ok) {
          return {platform: 'Docker Hub', category: 'Developer', status: 'error', url: `https://hub.docker.com/u/${encoded}`};
        }
        const data = (await res.json()) as DockerUser;
        return {
          platform: 'Docker Hub',
          category: 'Developer',
          status: 'found',
          url: `https://hub.docker.com/u/${encoded}`,
          avatarUrl: data.gravatar_url,
          summary: [data.full_name, data.location, data.date_joined ? `Joined ${data.date_joined.slice(0, 10)}` : ''].filter(Boolean).join(' · ') || 'Active Docker Hub profile',
          metadata: {
            ...(data.full_name ? {Name: data.full_name} : {}),
            ...(data.location ? {Location: data.location} : {}),
          },
        };
      } catch {
        return {platform: 'Docker Hub', category: 'Developer', status: 'error', url: `https://hub.docker.com/u/${encoded}`};
      }
    })(),

    // Mastodon.social
    (async (): Promise<PlatformPresence> => {
      interface MastodonUser {
        display_name?: string;
        url?: string;
        avatar?: string;
        note?: string;
        followers_count?: number;
        statuses_count?: number;
        fields?: Array<{name?: string; value?: string}>;
      }
      try {
        const res = await fetch(`https://mastodon.social/api/v1/accounts/lookup?acct=${encoded}`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'Mastodon.social', category: 'Social', status: 'not_found', url: `https://mastodon.social/@${encoded}`};
        }
        if (!res.ok) {
          return {platform: 'Mastodon.social', category: 'Social', status: 'error', url: `https://mastodon.social/@${encoded}`};
        }
        const data = (await res.json()) as MastodonUser;
        const stripHtml = (s?: string) => (s ? s.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim() : '');
        const bioText = stripHtml(data.note);
        let fieldLocation = '';
        let fieldWebsite = '';
        for (const f of data.fields ?? []) {
          const fname = (f.name ?? '').toLowerCase();
          const fval = stripHtml(f.value);
          if (!fval) continue;
          if (!fieldLocation && /(location|city|country|based|from|place|where)/i.test(fname)) {
            fieldLocation = fval;
          }
          if (!fieldWebsite && /^https?:\/\//i.test(fval)) {
            fieldWebsite = fval;
          }
        }
        return {
          platform: 'Mastodon.social',
          category: 'Social',
          status: 'found',
          url: data.url ?? `https://mastodon.social/@${encoded}`,
          avatarUrl: data.avatar,
          summary: [data.display_name, fieldLocation, `${data.followers_count ?? 0} followers`, `${data.statuses_count ?? 0} posts`].filter(Boolean).join(' · '),
          metadata: {
            ...(data.display_name ? {Name: data.display_name} : {}),
            ...(fieldLocation ? {Location: fieldLocation} : {}),
            ...(fieldWebsite ? {Website: fieldWebsite} : {}),
            ...(bioText ? {Bio: bioText.slice(0, 220)} : {}),
            Followers: data.followers_count ?? 0,
          },
        };
      } catch {
        return {platform: 'Mastodon.social', category: 'Social', status: 'error', url: `https://mastodon.social/@${encoded}`};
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
          return {platform: 'Lichess', category: 'Community', status: 'not_found', url: `https://lichess.org/@/${encoded}`};
        }
        if (!res.ok) {
          return {platform: 'Lichess', category: 'Community', status: 'error', url: `https://lichess.org/@/${encoded}`};
        }
        const data = (await res.json()) as LichessUser;
        const locStr = [data.profile?.location, data.profile?.country].filter(Boolean).join(', ');
        return {
          platform: 'Lichess',
          category: 'Community',
          status: 'found',
          url: `https://lichess.org/@/${encoded}`,
          summary: [locStr, data.count?.all !== undefined ? `${data.count.all} games` : 'Active Lichess account'].filter(Boolean).join(' · '),
          metadata: {
            ...(locStr ? {Location: locStr} : {}),
            ...(data.profile?.bio ? {Bio: data.profile.bio.slice(0, 200)} : {}),
          },
        };
      } catch {
        return {platform: 'Lichess', category: 'Community', status: 'error', url: `https://lichess.org/@/${encoded}`};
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
          return {platform: 'Chess.com', category: 'Community', status: 'not_found', url: `https://www.chess.com/member/${encoded}`};
        }
        if (!res.ok) {
          return {platform: 'Chess.com', category: 'Community', status: 'error', url: `https://www.chess.com/member/${encoded}`};
        }
        const data = (await res.json()) as ChessUser;
        return {
          platform: 'Chess.com',
          category: 'Community',
          status: 'found',
          url: data.url ?? `https://www.chess.com/member/${encoded}`,
          avatarUrl: data.avatar,
          summary: [data.name, data.followers !== undefined ? `${data.followers} followers` : ''].filter(Boolean).join(' · ') || 'Active Chess.com player',
        };
      } catch {
        return {platform: 'Chess.com', category: 'Community', status: 'error', url: `https://www.chess.com/member/${encoded}`};
      }
    })(),
    // YouTube
    (async (): Promise<PlatformPresence> => {
      try {
        const res = await fetch(`https://www.youtube.com/@${encoded}`, {
          headers: {'User-Agent': 'Mozilla/5.0 (compatible; FindMeOSINT/1.0)'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'YouTube', category: 'Social', status: 'not_found', url: `https://www.youtube.com/@${encoded}`};
        }
        if (!res.ok) {
          return {platform: 'YouTube', category: 'Social', status: 'error', url: `https://www.youtube.com/@${encoded}`};
        }
        return {
          platform: 'YouTube',
          category: 'Social',
          status: 'found',
          url: `https://www.youtube.com/@${encoded}`,
          summary: `Active YouTube channel (@${username})`,
        };
      } catch {
        return {platform: 'YouTube', category: 'Social', status: 'error', url: `https://www.youtube.com/@${encoded}`};
      }
    })(),

    // Linktree
    (async (): Promise<PlatformPresence> => {
      try {
        const res = await fetch(`https://linktr.ee/${encoded}`, {
          headers: {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'Linktree', category: 'Social', status: 'not_found', url: `https://linktr.ee/${encoded}`};
        }
        if (!res.ok) {
          return {platform: 'Linktree', category: 'Social', status: 'error', url: `https://linktr.ee/${encoded}`};
        }
        const html = (await res.text()).slice(0, 48000);
        const titleMatch = html.match(/<title>([^<]{1,120})<\/title>/i)?.[1]?.trim();
        const descMatch =
          html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']{2,260})["']/i)?.[1]?.trim() ||
          html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']{2,260})["']/i)?.[1]?.trim();
        return {
          platform: 'Linktree',
          category: 'Social',
          status: 'found',
          url: `https://linktr.ee/${encoded}`,
          summary: descMatch || titleMatch || 'Public bio & link hub found',
          metadata: {
            ...(titleMatch ? {Name: titleMatch.replace(/\s*\|\s*Linktree.*$/i, '').trim()} : {}),
            ...(descMatch ? {Bio: descMatch} : {}),
          },
        };
      } catch {
        return {platform: 'Linktree', category: 'Social', status: 'error', url: `https://linktr.ee/${encoded}`};
      }
    })(),

    // Instagram public meta probe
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
          return {platform: 'Instagram', category: 'Social', status: 'not_found', url: profileUrl};
        }
        if (!res.ok) {
          return {platform: 'Instagram', category: 'Social', status: 'check_link', url: profileUrl};
        }
        const html = (await res.text()).slice(0, 60000);
        const ogTitle = html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']{2,180})["']/i)?.[1]?.trim();
        const ogDesc =
          html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']{2,300})["']/i)?.[1]?.trim() ||
          html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']{2,300})["']/i)?.[1]?.trim();
        const ogImg = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim();

        const looksLikeProfile =
          Boolean(ogTitle && ogTitle.toLowerCase().includes(username.toLowerCase())) ||
          Boolean(ogDesc && ogDesc.toLowerCase().includes(`@${username.toLowerCase()}`));
        if (!looksLikeProfile) {
          return {platform: 'Instagram', category: 'Social', status: 'check_link', url: profileUrl};
        }
        const cleanName = ogTitle?.replace(/\(@[^)]+\).*$/i, '').trim();
        return {
          platform: 'Instagram',
          category: 'Social',
          status: 'found',
          url: profileUrl,
          avatarUrl: ogImg && ogImg.startsWith('http') ? ogImg : undefined,
          summary: ogDesc || ogTitle || `Active Instagram (@${username})`,
          metadata: {
            ...(cleanName && cleanName.toLowerCase() !== 'instagram' ? {Name: cleanName} : {}),
            ...(ogDesc ? {Bio: ogDesc} : {}),
          },
        };
      } catch {
        return {platform: 'Instagram', category: 'Social', status: 'check_link', url: profileUrl};
      }
    })(),

    // Bluesky exact profile probe
    (async (): Promise<PlatformPresence> => {
      interface BskyProfile {
        handle?: string;
        displayName?: string;
        description?: string;
        avatar?: string;
        followersCount?: number;
      }
      const actor = username.includes('.') ? username : `${username}.bsky.social`;
      try {
        const res = await fetch(
          `https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=${encodeURIComponent(actor)}`,
          {headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'}, signal: AbortSignal.timeout(4500)}
        );
        if (!res.ok) {
          return {platform: 'Bluesky', category: 'Social', status: 'not_found', url: `https://bsky.app/profile/${encodeURIComponent(actor)}`};
        }
        const data = (await res.json()) as BskyProfile;
        return {
          platform: 'Bluesky',
          category: 'Social',
          status: 'found',
          url: `https://bsky.app/profile/${encodeURIComponent(data.handle || actor)}`,
          avatarUrl: data.avatar,
          summary: [data.displayName, data.description].filter(Boolean).join(' · ') || 'Active Bluesky profile',
          metadata: {
            ...(data.displayName ? {Name: data.displayName} : {}),
            ...(data.description ? {Bio: data.description.slice(0, 240)} : {}),
            ...(data.followersCount !== undefined ? {Followers: data.followersCount} : {}),
          },
        };
      } catch {
        return {platform: 'Bluesky', category: 'Social', status: 'error', url: `https://bsky.app/profile/${encodeURIComponent(actor)}`};
      }
    })(),

    // Substack
    (async (): Promise<PlatformPresence> => {
      if (!/^[a-zA-Z0-9-]{2,39}$/.test(username)) {
        return {platform: 'Substack', category: 'Social', status: 'not_found', url: `https://${encoded}.substack.com`};
      }
      try {
        const res = await fetch(`https://${encoded}.substack.com`, {
          headers: {'User-Agent': 'Mozilla/5.0 (compatible; FindMeOSINT/1.0)'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'Substack', category: 'Social', status: 'not_found', url: `https://${encoded}.substack.com`};
        }
        if (!res.ok) {
          return {platform: 'Substack', category: 'Social', status: 'error', url: `https://${encoded}.substack.com`};
        }
        return {
          platform: 'Substack',
          category: 'Social',
          status: 'found',
          url: `https://${encoded}.substack.com`,
          summary: 'Active Substack publication',
        };
      } catch {
        return {platform: 'Substack', category: 'Social', status: 'error', url: `https://${encoded}.substack.com`};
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
          return {platform: 'Steam', category: 'Gaming', status: 'error', url: `https://steamcommunity.com/id/${encoded}`};
        }
        const xml = await res.text();
        if (xml.includes('<error>') || !xml.includes('<steamID64>')) {
          return {platform: 'Steam', category: 'Gaming', status: 'not_found', url: `https://steamcommunity.com/id/${encoded}`};
        }
        const nameMatch = xml.match(/<steamID><!\[CDATA\[(.*?)\]\]><\/steamID>/)?.[1]?.trim();
        const realNameMatch = xml.match(/<realname><!\[CDATA\[(.*?)\]\]><\/realname>/)?.[1]?.trim();
        const locationMatch =
          xml.match(/<location><!\[CDATA\[(.*?)\]\]><\/location>/)?.[1]?.trim() ||
          xml.match(/<location>([^<]+)<\/location>/)?.[1]?.trim();
        const stateMatch = xml.match(/<onlineState>(.*?)<\/onlineState>/)?.[1]?.trim();
        const avatarMatch = xml.match(/<avatarFull><!\[CDATA\[(.*?)\]\]><\/avatarFull>/)?.[1]?.trim();
        return {
          platform: 'Steam',
          category: 'Gaming',
          status: 'found',
          url: `https://steamcommunity.com/id/${encoded}`,
          avatarUrl: avatarMatch,
          summary: [nameMatch, locationMatch, stateMatch].filter(Boolean).join(' · ') || 'Active Steam gaming profile',
          metadata: {
            ...(realNameMatch || nameMatch ? {Name: realNameMatch || nameMatch!} : {}),
            ...(locationMatch ? {Location: locationMatch} : {}),
          },
        };
      } catch {
        return {platform: 'Steam', category: 'Gaming', status: 'error', url: `https://steamcommunity.com/id/${encoded}`};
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
          return {platform: 'Roblox', category: 'Gaming', status: 'error', url: `https://www.roblox.com/search/users?keyword=${encoded}`};
        }
        const body = (await res.json()) as RobloxResp;
        const user = body.data?.[0];
        if (!user) {
          return {platform: 'Roblox', category: 'Gaming', status: 'not_found', url: `https://www.roblox.com/search/users?keyword=${encoded}`};
        }
        return {
          platform: 'Roblox',
          category: 'Gaming',
          status: 'found',
          url: `https://www.roblox.com/users/${user.id}/profile`,
          summary: `${user.displayName} (@${user.name})${user.hasVerifiedBadge ? ' · Verified' : ''}`,
        };
      } catch {
        return {platform: 'Roblox', category: 'Gaming', status: 'error', url: `https://www.roblox.com/search/users?keyword=${encoded}`};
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
          return {platform: 'Speedrun.com', category: 'Gaming', status: 'not_found', url: `https://www.speedrun.com/users/${encoded}`};
        }
        if (!res.ok) {
          return {platform: 'Speedrun.com', category: 'Gaming', status: 'error', url: `https://www.speedrun.com/users/${encoded}`};
        }
        const body = (await res.json()) as SpeedrunResp;
        const country = body.data?.location?.country?.names?.international;
        return {
          platform: 'Speedrun.com',
          category: 'Gaming',
          status: 'found',
          url: body.data?.weblink ?? `https://www.speedrun.com/users/${encoded}`,
          summary: [body.data?.names?.international, country].filter(Boolean).join(' · ') || 'Speedrunner profile',
          metadata: {
            ...(body.data?.names?.international ? {Name: body.data.names.international} : {}),
            ...(country ? {Location: country} : {}),
          },
        };
      } catch {
        return {platform: 'Speedrun.com', category: 'Gaming', status: 'error', url: `https://www.speedrun.com/users/${encoded}`};
      }
    })(),

    // itch.io
    (async (): Promise<PlatformPresence> => {
      if (!/^[a-zA-Z0-9-]{2,39}$/.test(username)) {
        return {platform: 'itch.io', category: 'Gaming', status: 'not_found', url: `https://${encoded}.itch.io`};
      }
      try {
        const res = await fetch(`https://${encoded}.itch.io`, {
          headers: {'User-Agent': 'Mozilla/5.0 (compatible; FindMeOSINT/1.0)'},
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 404) {
          return {platform: 'itch.io', category: 'Gaming', status: 'not_found', url: `https://${encoded}.itch.io`};
        }
        if (!res.ok) {
          return {platform: 'itch.io', category: 'Gaming', status: 'error', url: `https://${encoded}.itch.io`};
        }
        return {
          platform: 'itch.io',
          category: 'Gaming',
          status: 'found',
          url: `https://${encoded}.itch.io`,
          summary: 'Indie game creator page found',
        };
      } catch {
        return {platform: 'itch.io', category: 'Gaming', status: 'error', url: `https://${encoded}.itch.io`};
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
          return {platform: 'Hugging Face', category: 'Developer', status: 'not_found', url: `https://huggingface.co/${encoded}`};
        }
        if (!res.ok) {
          return {platform: 'Hugging Face', category: 'Developer', status: 'error', url: `https://huggingface.co/${encoded}`};
        }
        return {
          platform: 'Hugging Face',
          category: 'Developer',
          status: 'found',
          url: `https://huggingface.co/${encoded}`,
          summary: 'AI & ML models/profile page found',
        };
      } catch {
        return {platform: 'Hugging Face', category: 'Developer', status: 'error', url: `https://huggingface.co/${encoded}`};
      }
    })(),
  ];

  const [checkUsernameItems, directResults] = await Promise.all([
    checkUsernamePromise,
    Promise.all(checks),
  ]);

  if (checkUsernameItems.length === 0) {
    return directResults;
  }

  const directByCanonicalId = new Map<string, PlatformPresence>();
  const extraDirect: PlatformPresence[] = [];

  for (const item of directResults) {
    const canonicalId = DIRECT_TO_CHECKUSERNAME_ID[item.platform];
    if (canonicalId) {
      directByCanonicalId.set(canonicalId, item);
    } else {
      extraDirect.push({
        ...item,
        provider: 'Direct API',
      });
    }
  }

  const merged: PlatformPresence[] = [];
  for (const cu of checkUsernameItems) {
    const category: PlatformPresence['category'] =
      cu.category && CHECKUSERNAME_ALLOWED_CATEGORIES.has(cu.category as PlatformPresence['category'])
        ? (cu.category as PlatformPresence['category'])
        : 'Social';

    let mappedStatus: PlatformPresence['status'];
    let defaultSummary: string;
    if (cu.status === 'taken') {
      mappedStatus = 'found';
      defaultSummary = 'Verified on CheckUsername.io';
    } else if (cu.status === 'available') {
      mappedStatus = 'not_found';
      defaultSummary = 'Available / not registered';
    } else if (cu.status === 'check_link') {
      mappedStatus = 'check_link';
      defaultSummary = 'Direct profile link from CheckUsername.io';
    } else {
      mappedStatus = 'not_found';
      defaultSummary = 'Username format invalid on this platform';
    }

    const baseEntry: PlatformPresence = {
      platform: cu.name,
      category,
      status: mappedStatus,
      url: cu.profileUrl ?? '',
      summary: defaultSummary,
      provider: 'CheckUsername.io',
    };

    const direct = directByCanonicalId.get(cu.id);
    if (direct && (direct.status === 'found' || direct.status === 'not_found')) {
      merged.push({
        ...baseEntry,
        status: direct.status,
        url: direct.url || baseEntry.url,
        avatarUrl: direct.avatarUrl,
        summary: direct.status === 'found' ? (direct.summary ?? baseEntry.summary) : baseEntry.summary,
        metadata: direct.metadata,
        provider: 'CheckUsername.io + Verified API',
      });
    } else {
      merged.push(baseEntry);
    }
  }

  const combined = [...merged, ...extraDirect];
  const rank: Record<PlatformPresence['status'], number> = {
    found: 0,
    check_link: 1,
    not_found: 2,
    rate_limited: 3,
    error: 4,
  };
  return combined.sort((a, b) => rank[a.status] - rank[b.status]);
}

async function findMatchingWebsites(rawName: string): Promise<DiscoveredSiteMatch[]> {
  const slug = rawName
    .toLowerCase()
    .replace(/^@+/, '')
    .replace(/[^a-z0-9-]/g, '');
  if (slug.length < 2 || slug.length > 48) return [];
  const tlds = ['com', 'org', 'net', 'io', 'co', 'dev', 'me', 'tv', 'gg', 'ai'];
  const checks = await Promise.all(
    tlds.map(async (tld): Promise<DiscoveredSiteMatch | null> => {
      const domain = `${slug}.${tld}`;
      try {
        const [aRecords, mxRecords] = await Promise.all([
          queryDoh(domain, 'A'),
          queryDoh(domain, 'MX'),
        ]);
        const ip = aRecords[0]?.data;
        if (!ip) return null;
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
  const hits = await fetchJsonWithTimeout<
    Array<{lat?: string; lon?: string; display_name?: string}>
  >(
    `https://nominatim.openstreetmap.org/search?format=jsonv2&limit=1&q=${encodeURIComponent(clean)}`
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
}): Promise<{
  profileLocations: UsernameLocationClue[];
  extraMentions: WebMentionItem[];
  updatedChecks: PlatformPresence[];
}> {
  const {rawQuery, handleSlug, usernameChecks, discoveredSites, webMentions} = params;
  const rawClues: UsernameLocationClue[] = [];
  const seenKeys = new Set<string>();
  const extraMentions: WebMentionItem[] = [];
  let updatedChecks = [...usernameChecks];

  const addClue = (clue: UsernameLocationClue) => {
    const cleanText = clue.locationText.replace(/\s+/g, ' ').trim();
    if (
      cleanText.length < 2 ||
      cleanText.length > 100 ||
      /^(unknown|none|n\/a|private|redacted|unspecified|not disclosed|remote|worldwide|earth)$/i.test(cleanText)
    ) {
      return;
    }
    const key = cleanText.toLowerCase();
    if (!seenKeys.has(key)) {
      seenKeys.add(key);
      rawClues.push({...clue, locationText: cleanText});
    }
  };

  // Pass 1: Extract explicit Location fields from verified platform APIs & bios
  let discoveredRealName = '';
  const discoveredWebsites = new Set<string>();
  for (const acct of updatedChecks) {
    if (acct.status !== 'found') continue;
    const meta = acct.metadata ?? {};
    if (typeof meta.Location === 'string' && meta.Location.trim()) {
      addClue({
        source: `${acct.platform} Profile`,
        locationText: meta.Location.trim(),
        confidence: 'high',
        evidenceUrl: acct.url,
        snippet: typeof meta.Bio === 'string' ? meta.Bio.slice(0, 140) : acct.summary,
      });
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

  // Pass 2: Multi-platform Google Search Grounding (Instagram, X, TikTok, Threads, YouTube, Linktree, LinkedIn)
  const searchHandle = handleSlug || rawQuery;
  const parseGroundedJson = (rawSummary?: string): {
    realName?: string;
    instagramSummary?: string;
    instagramUrl?: string;
    locations?: Array<{
      source?: string;
      locationText?: string;
      confidence?: string;
      snippet?: string;
      evidenceUrl?: string;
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

  const pass2Prompt = `Search public web results for the username/handle "${searchHandle}" (and "${rawQuery}") across Instagram (site:instagram.com "${searchHandle}"), X/Twitter, TikTok, Threads, YouTube, Linktree, Reddit, and public interviews/articles.
ONLY report real, publicly indexed facts — NEVER guess or invent a location if none appears in search results.
Return ONLY valid JSON:
{
  "realName": "Full public name if clearly listed, else empty string",
  "instagramUrl": "Exact public Instagram profile URL if found, else empty string",
  "instagramSummary": "Short public Instagram bio/location snippet if found, else empty string",
  "locations": [
    {
      "source": "Platform or publication name (e.g. Instagram Bio, X Profile, YouTube About)",
      "locationText": "City, Region/Country publicly listed by this account",
      "confidence": "high or medium",
      "snippet": "Brief quote/context showing where this location came from",
      "evidenceUrl": "Source URL if available"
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
    if (Array.isArray(parsed2.locations)) {
      for (const loc of parsed2.locations) {
        if (typeof loc?.locationText === 'string' && loc.locationText.trim()) {
          addClue({
            source: loc.source?.trim() || 'Public Profile (Web Search)',
            locationText: loc.locationText.trim(),
            confidence: loc.confidence === 'high' ? 'high' : 'medium',
            evidenceUrl: loc.evidenceUrl?.trim() || groundingPass2.matches[0]?.url,
            snippet: loc.snippet?.trim(),
          });
        }
      }
    }
    if (typeof parsed2.instagramSummary === 'string' && parsed2.instagramSummary.trim()) {
      const igIdx = updatedChecks.findIndex((c) => c.platform.toLowerCase() === 'instagram');
      const igUrl = parsed2.instagramUrl?.trim() || `https://www.instagram.com/${encodeURIComponent(searchHandle)}/`;
      const igEntry: PlatformPresence = {
        platform: 'Instagram',
        category: 'Social',
        status: 'found',
        url: igUrl,
        summary: parsed2.instagramSummary.trim(),
        provider: 'Google Search Grounding',
        metadata: {
          ...(parsed2.realName ? {Name: parsed2.realName} : {}),
          Bio: parsed2.instagramSummary.trim(),
        },
      };
      if (igIdx >= 0) {
        if (updatedChecks[igIdx].status !== 'found') {
          updatedChecks[igIdx] = igEntry;
        }
      } else {
        updatedChecks.unshift(igEntry);
      }
    }
  }

  // Pass 3: If no location found yet and a real full name was discovered, run an iterative alias follow-up pass
  if (rawClues.length === 0 && discoveredRealName) {
    const pass3Prompt = `Search public web results for "${discoveredRealName}" (associated with handle "${searchHandle}") to find any publicly stated city, state, country, or headquarters/residence location from public profiles, biographies, or news.
ONLY report real publicly indexed locations. Return ONLY valid JSON:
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
            source: loc.source?.trim() || 'Identity Alias Follow-up',
            locationText: loc.locationText.trim(),
            confidence: 'medium',
            evidenceUrl: loc.evidenceUrl?.trim() || groundingPass3.matches[0]?.url,
            snippet: loc.snippet?.trim(),
          });
        }
      }
    }
  }

  // Pass 4: Also check any existing StackOverflow / web mention locations
  for (const wm of webMentions) {
    if (wm.source === 'Stack Overflow' && wm.snippet?.includes(' · ')) {
      const maybeLoc = wm.snippet.split(' · ').slice(1).join(' · ').trim();
      if (maybeLoc) {
        addClue({
          source: 'Stack Overflow Profile',
          locationText: maybeLoc,
          confidence: 'medium',
          evidenceUrl: wm.url,
        });
      }
    }
  }

  // Geocode discovered public locations into real map coordinates (max 5 unique places)
  const topClues = rawClues.slice(0, 5);
  await Promise.allSettled(
    topClues.map(async (clue) => {
      const geo = await geocodePlaceName(clue.locationText);
      if (geo) {
        clue.latitude = geo.latitude;
        clue.longitude = geo.longitude;
        clue.resolvedAddress = geo.resolvedAddress;
      }
    })
  );
  return {
    profileLocations: topClues,
    extraMentions,
    updatedChecks,
  };
}

async function searchOpenWebMentions(rawQuery: string): Promise<WebMentionItem[]> {
  const q = rawQuery.replace(/^@+/, '').trim();
  if (q.length < 2) return [];
  const encoded = encodeURIComponent(q);

  const [wikiRes, bskyRes, hnRes, soRes, ghRes] = await Promise.allSettled([
    // Wikipedia OpenSearch
    fetchJsonWithTimeout<[string, string[], string[], string[]]>(
      `https://en.wikipedia.org/w/api.php?action=opensearch&search=${encoded}&limit=4&format=json`
    ),
    // Bluesky global actor search
    fetchJsonWithTimeout<{
      actors?: Array<{handle: string; displayName?: string; description?: string}>;
    }>(`https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q=${encoded}&limit=4`),
    // Hacker News Algolia web/discussion search
    fetchJsonWithTimeout<{
      hits?: Array<{title?: string; story_title?: string; url?: string; objectID: string; author?: string; num_comments?: number}>;
    }>(`https://hn.algolia.com/api/v1/search?query=${encoded}&hitsPerPage=4`),
    // StackOverflow user search
    fetchJsonWithTimeout<{
      items?: Array<{display_name: string; reputation: number; link: string; location?: string}>;
    }>(`https://api.stackexchange.com/2.3/users?order=desc&sort=reputation&inname=${encoded}&pagesize=3&site=stackoverflow`),
    // GitHub user search
    fetchJsonWithTimeout<{
      items?: Array<{login: string; html_url: string}>;
    }>(`https://api.github.com/search/users?q=${encoded}&per_page=3`),
  ]);

  const items: WebMentionItem[] = [];

  if (wikiRes.status === 'fulfilled' && Array.isArray(wikiRes.value)) {
    const [, titles, snippets, urls] = wikiRes.value;
    if (Array.isArray(titles)) {
      titles.forEach((title, i) => {
        if (urls?.[i]) {
          items.push({
            source: 'Wikipedia',
            category: 'Encyclopedia',
            title,
            snippet: snippets?.[i] || 'Encyclopedia entry',
            url: urls[i],
          });
        }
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
    summary: rawText ? rawText.slice(0, 600) : undefined,
    queries,
    matches: matches.slice(0, 8),
  };
}

async function lookupPublicRecords(rawQuery: string, detectedType: TargetType): Promise<{
  records: PublicRecordCheck[];
  portraits: SubjectPortrait[];
}> {
  const clean = rawQuery.replace(/^@+/, '').trim();
  const records: PublicRecordCheck[] = [];
  const portraits: SubjectPortrait[] = [];
  if (clean.length < 2) return {records, portraits};

  let searchTerm = clean;
  if (detectedType === 'email' && clean.includes('@')) {
    searchTerm = clean.split('@')[0].replace(/[._-]+/g, ' ');
  } else if (detectedType === 'domain') {
    searchTerm = clean.split('.')[0];
  } else if (detectedType === 'url') {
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

  // 4. Wikipedia Biography & Portrait Lookup
  if (wikiRes.status === 'fulfilled' && wikiRes.value?.query?.pages) {
    const pages = Object.values(wikiRes.value.query.pages);
    for (const p of pages.slice(0, 2)) {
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
    if (p.status === 'found') {
      const pId = `social:${p.platform}`;
      addNode({
        id: pId,
        label: `${p.platform} Account`,
        type: 'social',
        hopDepth: 1,
        relation: `${p.category} Account`,
        confidence: 85,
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
  correlatedIps: string[] = []
): Promise<InvestigationResult> {
  const started = Date.now();
  let target = rawTarget.trim();
  const detectedType = explicitType ?? detectTargetType(target);
  const warnings: string[] = [];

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
    const [dnsSettled, rdapSettled, subSettled, httpSettled, waybackSettled, mentionsSettled, userSettled] =
      await Promise.allSettled([
        lookupDomainDns(domain),
        lookupRdapDomain(domain),
        lookupSubdomains(domain),
        probeHttpSurface(probeUrl),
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
    if (userSettled.status === 'fulfilled' && userSettled.value.length > 0) {
      usernameChecks = userSettled.value;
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
      searchOpenWebMentions(target),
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
  } else if (detectedType === 'username') {
    const rawQuery = target.replace(/^@+/, '').trim();
    if (rawQuery.length < 2 || rawQuery.length > 60) {
      throw new Error('Please enter a name or username between 2 and 60 characters.');
    }
    const handleSlug = rawQuery.replace(/\s+/g, '').replace(/[^a-zA-Z0-9._-]/g, '');
    const [userSettled, sitesSettled, mentionsSettled] = await Promise.allSettled([
      USERNAME_REGEX.test(handleSlug) ? lookupUsernamePlatforms(handleSlug) : Promise.resolve([]),
      findMatchingWebsites(rawQuery),
      searchOpenWebMentions(rawQuery),
    ]);
    if (userSettled.status === 'fulfilled') usernameChecks = userSettled.value;
    if (sitesSettled.status === 'fulfilled') discoveredSites = sitesSettled.value;
    if (mentionsSettled.status === 'fulfilled') webMentions = mentionsSettled.value;

    const locRes = await huntUsernamePublicLocations({
      rawQuery,
      handleSlug,
      usernameChecks: usernameChecks ?? [],
      discoveredSites: discoveredSites ?? [],
      webMentions: webMentions ?? [],
    });
    usernameChecks = locRes.updatedChecks;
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
      const recRes = await lookupPublicRecords(recQuery, detectedType);
      if (recRes.records.length > 0) publicRecords = recRes.records;
      if (recRes.portraits.length > 0) subjectPortraits.push(...recRes.portraits);
    } catch {
      // non-fatal public record lookup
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
    if (acct.status === 'found' && acct.avatarUrl) {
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

  const partial: Omit<InvestigationResult, 'entities' | 'threatAssessment' | 'multiHopGraph'> = {
    target,
    detectedType,
    timestamp: new Date().toISOString(),
    durationMs: Date.now() - started,
    warnings,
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

  const [waybackSnapsSettled, bizAssetsSettled] = await Promise.allSettled([
    waybackTargetDomain ? fetchWaybackTimelineSnapshots(waybackTargetDomain) : Promise.resolve([]),
    lookupBusinessAndAssetLinks(target, detectedType, partial),
  ]);

  const waybackSnaps = waybackSnapsSettled.status === 'fulfilled' ? waybackSnapsSettled.value : [];
  const businessAssets = bizAssetsSettled.status === 'fulfilled' ? bizAssetsSettled.value : [];
  const chronos = buildChronosTimeline(partial, waybackSnaps);
  const oracle = await buildOracleAnalysis(partial, businessAssets, getGeminiClient());
  const executiveProfile = await buildExecutiveSubjectProfile({
    target,
    detectedType,
    partial,
    businessAssets,
    aiClient: getGeminiClient(),
  });

  return {
    ...partial,
    threatAssessment,
    multiHopGraph,
    nexusEdges,
    verity,
    chronos,
    oracle,
    executiveProfile,
    entities: buildEntities(partial),
  };
}

interface BurnerAccountRecord {
  handleNormalized: string;
  handleDisplay: string;
  saltHex: string;
  passwordHashHex: string;
  createdAt: number;
}

interface BurnerSessionRecord {
  sessionId: string;
  handleNormalized: string;
  handleDisplay: string;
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
  transportKeyBase64: string;
} {
  const sessionId = crypto.randomBytes(18).toString('hex');
  const transportKey = crypto.randomBytes(32); // 256-bit AES key
  const now = Date.now();
  burnerSessions.set(sessionId, {
    sessionId,
    handleNormalized: account.handleNormalized,
    handleDisplay: account.handleDisplay,
    transportKey,
    createdAt: now,
    expiresAt: now + SESSION_TTL_MS,
  });
  return {
    token: signSessionId(sessionId),
    handle: account.handleDisplay,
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
  0xa430: 'Camera Owner Name',
  0xa434: 'Lens Model',
};

function parseTiffExifBuffer(
  buffer: Buffer,
  tiffStart: number
): {
  exifTags: Array<{tag: string; value: string}>;
  gps?: {lat: number; lng: number; altitude?: number};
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
      }
    }
  };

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
        if (text) exifTags.push({tag: SERVER_EXIF_TAGS[tagId], value: text});
      }
    }
  };

  readIfd(tiffStart + u32(tiffStart + 4));

  let gps: {lat: number; lng: number; altitude?: number} | undefined;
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
      gps = {lat, lng, ...(signedAlt !== undefined ? {altitude: signedAlt} : {})};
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
    }
  }

  return {exifTags, gps};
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
  gps?: {lat: number; lng: number; altitude?: number};
} {
  let exifTags: Array<{tag: string; value: string}> = [];
  let gps: {lat: number; lng: number; altitude?: number} | undefined;
  let xmpPacket = '';

  const mergeExif = (parsed: {
    exifTags: Array<{tag: string; value: string}>;
    gps?: {lat: number; lng: number; altitude?: number};
  }) => {
    if (parsed.exifTags.length > 0 && exifTags.length === 0) {
      exifTags = parsed.exifTags;
    }
    if (parsed.gps && !gps) {
      gps = parsed.gps;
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

  return {exifTags, gps};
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
    : {exifTags: []};
  const deviceClues: string[] = [];
  const locationClues: FileLocationClue[] = [];
  const seenCoordKeys = new Set<string>();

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
      locationClues.push({label: clue.label, source: clue.source});
    }
  };

  for (const tag of imageMeta.exifTags) {
    if (
      tag.tag.includes('Device') ||
      tag.tag.includes('OS') ||
      tag.tag.includes('Lens') ||
      tag.tag.includes('Owner')
    ) {
      deviceClues.push(`${tag.tag}: ${tag.value}`);
    }
  }
  if (imageMeta.gps) {
    pushLocationClue({
      label: `Extracted EXIF GPS: ${imageMeta.gps.lat.toFixed(6)}, ${imageMeta.gps.lng.toFixed(6)}${
        imageMeta.gps.altitude !== undefined ? ` (${imageMeta.gps.altitude}m alt)` : ''
      }`,
      source: `Image EXIF Metadata (${fileName})`,
      lat: imageMeta.gps.lat,
      lng: imageMeta.gps.lng,
    });
  }

  if (textSnippet) {
    for (const coord of extractCoordinatesFromText(textSnippet)) {
      pushLocationClue({
        label: `Extracted Coordinates: ${coord.lat.toFixed(6)}, ${coord.lng.toFixed(6)}`,
        source: `File Text (${fileName})`,
        lat: coord.lat,
        lng: coord.lng,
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
      'You are an OSINT analyst assistant for FindMe following strict passive open-source intelligence rules. Inspect this uploaded file (screenshot, photo, PDF, chat export, email header, log, or document) and extract ONLY items genuinely visible or written inside it (never invent clues): (1) public research targets: usernames/gaming tags/handles, full person or brand names (type "username"), websites/domains ("domain"), full URLs ("url"), email addresses ("email"), public IP addresses ("ip"), or file hashes ("hash"). Strip leading "@" from usernames unless part of an email. (2) deviceClues: visible OS/device/browser/camera model strings shown in UI chrome or headers. (3) locationClues: strictly visible geographic clues (such as written GPS coordinates with decimal lat/lng, street/business sign text, landmark name, timezone/city). Whenever explicit latitude and longitude coordinates are visible or written in the image or text, include numeric lat and lng fields; otherwise omit lat/lng and never guess coordinates. (4) faces: inspect if any human face or person is visible in the file. If found, list detected faces with characteristics (label, confidence "high"|"medium"|"low", estimatedAge, genderExpression, hairColor, facialHair, glasses, features). Provide a concise 1-sentence summary.';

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
                description: 'Visible coordinate string, street sign, landmark, city name, or timezone.',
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
          description: 'Visible GPS coordinates, street signs, landmarks, city names, or timezone indicators strictly visible in the file.',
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
                });
              } else {
                pushLocationClue({
                  label: loc.trim(),
                  source: `Visual / Text Clue (${fileName})`,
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
                });
              } else {
                const parsedCoords = extractCoordinatesFromText(loc.label);
                pushLocationClue({
                  label: loc.label.trim(),
                  source: `Visual / Text Clue (${fileName})`,
                  ...(parsedCoords[0] ? {lat: parsedCoords[0].lat, lng: parsedCoords[0].lng} : {}),
                });
              }
            }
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

    if (!summary) {
      if (imageMeta.exifTags.length > 0 || deterministicTargets.length > 0 || locationClues.length > 0) {
        summary = `Extracted ${imageMeta.exifTags.length} EXIF tag(s) and ${deterministicTargets.length} clue(s) from ${fileName}.${geminiQuotaExceeded ? ' (Gemini free tier daily limit reached — offline forensics active).' : ''}`;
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

  return {
    fileName,
    mimeType,
    sizeBytes: buffer.length,
    sha256,
    summary,
    targets: finalTargets,
    ...(imageMeta.exifTags.length > 0 ? {exifTags: imageMeta.exifTags} : {}),
    ...(deviceClues.length > 0 ? {deviceClues: Array.from(new Set(deviceClues)).slice(0, 8)} : {}),
    ...(locationClues.length > 0 ? {locationClues: locationClues.slice(0, 8)} : {}),
    ...(faceRecognition ? {faceRecognition} : {}),
  };
}

async function startServer() {
  const app = express();

  app.post(
    '/api/osint/analyze-file',
    express.json({limit: '15mb'}),
    async (req: Request, res: Response) => {
      const session = requireBurnerAuth(req, res);
      if (!session) return;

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

  app.use(express.json({limit: '100kb'}));

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ok: true, service: 'findme-osint', encryption: 'AES-256-GCM'});
  });

  app.post('/api/auth/burner/register', (req: Request, res: Response) => {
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
    const account: BurnerAccountRecord = {
      handleNormalized,
      handleDisplay: rawHandle,
      saltHex,
      passwordHashHex,
      createdAt: Date.now(),
    };
    burnerAccounts.set(handleNormalized, account);

    const session = createBurnerSession(account);
    res.status(201).json({...session, alg: 'AES-256-GCM'});
  });

  app.post('/api/auth/burner/login', (req: Request, res: Response) => {
    const rawHandle = typeof req.body?.handle === 'string' ? req.body.handle.trim() : '';
    const passphrase = typeof req.body?.passphrase === 'string' ? req.body.passphrase : '';
    if (!rawHandle || !passphrase) {
      res.status(400).json({error: 'Burner name and passphrase are required.'});
      return;
    }

    const handleNormalized = rawHandle.toLowerCase();
    const account = burnerAccounts.get(handleNormalized);
    if (!account) {
      res.status(401).json({error: 'Invalid burner name or passphrase.'});
      return;
    }

    const derived = crypto.scryptSync(passphrase, account.saltHex, 64);
    const stored = Buffer.from(account.passwordHashHex, 'hex');
    if (derived.length !== stored.length || !crypto.timingSafeEqual(derived, stored)) {
      res.status(401).json({error: 'Invalid burner name or passphrase.'});
      return;
    }

    const session = createBurnerSession(account);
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
    res.json({terminated: true});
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
      const forwarded = typeof req.headers['x-forwarded-for'] === 'string'
        ? req.headers['x-forwarded-for'].split(',')[0].trim()
        : '';
      const sockAddr = (req.socket.remoteAddress ?? '').replace(/^::ffff:/, '').trim();
      const rawCandidate = forwarded || sockAddr;

      let ip = rawCandidate;
      let observationSource: MyIpTelemetry['observationSource'] = 'Client Request Header';

      if (!ip || net.isIP(ip) === 0 || isPrivateOrReservedIp(ip)) {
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

  app.post('/api/osint/investigate', async (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;

    try {
      const rawTarget = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
      const rawType = typeof req.body?.type === 'string' ? req.body.type : undefined;
      const rawCorrelatedIps = Array.isArray(req.body?.correlatedIps)
        ? req.body.correlatedIps
            .filter((ip: unknown): ip is string => typeof ip === 'string' && net.isIP(ip.trim()) !== 0 && !isPrivateOrReservedIp(ip.trim()))
            .slice(0, 5)
        : [];
      if (!rawTarget || rawTarget.length > 512) {
        res.status(400).json({error: 'Provide a valid non-empty target (max 512 characters).'});
        return;
      }

      const validTypes: TargetType[] = ['domain', 'ip', 'email', 'username', 'hash', 'url', 'phone', 'mpesa', 'mac'];
      const explicitType =
        rawType && validTypes.includes(rawType as TargetType)
          ? (rawType as TargetType)
          : undefined;

      const result = await investigateTarget(rawTarget, explicitType, rawCorrelatedIps);
      const sealed = sealPayloadAes256(result, session.transportKey);
      res.json({sealed});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Investigation failed.';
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

  if (process.env.NODE_ENV !== 'production') {
    const {createServer: createViteServer} = await import('vite');
    const vite = await createViteServer({
      server: {middlewareMode: true},
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`FindMe running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start FindMe server:', err);
  process.exit(1);
});
