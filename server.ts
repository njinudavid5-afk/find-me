import 'dotenv/config';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import express, {type Request, type Response} from 'express';
import type {
  DiscoveredSiteMatch,
  DnsRecordItem,
  EmailIntelSummary,
  GeoIpSummary,
  HashIntelSummary,
  HttpSurfaceSummary,
  InvestigationEntity,
  InvestigationResult,
  PlatformPresence,
  RdapSummary,
  SubdomainRecord,
  TargetType,
  WaybackSummary,
  WebMentionItem,
} from './src/types/osint.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const FETCH_TIMEOUT_MS = 7500;

const DOMAIN_REGEX = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;
const EMAIL_REGEX = /^[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}$/;
const USERNAME_REGEX = /^[a-zA-Z0-9._-]{2,39}$/;
const HASH_REGEX = /^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$|^[a-fA-F0-9]{128}$|^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/;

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
  if (/^https?:\/\//i.test(trimmed)) return 'url';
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
  const arinUrl = `https://rdap.arin.net/registry/ip/${encodeURIComponent(ip)}`;
  const data =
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
    rawUrl: arinUrl,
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
            Repos: data.public_repos ?? 0,
            Followers: data.followers ?? 0,
            Following: data.following ?? 0,
            ...(data.company ? {Company: data.company} : {}),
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
        const data = (await res.json()) as DevToUser;
        return {
          platform: 'DEV Community',
          category: 'Community',
          status: 'found',
          url: `https://dev.to/${encoded}`,
          avatarUrl: data.profile_image,
          summary: [data.name, data.location, data.summary].filter(Boolean).join(' · ') || 'Active DEV profile',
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
        followers_count?: number;
        statuses_count?: number;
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
        return {
          platform: 'Mastodon.social',
          category: 'Social',
          status: 'found',
          url: data.url ?? `https://mastodon.social/@${encoded}`,
          avatarUrl: data.avatar,
          summary: [data.display_name, `${data.followers_count ?? 0} followers`, `${data.statuses_count ?? 0} posts`].filter(Boolean).join(' · '),
          metadata: {Followers: data.followers_count ?? 0},
        };
      } catch {
        return {platform: 'Mastodon.social', category: 'Social', status: 'error', url: `https://mastodon.social/@${encoded}`};
      }
    })(),

    // Lichess
    (async (): Promise<PlatformPresence> => {
      interface LichessUser {
        username?: string;
        profile?: {country?: string; bio?: string};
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
        return {
          platform: 'Lichess',
          category: 'Community',
          status: 'found',
          url: `https://lichess.org/@/${encoded}`,
          summary: [data.profile?.country, data.count?.all !== undefined ? `${data.count.all} games` : 'Active Lichess account'].filter(Boolean).join(' · '),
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
        return {
          platform: 'Linktree',
          category: 'Social',
          status: 'found',
          url: `https://linktr.ee/${encoded}`,
          summary: 'Public bio & link hub found',
        };
      } catch {
        return {platform: 'Linktree', category: 'Social', status: 'error', url: `https://linktr.ee/${encoded}`};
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
        const nameMatch = xml.match(/<steamID><!\[CDATA\[(.*?)\]\]><\/steamID>/);
        const stateMatch = xml.match(/<onlineState>(.*?)<\/onlineState>/);
        return {
          platform: 'Steam',
          category: 'Gaming',
          status: 'found',
          url: `https://steamcommunity.com/id/${encoded}`,
          summary: [nameMatch?.[1], stateMatch?.[1]].filter(Boolean).join(' · ') || 'Active Steam gaming profile',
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
        return {
          platform: 'Speedrun.com',
          category: 'Gaming',
          status: 'found',
          url: body.data?.weblink ?? `https://www.speedrun.com/users/${encoded}`,
          summary: [body.data?.names?.international, body.data?.location?.country?.names?.international].filter(Boolean).join(' · ') || 'Speedrunner profile',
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

async function lookupEmailIntel(email: string): Promise<EmailIntelSummary> {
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
    .map((r) => r.data.replace(/^\d+\s+/, '').replace(/\.$/, ''));

  const gravatarEntry = gravatarRes?.entry?.[0];

  return {
    email,
    localPart,
    domain,
    isFreeProvider: FREE_EMAIL_PROVIDERS.has(domain),
    isDisposableCandidate: DISPOSABLE_EMAIL_PROVIDERS.has(domain),
    hasMx: mxHosts.length > 0,
    mxHosts,
    spfRecord: dnsInfo.spf,
    dmarcRecord: dnsInfo.dmarc,
    gravatarFound: Boolean(gravatarEntry),
    gravatarUrl: gravatarEntry ? `https://www.gravatar.com/avatar/${md5}?d=404` : undefined,
    gravatarDisplayName: gravatarEntry?.displayName,
    gravatarProfileUrl: gravatarEntry?.profileUrl ?? (gravatarEntry ? `https://www.gravatar.com/${md5}` : undefined),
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
  }

  return entities;
}

async function investigateTarget(rawTarget: string, explicitType?: TargetType): Promise<InvestigationResult> {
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
  let httpSurface: HttpSurfaceSummary | undefined;
  let wayback: WaybackSummary | undefined;
  let usernameChecks: PlatformPresence[] | undefined;
  let discoveredSites: DiscoveredSiteMatch[] | undefined;
  let webMentions: WebMentionItem[] | undefined;
  let emailIntel: EmailIntelSummary | undefined;
  let hashIntel: HashIntelSummary | undefined;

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
    if (emailSettled.status === 'fulfilled') emailIntel = emailSettled.value;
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
  } else if (detectedType === 'hash') {
    if (!HASH_REGEX.test(target)) {
      throw new Error('Please enter a valid MD5, SHA-1, SHA-256, SHA-512, or bcrypt hash.');
    }
    hashIntel = await analyzeHash(target);
  }

  const partial: Omit<InvestigationResult, 'entities'> = {
    target,
    detectedType,
    timestamp: new Date().toISOString(),
    durationMs: Date.now() - started,
    warnings,
    dns: dnsResult,
    rdap,
    subdomains,
    geoIp,
    httpSurface,
    wayback,
    usernameChecks,
    discoveredSites,
    webMentions,
    emailIntel,
    hashIntel,
  };

  return {
    ...partial,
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

async function startServer() {
  const app = express();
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

  app.post('/api/osint/investigate', async (req: Request, res: Response) => {
    const session = requireBurnerAuth(req, res);
    if (!session) return;

    try {
      const rawTarget = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
      const rawType = typeof req.body?.type === 'string' ? req.body.type : undefined;
      if (!rawTarget || rawTarget.length > 512) {
        res.status(400).json({error: 'Provide a valid non-empty target (max 512 characters).'});
        return;
      }

      const validTypes: TargetType[] = ['domain', 'ip', 'email', 'username', 'hash', 'url'];
      const explicitType =
        rawType && validTypes.includes(rawType as TargetType)
          ? (rawType as TargetType)
          : undefined;

      const result = await investigateTarget(rawTarget, explicitType);
      const sealed = sealPayloadAes256(result, session.transportKey);
      res.json({sealed});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Investigation failed.';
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
