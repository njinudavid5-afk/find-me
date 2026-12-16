import net from 'node:net';
import type {
  LiveThreatPulseItem,
  ThreatFeedStatus,
  ThreatIntelFeedReport,
  ThreatIocCorrelationMatch,
} from '../src/types/osint.ts';

const FEED_TIMEOUT_MS = 6500;
const CACHE_TTL_MS = 15 * 60 * 1000;

interface CacheEntry<T> {
  fetchedAt: number;
  latencyMs: number;
  data: T | null;
}

const feedCache = new Map<string, CacheEntry<unknown>>();

async function fetchCachedFeed<T>(
  key: string,
  fetcher: () => Promise<T | null>
): Promise<{data: T | null; latencyMs: number; checkedAt: string}> {
  const now = Date.now();
  const cached = feedCache.get(key) as CacheEntry<T> | undefined;
  if (cached && now - cached.fetchedAt < CACHE_TTL_MS && cached.data !== null) {
    return {
      data: cached.data,
      latencyMs: cached.latencyMs,
      checkedAt: new Date(cached.fetchedAt).toISOString(),
    };
  }

  const started = Date.now();
  let data: T | null = null;
  try {
    data = await fetcher();
  } catch {
    data = null;
  }
  const latencyMs = Math.max(1, Date.now() - started);
  const fetchedAt = Date.now();
  if (data !== null) {
    feedCache.set(key, {fetchedAt, latencyMs, data});
  }
  return {
    data,
    latencyMs,
    checkedAt: new Date(fetchedAt).toISOString(),
  };
}

async function fetchTextSafe(url: string, headers: Record<string, string> = {}): Promise<string | null> {
  try {
    const res = await fetch(url, {
      headers: {
        'User-Agent': 'FindMe-OSINT-ThreatIntel/2.0',
        Accept: 'text/plain, application/json, */*;q=0.8',
        ...headers,
      },
      signal: AbortSignal.timeout(FEED_TIMEOUT_MS),
    });
    if (!res.ok) return null;
    return await res.text();
  } catch {
    return null;
  }
}

async function fetchJsonSafe<T>(url: string, init?: RequestInit): Promise<T | null> {
  try {
    const res = await fetch(url, {
      ...init,
      headers: {
        'User-Agent': 'FindMe-OSINT-ThreatIntel/2.0',
        Accept: 'application/json',
        ...(init?.headers ?? {}),
      },
      signal: AbortSignal.timeout(FEED_TIMEOUT_MS),
    });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  }
}

function ipv4ToUint32(ip: string): number | null {
  if (net.isIPv4(ip) === false) return null;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) return null;
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function ipMatchesCidr(ip: string, cidr: string): boolean {
  const [netIp, prefixStr] = cidr.split('/');
  const prefix = Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const ipNum = ipv4ToUint32(ip);
  const netNum = ipv4ToUint32(netIp);
  if (ipNum === null || netNum === null) return false;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

// ============================================================================
// 1. Abuse.ch Feodo Tracker (Botnet C2 IP Blocklist)
// ============================================================================
interface FeodoRecord {
  ip_address?: string;
  port?: number;
  status?: string;
  hostname?: string | null;
  as_number?: number;
  as_name?: string;
  country?: string;
  first_seen?: string;
  last_online?: string;
  malware?: string;
}

async function getFeodoFeed() {
  return fetchCachedFeed<Map<string, FeodoRecord>>('feodo_c2', async () => {
    const json = await fetchJsonSafe<FeodoRecord[]>(
      'https://feodotracker.abuse.ch/downloads/ipblocklist.json'
    );
    if (!Array.isArray(json)) return null;
    const map = new Map<string, FeodoRecord>();
    for (const row of json) {
      if (row?.ip_address && net.isIP(row.ip_address) !== 0) {
        map.set(row.ip_address.trim(), row);
      }
    }
    return map;
  });
}

// ============================================================================
// 2. Abuse.ch URLhaus (Recent Malicious URLs / Hosts)
// ============================================================================
interface UrlhausEntry {
  url: string;
  host: string;
  status?: string;
  threat?: string;
  tags: string[];
  dateadded?: string;
  reference?: string;
}

interface UrlhausIndex {
  byUrl: Map<string, UrlhausEntry>;
  byHost: Map<string, UrlhausEntry[]>;
  recentList: UrlhausEntry[];
}

async function getUrlhausFeed() {
  return fetchCachedFeed<UrlhausIndex>('urlhaus_recent', async () => {
    const json = await fetchJsonSafe<Record<string, Array<{
      url?: string;
      url_status?: string;
      threat?: string;
      tags?: string[] | null;
      dateadded?: string;
      urlhaus_reference?: string;
    }>>>('https://urlhaus.abuse.ch/downloads/json_recent/');

    const byUrl = new Map<string, UrlhausEntry>();
    const byHost = new Map<string, UrlhausEntry[]>();
    const recentList: UrlhausEntry[] = [];

    if (json && typeof json === 'object' && !Array.isArray(json)) {
      const entries = Object.values(json).flat();
      for (const item of entries.slice(0, 8000)) {
        if (!item?.url) continue;
        let host = '';
        try {
          host = new URL(item.url).hostname.toLowerCase();
        } catch {
          host = '';
        }
        const normalized: UrlhausEntry = {
          url: item.url.trim(),
          host,
          status: item.url_status,
          threat: item.threat || 'malware_download',
          tags: Array.isArray(item.tags) ? item.tags.filter((t): t is string => typeof t === 'string') : [],
          dateadded: item.dateadded,
          reference: item.urlhaus_reference,
        };
        byUrl.set(normalized.url.toLowerCase(), normalized);
        if (host) {
          const list = byHost.get(host) ?? [];
          if (list.length < 5) {
            list.push(normalized);
            byHost.set(host, list);
          }
        }
        if (recentList.length < 150) {
          recentList.push(normalized);
        }
      }
      return {byUrl, byHost, recentList};
    }

    // Fallback plain-text URLhaus recent feed
    const txt = await fetchTextSafe('https://urlhaus.abuse.ch/downloads/text_recent/');
    if (!txt) return null;
    for (const rawLine of txt.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      let host = '';
      try {
        host = new URL(line).hostname.toLowerCase();
      } catch {
        continue;
      }
      const normalized: UrlhausEntry = {
        url: line,
        host,
        threat: 'malware_distribution',
        tags: ['urlhaus'],
        reference: `https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(host)}`,
      };
      byUrl.set(line.toLowerCase(), normalized);
      const list = byHost.get(host) ?? [];
      if (list.length < 5) {
        list.push(normalized);
        byHost.set(host, list);
      }
      if (recentList.length < 150) {
        recentList.push(normalized);
      }
    }
    return {byUrl, byHost, recentList};
  });
}

// ============================================================================
// 3. Abuse.ch ThreatFox (Multi-IOC Malware Repository: IP:port, domain, url, hash)
// ============================================================================
interface ThreatFoxEntry {
  ioc: string;
  iocKey: string;
  iocType: string;
  threatType: string;
  malwareFamily?: string;
  confidence: number;
  firstSeen?: string;
  lastSeen?: string;
  tags: string[];
  reference?: string;
}

interface ThreatFoxIndex {
  byKey: Map<string, ThreatFoxEntry>;
  recentList: ThreatFoxEntry[];
}

async function getThreatFoxFeed() {
  return fetchCachedFeed<ThreatFoxIndex>('threatfox_recent', async () => {
    const raw = await fetchJsonSafe<Record<string, Array<{
      ioc_value?: string;
      ioc_type?: string;
      threat_type?: string;
      malware?: string;
      malware_printable?: string;
      confidence_level?: number;
      first_seen_utc?: string;
      last_seen_utc?: string;
      tags?: string | string[] | null;
      reference?: string | null;
    }>>>('https://threatfox.abuse.ch/export/json/recent/');

    if (!raw || typeof raw !== 'object') return null;
    const byKey = new Map<string, ThreatFoxEntry>();
    const recentList: ThreatFoxEntry[] = [];

    for (const rows of Object.values(raw)) {
      if (!Array.isArray(rows)) continue;
      for (const r of rows.slice(0, 5000)) {
        const val = typeof r?.ioc_value === 'string' ? r.ioc_value.trim() : '';
        if (!val) continue;
        // Strip ":port" for ip:port IOCs so direct IP queries correlate cleanly
        const iocKey =
          r.ioc_type === 'ip:port' ? val.split(':')[0].toLowerCase() : val.toLowerCase();
        const tags = Array.isArray(r.tags)
          ? r.tags.filter((t): t is string => typeof t === 'string')
          : typeof r.tags === 'string'
            ? r.tags.split(',').map((t) => t.trim()).filter(Boolean)
            : [];
        const entry: ThreatFoxEntry = {
          ioc: val,
          iocKey,
          iocType: r.ioc_type || 'unknown',
          threatType: r.threat_type || 'ioc',
          malwareFamily: r.malware_printable || r.malware || undefined,
          confidence: typeof r.confidence_level === 'number' ? r.confidence_level : 75,
          firstSeen: r.first_seen_utc,
          lastSeen: r.last_seen_utc,
          tags,
          reference: r.reference || undefined,
        };
        if (!byKey.has(iocKey)) {
          byKey.set(iocKey, entry);
        }
        if (recentList.length < 150) {
          recentList.push(entry);
        }
      }
    }
    return {byKey, recentList};
  });
}

async function queryThreatFoxApiDirect(ioc: string): Promise<ThreatIocCorrelationMatch | null> {
  const authKey = process.env.ABUSECH_AUTH_KEY?.trim();
  if (!authKey) return null;
  const resp = await fetchJsonSafe<{
    query_status?: string;
    data?: Array<{
      id?: string;
      ioc?: string;
      ioc_type?: string;
      threat_type?: string;
      malware_printable?: string;
      confidence_level?: number;
      first_seen?: string;
      last_seen?: string;
      tags?: string[] | null;
      reference?: string | null;
    }>;
  }>('https://threatfox-api.abuse.ch/api/v1/', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Auth-Key': authKey,
    },
    body: JSON.stringify({query: 'search_ioc', search_term: ioc}),
  });

  const hit = resp?.query_status === 'ok' ? resp.data?.[0] : undefined;
  if (!hit?.ioc) return null;
  return {
    ioc: hit.ioc,
    iocType: net.isIP(ioc) !== 0 ? 'ip' : /^[a-f0-9]{32,128}$/i.test(ioc) ? 'hash' : 'domain',
    feedSource: 'Abuse.ch ThreatFox API',
    malwareFamily: hit.malware_printable || undefined,
    threatType: hit.threat_type || 'Malware Indicator',
    confidence: hit.confidence_level ?? 85,
    severity: (hit.confidence_level ?? 85) >= 75 ? 'critical' : 'high',
    firstSeen: hit.first_seen,
    lastSeen: hit.last_seen,
    tags: Array.isArray(hit.tags) ? hit.tags : [],
    referenceUrl: hit.reference || `https://threatfox.abuse.ch/browse.php?search=${encodeURIComponent(ioc)}`,
  };
}

// ============================================================================
// 4. Abuse.ch MalwareBazaar (Recent SHA-256 & MD5 Malware Digests)
// ============================================================================
interface MalwareBazaarIndex {
  sha256Set: Set<string>;
  md5Set: Set<string>;
  recentHashes: string[];
}

async function getMalwareBazaarFeed() {
  return fetchCachedFeed<MalwareBazaarIndex>('malwarebazaar_recent', async () => {
    const [shaTxt, md5Txt] = await Promise.all([
      fetchTextSafe('https://bazaar.abuse.ch/export/txt/sha256/recent/'),
      fetchTextSafe('https://bazaar.abuse.ch/export/txt/md5/recent/'),
    ]);
    if (!shaTxt && !md5Txt) return null;

    const sha256Set = new Set<string>();
    const md5Set = new Set<string>();
    const recentHashes: string[] = [];

    for (const line of (shaTxt ?? '').split(/\r?\n/)) {
      const h = line.trim().toLowerCase();
      if (/^[a-f0-9]{64}$/.test(h)) {
        sha256Set.add(h);
        if (recentHashes.length < 60) recentHashes.push(h);
      }
    }
    for (const line of (md5Txt ?? '').split(/\r?\n/)) {
      const h = line.trim().toLowerCase();
      if (/^[a-f0-9]{32}$/.test(h)) {
        md5Set.add(h);
      }
    }
    return {sha256Set, md5Set, recentHashes};
  });
}

// ============================================================================
// 5. Tor Project Bulk Exit List
// ============================================================================
async function getTorExitFeed() {
  return fetchCachedFeed<Set<string>>('tor_exit_nodes', async () => {
    const txt = await fetchTextSafe('https://check.torproject.org/torbulkexitlist');
    if (!txt) return null;
    const set = new Set<string>();
    for (const line of txt.split(/\r?\n/)) {
      const ip = line.trim();
      if (ip && !ip.startsWith('#') && net.isIP(ip) !== 0) {
        set.add(ip);
      }
    }
    return set;
  });
}

// ============================================================================
// 6. Blocklist.de All Attacker / Scanner IPs
// ============================================================================
async function getBlocklistDeFeed() {
  return fetchCachedFeed<Set<string>>('blocklist_de', async () => {
    const txt = await fetchTextSafe('https://lists.blocklist.de/lists/all.txt');
    if (!txt) return null;
    const set = new Set<string>();
    for (const line of txt.split(/\r?\n/)) {
      const ip = line.trim();
      if (ip && !ip.startsWith('#') && net.isIP(ip) !== 0) {
        set.add(ip);
      }
    }
    return set;
  });
}

// ============================================================================
// 7. Spamhaus DROP (Hijacked / Malicious CIDR Netblocks)
// ============================================================================
interface SpamhausDropEntry {
  cidr: string;
  sblId?: string;
}

async function getSpamhausDropFeed() {
  return fetchCachedFeed<SpamhausDropEntry[]>('spamhaus_drop', async () => {
    const txt = await fetchTextSafe('https://www.spamhaus.org/drop/drop.txt');
    if (!txt) return null;
    const list: SpamhausDropEntry[] = [];
    for (const line of txt.split(/\r?\n/)) {
      const clean = line.trim();
      if (!clean || clean.startsWith(';')) continue;
      const [cidrPart, sblPart] = clean.split(';').map((s) => s.trim());
      if (cidrPart && /^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(cidrPart)) {
        list.push({cidr: cidrPart, sblId: sblPart});
      }
    }
    return list;
  });
}

// ============================================================================
// 8. CISA KEV (Known Exploited Vulnerabilities Catalog)
// ============================================================================
interface CisaKevVuln {
  cveID: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  dateAdded?: string;
  shortDescription?: string;
  requiredAction?: string;
  knownRansomwareCampaignUse?: string;
}

async function getCisaKevFeed() {
  return fetchCachedFeed<{byCve: Map<string, CisaKevVuln>; recent: CisaKevVuln[]}>('cisa_kev', async () => {
    const json = await fetchJsonSafe<{vulnerabilities?: CisaKevVuln[]}>(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
    );
    if (!json || !Array.isArray(json.vulnerabilities)) return null;
    const byCve = new Map<string, CisaKevVuln>();
    for (const v of json.vulnerabilities) {
      if (v?.cveID) {
        byCve.set(v.cveID.toUpperCase(), v);
      }
    }
    const recent = [...json.vulnerabilities]
      .sort((a, b) => (b.dateAdded ?? '').localeCompare(a.dateAdded ?? ''))
      .slice(0, 80);
    return {byCve, recent};
  });
}

// ============================================================================
// Public Correlation Engine
// ============================================================================
export interface CorrelateIocsInput {
  ips?: string[];
  domains?: string[];
  urls?: string[];
  hashes?: string[];
  cves?: string[];
}

export async function correlateIocsWithThreatFeeds(
  input: CorrelateIocsInput
): Promise<ThreatIntelFeedReport> {
  const ips = Array.from(
    new Set((input.ips ?? []).map((x) => x.trim()).filter((x) => net.isIP(x) !== 0))
  ).slice(0, 20);
  const domains = Array.from(
    new Set(
      (input.domains ?? [])
        .map((x) => x.trim().toLowerCase().replace(/^www\./, ''))
        .filter((x) => x.length >= 3 && x.includes('.'))
    )
  ).slice(0, 20);
  const urls = Array.from(
    new Set((input.urls ?? []).map((x) => x.trim()).filter((x) => /^https?:\/\//i.test(x)))
  ).slice(0, 15);
  const hashes = Array.from(
    new Set(
      (input.hashes ?? [])
        .map((x) => x.trim().toLowerCase())
        .filter((x) => /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/.test(x))
    )
  ).slice(0, 15);
  const cves = Array.from(
    new Set(
      (input.cves ?? [])
        .map((x) => x.trim().toUpperCase())
        .filter((x) => /^CVE-\d{4}-\d{4,}$/.test(x))
    )
  ).slice(0, 25);

  const correlatedIocs = Array.from(new Set([...ips, ...domains, ...urls, ...hashes, ...cves]));

  const [
    feodoRes,
    urlhausRes,
    threatfoxRes,
    bazaarRes,
    torRes,
    blocklistRes,
    spamhausRes,
    cisaRes,
  ] = await Promise.all([
    getFeodoFeed(),
    getUrlhausFeed(),
    getThreatFoxFeed(),
    getMalwareBazaarFeed(),
    getTorExitFeed(),
    getBlocklistDeFeed(),
    getSpamhausDropFeed(),
    getCisaKevFeed(),
  ]);

  const matches: ThreatIocCorrelationMatch[] = [];
  const seenMatchKeys = new Set<string>();
  const pushMatch = (m: ThreatIocCorrelationMatch) => {
    const key = `${m.feedSource}:${m.ioc.toLowerCase()}`;
    if (!seenMatchKeys.has(key)) {
      seenMatchKeys.add(key);
      matches.push(m);
    }
  };

  let feodoHits = 0;
  let urlhausHits = 0;
  let threatfoxHits = 0;
  let bazaarHits = 0;
  let torHits = 0;
  let blocklistHits = 0;
  let spamhausHits = 0;
  let cisaHits = 0;

  // 1. Feodo Tracker IP matches
  if (feodoRes.data) {
    for (const ip of ips) {
      const rec = feodoRes.data.get(ip);
      if (rec) {
        feodoHits += 1;
        pushMatch({
          ioc: ip,
          iocType: 'ip',
          feedSource: 'Abuse.ch Feodo Tracker',
          malwareFamily: rec.malware || 'Botnet C2',
          threatType: `Botnet C2 Infrastructure (${rec.status || 'listed'})`,
          confidence: rec.status === 'online' ? 98 : 88,
          severity: rec.status === 'online' ? 'critical' : 'high',
          firstSeen: rec.first_seen,
          lastSeen: rec.last_online,
          tags: [
            rec.malware || 'c2',
            ...(rec.port ? [`port:${rec.port}`] : []),
            ...(rec.country ? [rec.country] : []),
          ],
          referenceUrl: `https://feodotracker.abuse.ch/browse/host/${encodeURIComponent(ip)}/`,
          details: [rec.as_name, rec.hostname].filter(Boolean).join(' · ') || undefined,
        });
      }
    }
  }

  // 2. URLhaus URL + Host/Domain matches
  if (urlhausRes.data) {
    for (const url of urls) {
      const hit = urlhausRes.data.byUrl.get(url.toLowerCase());
      if (hit) {
        urlhausHits += 1;
        pushMatch({
          ioc: url,
          iocType: 'url',
          feedSource: 'Abuse.ch URLhaus',
          malwareFamily: hit.tags[0],
          threatType: hit.threat || 'Malicious Payload URL',
          confidence: 95,
          severity: 'critical',
          firstSeen: hit.dateadded,
          tags: hit.tags,
          referenceUrl: hit.reference || `https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(url)}`,
          details: hit.status ? `URL Status: ${hit.status}` : undefined,
        });
      }
    }
    for (const d of [...domains, ...ips]) {
      const hostHits = urlhausRes.data.byHost.get(d.toLowerCase());
      if (hostHits && hostHits.length > 0) {
        urlhausHits += 1;
        const top = hostHits[0];
        pushMatch({
          ioc: d,
          iocType: net.isIP(d) !== 0 ? 'ip' : 'domain',
          feedSource: 'Abuse.ch URLhaus',
          malwareFamily: top.tags[0],
          threatType: `${hostHits.length} Malicious URL(s) on Host (${top.threat || 'malware'})`,
          confidence: 92,
          severity: 'critical',
          firstSeen: top.dateadded,
          tags: Array.from(new Set(hostHits.flatMap((h) => h.tags))).slice(0, 6),
          referenceUrl: top.reference || `https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(d)}`,
          details: `Example URL: ${top.url}`,
        });
      }
    }
  }

  // 3. ThreatFox recent export + optional live API lookup
  if (threatfoxRes.data) {
    for (const indicator of [...ips, ...domains, ...urls, ...hashes]) {
      const hit = threatfoxRes.data.byKey.get(indicator.toLowerCase());
      if (hit) {
        threatfoxHits += 1;
        pushMatch({
          ioc: indicator,
          iocType: net.isIP(indicator) !== 0
            ? 'ip'
            : /^[a-f0-9]{32,128}$/i.test(indicator)
              ? 'hash'
              : /^https?:\/\//i.test(indicator)
                ? 'url'
                : 'domain',
          feedSource: 'Abuse.ch ThreatFox',
          malwareFamily: hit.malwareFamily,
          threatType: hit.threatType,
          confidence: hit.confidence,
          severity: hit.confidence >= 80 ? 'critical' : 'high',
          firstSeen: hit.firstSeen,
          lastSeen: hit.lastSeen,
          tags: hit.tags,
          referenceUrl: hit.reference || `https://threatfox.abuse.ch/browse.php?search=${encodeURIComponent(indicator)}`,
        });
      }
    }
  }

  if (process.env.ABUSECH_AUTH_KEY?.trim() && correlatedIocs.length > 0) {
    const apiHits = await Promise.all(
      [...ips, ...domains, ...hashes].slice(0, 3).map((ioc) => queryThreatFoxApiDirect(ioc))
    );
    for (const h of apiHits) {
      if (h) {
        threatfoxHits += 1;
        pushMatch(h);
      }
    }
  }

  // 4. MalwareBazaar hash matches
  if (bazaarRes.data) {
    for (const h of hashes) {
      const matched =
        (h.length === 64 && bazaarRes.data.sha256Set.has(h)) ||
        (h.length === 32 && bazaarRes.data.md5Set.has(h));
      if (matched) {
        bazaarHits += 1;
        pushMatch({
          ioc: h,
          iocType: 'hash',
          feedSource: 'Abuse.ch MalwareBazaar',
          malwareFamily: 'Verified Malware Sample',
          threatType: 'Known Malicious Executable / Payload Digest',
          confidence: 99,
          severity: 'critical',
          tags: ['malware-sample', h.length === 64 ? 'sha256' : 'md5'],
          referenceUrl: `https://bazaar.abuse.ch/sample/${encodeURIComponent(h)}/`,
        });
      }
    }
  }

  // 5. Tor Bulk Exit List
  if (torRes.data) {
    for (const ip of ips) {
      if (torRes.data.has(ip)) {
        torHits += 1;
        pushMatch({
          ioc: ip,
          iocType: 'ip',
          feedSource: 'Tor Project Bulk Exit List',
          threatType: 'Active Tor Anonymizer Exit Relay',
          confidence: 95,
          severity: 'medium',
          tags: ['tor-exit', 'anonymizer'],
          referenceUrl: `https://metrics.torproject.org/rs.html#search/${encodeURIComponent(ip)}`,
        });
      }
    }
  }

  // 6. Blocklist.de Scanner / Attack List
  if (blocklistRes.data) {
    for (const ip of ips) {
      if (blocklistRes.data.has(ip)) {
        blocklistHits += 1;
        pushMatch({
          ioc: ip,
          iocType: 'ip',
          feedSource: 'Blocklist.de',
          threatType: 'Active Brute-Force / Scanner / Abuse Host',
          confidence: 85,
          severity: 'high',
          tags: ['scanner', 'ssh-bruteforce', 'fail2ban'],
          referenceUrl: `https://www.blocklist.de/en/view.html?ip=${encodeURIComponent(ip)}`,
        });
      }
    }
  }

  // 7. Spamhaus DROP CIDR matches
  if (spamhausRes.data) {
    for (const ip of ips) {
      if (net.isIPv4(ip)) {
        const cidrHit = spamhausRes.data.find((entry) => ipMatchesCidr(ip, entry.cidr));
        if (cidrHit) {
          spamhausHits += 1;
          pushMatch({
            ioc: ip,
            iocType: 'ip',
            feedSource: 'Spamhaus DROP',
            threatType: `Hijacked / Malicious Netblock (${cidrHit.cidr})`,
            confidence: 96,
            severity: 'critical',
            tags: ['hijacked-cidr', ...(cidrHit.sblId ? [cidrHit.sblId] : [])],
            referenceUrl: 'https://www.spamhaus.org/drop/',
            details: `Matched CIDR ${cidrHit.cidr}${cidrHit.sblId ? ` (${cidrHit.sblId})` : ''}`,
          });
        }
      }
    }
  }

  // 8. CISA KEV Exploited CVE matches
  if (cisaRes.data) {
    for (const cve of cves) {
      const kev = cisaRes.data.byCve.get(cve);
      if (kev) {
        cisaHits += 1;
        const isRansomware = (kev.knownRansomwareCampaignUse ?? '').toLowerCase() === 'known';
        pushMatch({
          ioc: cve,
          iocType: 'cve',
          feedSource: 'CISA KEV Catalog',
          malwareFamily: isRansomware ? 'Known Ransomware Exploitation' : undefined,
          threatType: kev.vulnerabilityName || 'Actively Exploited Vulnerability',
          confidence: 99,
          severity: isRansomware ? 'critical' : 'high',
          firstSeen: kev.dateAdded,
          tags: [
            ...(kev.vendorProject ? [kev.vendorProject] : []),
            ...(kev.product ? [kev.product] : []),
            ...(isRansomware ? ['ransomware-used'] : ['actively-exploited']),
          ],
          referenceUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`,
          details: kev.shortDescription || kev.requiredAction,
        });
      }
    }
  }

  const feedsChecked: ThreatFeedStatus[] = [
    {
      source: 'Abuse.ch Feodo Tracker',
      category: 'Botnet / C2',
      status: feodoRes.data ? (feodoHits > 0 ? 'hit' : 'clean') : 'unavailable',
      entriesIndexed: feodoRes.data?.size ?? 0,
      latencyMs: feodoRes.latencyMs,
      checkedAt: feodoRes.checkedAt,
    },
    {
      source: 'Abuse.ch ThreatFox',
      category: 'IOC Aggregator',
      status: threatfoxRes.data ? (threatfoxHits > 0 ? 'hit' : 'clean') : 'unavailable',
      entriesIndexed: threatfoxRes.data?.byKey.size ?? 0,
      latencyMs: threatfoxRes.latencyMs,
      checkedAt: threatfoxRes.checkedAt,
    },
    {
      source: 'Abuse.ch URLhaus',
      category: 'Malware URLs',
      status: urlhausRes.data ? (urlhausHits > 0 ? 'hit' : 'clean') : 'unavailable',
      entriesIndexed: urlhausRes.data?.byUrl.size ?? 0,
      latencyMs: urlhausRes.latencyMs,
      checkedAt: urlhausRes.checkedAt,
    },
    {
      source: 'Abuse.ch MalwareBazaar',
      category: 'Malware Hashes',
      status: bazaarRes.data ? (bazaarHits > 0 ? 'hit' : 'clean') : 'unavailable',
      entriesIndexed: (bazaarRes.data?.sha256Set.size ?? 0) + (bazaarRes.data?.md5Set.size ?? 0),
      latencyMs: bazaarRes.latencyMs,
      checkedAt: bazaarRes.checkedAt,
    },
    {
      source: 'Spamhaus DROP',
      category: 'Hijacked Netblocks',
      status: spamhausRes.data ? (spamhausHits > 0 ? 'hit' : 'clean') : 'unavailable',
      entriesIndexed: spamhausRes.data?.length ?? 0,
      latencyMs: spamhausRes.latencyMs,
      checkedAt: spamhausRes.checkedAt,
    },
    {
      source: 'Blocklist.de',
      category: 'Anonymizer / Scanner',
      status: blocklistRes.data ? (blocklistHits > 0 ? 'hit' : 'clean') : 'unavailable',
      entriesIndexed: blocklistRes.data?.size ?? 0,
      latencyMs: blocklistRes.latencyMs,
      checkedAt: blocklistRes.checkedAt,
    },
    {
      source: 'Tor Project Bulk Exit List',
      category: 'Anonymizer / Scanner',
      status: torRes.data ? (torHits > 0 ? 'hit' : 'clean') : 'unavailable',
      entriesIndexed: torRes.data?.size ?? 0,
      latencyMs: torRes.latencyMs,
      checkedAt: torRes.checkedAt,
    },
    {
      source: 'CISA KEV Catalog',
      category: 'Exploited CVEs',
      status: cisaRes.data ? (cisaHits > 0 ? 'hit' : 'clean') : 'unavailable',
      entriesIndexed: cisaRes.data?.byCve.size ?? 0,
      latencyMs: cisaRes.latencyMs,
      checkedAt: cisaRes.checkedAt,
    },
  ];

  const activeMalwareMatches = matches.filter(
    (m) => m.iocType !== 'cve' && m.feedSource !== 'Tor Project Bulk Exit List'
  ).length;
  const cisaKevMatches = matches.filter((m) => m.iocType === 'cve').length;

  return {
    correlatedIocs,
    matches: matches.sort((a, b) => b.confidence - a.confidence),
    feedsChecked,
    activeMalwareMatches,
    cisaKevMatches,
    generatedAt: new Date().toISOString(),
  };
}

// ============================================================================
// Live Threat Pulse Explorer (Dedicated Threat Intelligence Module)
// ============================================================================
export async function getLiveThreatFeedCatalog(params: {
  query?: string;
  feed?: string;
  limit?: number;
}): Promise<{
  pulses: LiveThreatPulseItem[];
  feeds: ThreatFeedStatus[];
  updatedAt: string;
}> {
  const q = (params.query ?? '').trim().toLowerCase();
  const feedFilter = (params.feed ?? 'all').trim().toLowerCase();
  const limit = Math.max(10, Math.min(120, params.limit ?? 60));

  const [
    feodoRes,
    urlhausRes,
    threatfoxRes,
    bazaarRes,
    torRes,
    blocklistRes,
    spamhausRes,
    cisaRes,
  ] = await Promise.all([
    getFeodoFeed(),
    getUrlhausFeed(),
    getThreatFoxFeed(),
    getMalwareBazaarFeed(),
    getTorExitFeed(),
    getBlocklistDeFeed(),
    getSpamhausDropFeed(),
    getCisaKevFeed(),
  ]);

  const pulses: LiveThreatPulseItem[] = [];

  if (feodoRes.data) {
    for (const [ip, rec] of Array.from(feodoRes.data.entries()).slice(0, 40)) {
      pulses.push({
        ioc: ip,
        iocType: 'ip',
        feedSource: 'Abuse.ch Feodo Tracker',
        malwareFamily: rec.malware || 'Botnet C2',
        threatType: `C2 Server (${rec.status || 'listed'})`,
        tags: [rec.malware || 'botnet', ...(rec.country ? [rec.country] : [])],
        firstSeen: rec.last_online || rec.first_seen,
        confidence: rec.status === 'online' ? 98 : 88,
        referenceUrl: `https://feodotracker.abuse.ch/browse/host/${encodeURIComponent(ip)}/`,
        severity: rec.status === 'online' ? 'critical' : 'high',
      });
    }
  }

  if (threatfoxRes.data) {
    for (const entry of threatfoxRes.data.recentList.slice(0, 50)) {
      const normalizedType: LiveThreatPulseItem['iocType'] =
        entry.iocType.includes('ip')
          ? 'ip'
          : entry.iocType.includes('url')
            ? 'url'
            : entry.iocType.includes('sha') || entry.iocType.includes('md5')
              ? 'hash'
              : 'domain';
      pulses.push({
        ioc: entry.iocKey,
        iocType: normalizedType,
        feedSource: 'Abuse.ch ThreatFox',
        malwareFamily: entry.malwareFamily,
        threatType: entry.threatType,
        tags: entry.tags.slice(0, 4),
        firstSeen: entry.firstSeen,
        confidence: entry.confidence,
        referenceUrl: entry.reference || `https://threatfox.abuse.ch/browse.php?search=${encodeURIComponent(entry.iocKey)}`,
        severity: entry.confidence >= 80 ? 'critical' : 'high',
      });
    }
  }

  if (urlhausRes.data) {
    for (const entry of urlhausRes.data.recentList.slice(0, 40)) {
      pulses.push({
        ioc: entry.url,
        iocType: 'url',
        feedSource: 'Abuse.ch URLhaus',
        malwareFamily: entry.tags[0],
        threatType: entry.threat || 'Malware Distribution URL',
        tags: entry.tags.slice(0, 4),
        firstSeen: entry.dateadded,
        confidence: 95,
        referenceUrl: entry.reference,
        severity: 'critical',
      });
    }
  }

  if (bazaarRes.data) {
    for (const h of bazaarRes.data.recentHashes.slice(0, 25)) {
      pulses.push({
        ioc: h,
        iocType: 'hash',
        feedSource: 'Abuse.ch MalwareBazaar',
        malwareFamily: 'Recent Malware Sample',
        threatType: 'SHA-256 Malware Payload',
        tags: ['sha256', 'malware'],
        confidence: 99,
        referenceUrl: `https://bazaar.abuse.ch/sample/${encodeURIComponent(h)}/`,
        severity: 'critical',
      });
    }
  }

  if (cisaRes.data) {
    for (const kev of cisaRes.data.recent.slice(0, 25)) {
      const isRansomware = (kev.knownRansomwareCampaignUse ?? '').toLowerCase() === 'known';
      pulses.push({
        ioc: kev.cveID,
        iocType: 'cve',
        feedSource: 'CISA KEV Catalog',
        malwareFamily: kev.vendorProject,
        threatType: kev.vulnerabilityName || 'Exploited Vulnerability',
        tags: [kev.product || 'cve', isRansomware ? 'ransomware' : 'kev'],
        firstSeen: kev.dateAdded,
        confidence: 99,
        referenceUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(kev.cveID)}`,
        severity: isRansomware ? 'critical' : 'high',
      });
    }
  }

  const filtered = pulses
    .filter((item) => {
      if (feedFilter !== 'all' && !item.feedSource.toLowerCase().includes(feedFilter)) {
        return false;
      }
      if (!q) return true;
      return (
        item.ioc.toLowerCase().includes(q) ||
        (item.malwareFamily ?? '').toLowerCase().includes(q) ||
        item.threatType.toLowerCase().includes(q) ||
        item.tags.some((t) => t.toLowerCase().includes(q))
      );
    })
    .slice(0, limit);

  const feeds: ThreatFeedStatus[] = [
    {
      source: 'Abuse.ch Feodo Tracker',
      category: 'Botnet / C2',
      status: feodoRes.data ? 'clean' : 'unavailable',
      entriesIndexed: feodoRes.data?.size ?? 0,
      latencyMs: feodoRes.latencyMs,
      checkedAt: feodoRes.checkedAt,
    },
    {
      source: 'Abuse.ch ThreatFox',
      category: 'IOC Aggregator',
      status: threatfoxRes.data ? 'clean' : 'unavailable',
      entriesIndexed: threatfoxRes.data?.byKey.size ?? 0,
      latencyMs: threatfoxRes.latencyMs,
      checkedAt: threatfoxRes.checkedAt,
    },
    {
      source: 'Abuse.ch URLhaus',
      category: 'Malware URLs',
      status: urlhausRes.data ? 'clean' : 'unavailable',
      entriesIndexed: urlhausRes.data?.byUrl.size ?? 0,
      latencyMs: urlhausRes.latencyMs,
      checkedAt: urlhausRes.checkedAt,
    },
    {
      source: 'Abuse.ch MalwareBazaar',
      category: 'Malware Hashes',
      status: bazaarRes.data ? 'clean' : 'unavailable',
      entriesIndexed: (bazaarRes.data?.sha256Set.size ?? 0) + (bazaarRes.data?.md5Set.size ?? 0),
      latencyMs: bazaarRes.latencyMs,
      checkedAt: bazaarRes.checkedAt,
    },
    {
      source: 'Spamhaus DROP',
      category: 'Hijacked Netblocks',
      status: spamhausRes.data ? 'clean' : 'unavailable',
      entriesIndexed: spamhausRes.data?.length ?? 0,
      latencyMs: spamhausRes.latencyMs,
      checkedAt: spamhausRes.checkedAt,
    },
    {
      source: 'Blocklist.de',
      category: 'Anonymizer / Scanner',
      status: blocklistRes.data ? 'clean' : 'unavailable',
      entriesIndexed: blocklistRes.data?.size ?? 0,
      latencyMs: blocklistRes.latencyMs,
      checkedAt: blocklistRes.checkedAt,
    },
    {
      source: 'Tor Project Bulk Exit List',
      category: 'Anonymizer / Scanner',
      status: torRes.data ? 'clean' : 'unavailable',
      entriesIndexed: torRes.data?.size ?? 0,
      latencyMs: torRes.latencyMs,
      checkedAt: torRes.checkedAt,
    },
    {
      source: 'CISA KEV Catalog',
      category: 'Exploited CVEs',
      status: cisaRes.data ? 'clean' : 'unavailable',
      entriesIndexed: cisaRes.data?.byCve.size ?? 0,
      latencyMs: cisaRes.latencyMs,
      checkedAt: cisaRes.checkedAt,
    },
  ];

  return {
    pulses: filtered,
    feeds,
    updatedAt: new Date().toISOString(),
  };
}
