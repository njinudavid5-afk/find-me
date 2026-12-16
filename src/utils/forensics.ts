import type {
  FileAnalysisResult,
  HeaderTraceResponse,
  IntelligenceDossier,
  InvestigationResult,
  MyIpTelemetry,
  TargetType,
} from '../types/osint';

export interface GeneratedDork {
  id: string;
  engine: 'Google' | 'GitHub' | 'Shodan' | 'Censys';
  title: string;
  purpose: string;
  query: string;
  launchUrl: string;
}

export function buildTargetDorks(target: string, type: TargetType): GeneratedDork[] {
  const clean = target.trim() || 'example.com';
  let domain = clean;
  if (type === 'email' && clean.includes('@')) domain = clean.split('@')[1];
  if (type === 'url') {
    try {
      domain = new URL(clean).hostname;
    } catch {
      domain = clean;
    }
  }
  const handle = type === 'email' && clean.includes('@') ? clean.split('@')[0] : clean.replace(/^@/, '');

  const dorks: GeneratedDork[] = [];

  if (type === 'domain' || type === 'url' || type === 'email') {
    const items: Array<Omit<GeneratedDork, 'launchUrl'> & {base: string}> = [
      {
        id: 'dork-subdomains',
        engine: 'Google',
        title: 'Indexed Subdomains (-www)',
        purpose: 'Discover subdomains indexed by search crawlers excluding the primary host.',
        query: `site:*.${domain} -www`,
        base: 'https://www.google.com/search?q=',
      },
      {
        id: 'dork-configs',
        engine: 'Google',
        title: 'Exposed Config & Env Files',
        purpose: 'Check for accidentally indexed .env, YAML, JSON, or log configuration files.',
        query: `site:${domain} (ext:env OR ext:yml OR ext:yaml OR ext:log OR ext:conf OR ext:bak)`,
        base: 'https://www.google.com/search?q=',
      },
      {
        id: 'dork-docs',
        engine: 'Google',
        title: 'Public Documents & Spreadsheets',
        purpose: 'Locate PDFs, spreadsheets, and presentations that may hold author metadata.',
        query: `site:${domain} (ext:pdf OR ext:xlsx OR ext:docx OR ext:pptx OR ext:csv)`,
        base: 'https://www.google.com/search?q=',
      },
      {
        id: 'dork-portals',
        engine: 'Google',
        title: 'Login & Admin Portals',
        purpose: 'Surface administrative interfaces, SSO endpoints, and staging panels.',
        query: `site:${domain} (inurl:admin OR inurl:login OR inurl:portal OR inurl:dashboard OR inurl:staging)`,
        base: 'https://www.google.com/search?q=',
      },
      {
        id: 'dork-dirs',
        engine: 'Google',
        title: 'Open Directory Listings',
        purpose: 'Find misconfigured web servers exposing raw directory indexes.',
        query: `site:${domain} intitle:"index of"`,
        base: 'https://www.google.com/search?q=',
      },
      {
        id: 'dork-github',
        engine: 'GitHub',
        title: 'GitHub Hardcoded References',
        purpose: 'Search public repositories for leaked tokens, internal URLs, or credentials.',
        query: `"${domain}" (password OR secret OR api_key OR token OR internal)`,
        base: 'https://github.com/search?type=code&q=',
      },
      {
        id: 'dork-shodan-ssl',
        engine: 'Shodan',
        title: 'Shodan TLS Certificate Host Match',
        purpose: 'Find internet hosts presenting SSL certificates issued for this domain.',
        query: `ssl:"${domain}"`,
        base: 'https://www.shodan.io/search?query=',
      },
      {
        id: 'dork-censys-host',
        engine: 'Censys',
        title: 'Censys Domain Infrastructure',
        purpose: 'Identify autonomous systems and exposed services tied to the domain.',
        query: `services.tls.certificates.leaf_data.names: ${domain}`,
        base: 'https://search.censys.io/search?resource=hosts&q=',
      },
    ];
    for (const item of items) {
      dorks.push({
        id: item.id,
        engine: item.engine,
        title: item.title,
        purpose: item.purpose,
        query: item.query,
        launchUrl: `${item.base}${encodeURIComponent(item.query)}`,
      });
    }
  }

  if (type === 'ip') {
    const items: Array<Omit<GeneratedDork, 'launchUrl'> & {base: string}> = [
      {
        id: 'dork-shodan-ip',
        engine: 'Shodan',
        title: 'Shodan Exact Host Lookup',
        purpose: 'Inspect open ports, banners, and historical scan snapshots.',
        query: `ip:${clean}`,
        base: 'https://www.shodan.io/search?query=',
      },
      {
        id: 'dork-censys-ip',
        engine: 'Censys',
        title: 'Censys IP Telemetry',
        purpose: 'Check exposed services, TLS fingerprints, and routing metadata.',
        query: `ip: ${clean}`,
        base: 'https://search.censys.io/search?resource=hosts&q=',
      },
      {
        id: 'dork-github-ip',
        engine: 'GitHub',
        title: 'GitHub IP References',
        purpose: 'Find hardcoded mentions of this IP in public source code or configs.',
        query: `"${clean}"`,
        base: 'https://github.com/search?type=code&q=',
      },
    ];
    for (const item of items) {
      dorks.push({
        id: item.id,
        engine: item.engine,
        title: item.title,
        purpose: item.purpose,
        query: item.query,
        launchUrl: `${item.base}${encodeURIComponent(item.query)}`,
      });
    }
  }

  if (type === 'username' || type === 'email') {
    const items: Array<Omit<GeneratedDork, 'launchUrl'> & {base: string}> = [
      {
        id: 'dork-user-exact',
        engine: 'Google',
        title: 'Cross-Web Handle Footprint',
        purpose: 'Find exact mentions of the handle across forums, pastes, and profiles.',
        query: `"${handle}" -site:facebook.com`,
        base: 'https://www.google.com/search?q=',
      },
      {
        id: 'dork-user-social',
        engine: 'Google',
        title: 'Social & Code Profile Discovery',
        purpose: 'Locate indexed social media and developer profiles for this handle.',
        query: `"${handle}" (site:github.com OR site:reddit.com OR site:x.com OR site:linkedin.com OR site:news.ycombinator.com)`,
        base: 'https://www.google.com/search?q=',
      },
      {
        id: 'dork-user-github',
        engine: 'GitHub',
        title: 'GitHub Author & Code Mentions',
        purpose: 'Search repositories referencing this handle or email.',
        query: `"${clean}"`,
        base: 'https://github.com/search?type=code&q=',
      },
    ];
    for (const item of items) {
      dorks.push({
        id: item.id,
        engine: item.engine,
        title: item.title,
        purpose: item.purpose,
        query: item.query,
        launchUrl: `${item.base}${encodeURIComponent(item.query)}`,
      });
    }
  }

  return dorks;
}

export function defangIoc(input: string): string {
  return input
    .replace(/https:\/\//gi, 'hxxps://')
    .replace(/http:\/\//gi, 'hxxp://')
    .replace(/\./g, '[.]')
    .replace(/@/g, '[@]');
}

export function refangIoc(input: string): string {
  return input
    .replace(/hxxps:\/\//gi, 'https://')
    .replace(/hxxp:\/\//gi, 'http://')
    .replace(/\[\.\]/g, '.')
    .replace(/\[@\]/g, '@');
}

export function decodeJwt(token: string): {header: string; payload: string} | {error: string} {
  const parts = token.trim().split('.');
  if (parts.length < 2) {
    return {error: 'Invalid JWT structure (expected header.payload.signature).'};
  }
  try {
    const decodePart = (b64: string) => {
      const normalized = b64.replace(/-/g, '+').replace(/_/g, '/');
      const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
      const bin = atob(padded);
      const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      const text = new TextDecoder().decode(bytes);
      return JSON.stringify(JSON.parse(text), null, 2);
    };
    return {
      header: decodePart(parts[0]),
      payload: decodePart(parts[1]),
    };
  } catch {
    return {error: 'Failed to decode Base64URL JSON segments.'};
  }
}

export async function computeHashesClient(input: string): Promise<{
  md5: string;
  sha1: string;
  sha256: string;
  sha512: string;
}> {
  const bytes = new TextEncoder().encode(input);
  const [s1, s256, s512] = await Promise.all([
    crypto.subtle.digest('SHA-1', bytes),
    crypto.subtle.digest('SHA-256', bytes),
    crypto.subtle.digest('SHA-512', bytes),
  ]);
  const toHex = (buf: ArrayBuffer) =>
    Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  return {
    md5: md5Hex(bytes),
    sha1: toHex(s1),
    sha256: toHex(s256),
    sha512: toHex(s512),
  };
}

// Compact RFC 1321 MD5 for Gravatar/hash matching in browser
function md5Hex(input: Uint8Array): string {
  const r = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
  ];
  const k = new Uint32Array(64);
  for (let i = 0; i < 64; i++) {
    k[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;
  }

  const origLenBits = input.length * 8;
  const padLen = ((56 - ((input.length + 1) % 64)) + 64) % 64;
  const total = new Uint8Array(input.length + 1 + padLen + 8);
  total.set(input);
  total[input.length] = 0x80;
  const view = new DataView(total.buffer);
  view.setUint32(total.length - 8, origLenBits >>> 0, true);
  view.setUint32(total.length - 4, Math.floor(origLenBits / 0x100000000) >>> 0, true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;

  for (let offset = 0; offset < total.length; offset += 64) {
    const m = new Uint32Array(16);
    for (let j = 0; j < 16; j++) {
      m[j] = view.getUint32(offset + j * 4, true);
    }
    let a = a0;
    let b = b0;
    let c = c0;
    let d = d0;
    for (let i = 0; i < 64; i++) {
      let f = 0;
      let g = 0;
      if (i < 16) {
        f = (b & c) | (~b & d);
        g = i;
      } else if (i < 32) {
        f = (d & b) | (~d & c);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        f = b ^ c ^ d;
        g = (3 * i + 5) % 16;
      } else {
        f = c ^ (b | ~d);
        g = (7 * i) % 16;
      }
      const temp = d;
      d = c;
      c = b;
      const sum = (a + f + k[i] + m[g]) >>> 0;
      const rot = (sum << r[i]) | (sum >>> (32 - r[i]));
      b = (b + rot) >>> 0;
      a = temp;
    }
    a0 = (a0 + a) >>> 0;
    b0 = (b0 + b) >>> 0;
    c0 = (c0 + c) >>> 0;
    d0 = (d0 + d) >>> 0;
  }

  const out = new Uint8Array(16);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, a0, true);
  outView.setUint32(4, b0, true);
  outView.setUint32(8, c0, true);
  outView.setUint32(12, d0, true);
  return Array.from(out)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export interface ParsedEmailHeaders {
  from?: string;
  to?: string;
  subject?: string;
  date?: string;
  returnPath?: string;
  messageId?: string;
  authenticationResults?: string;
  originatingIps: string[];
  hops: Array<{hop: number; raw: string; ips: string[]}>;
}

export function parseRawEmailHeaders(raw: string): ParsedEmailHeaders {
  const unfolded = raw.replace(/\r?\n[ \t]+/g, ' ');
  const lines = unfolded.split(/\r?\n/);

  const getHeader = (name: string) => {
    const prefix = `${name.toLowerCase()}:`;
    const match = lines.find((l) => l.toLowerCase().startsWith(prefix));
    return match ? match.slice(prefix.length).trim() : undefined;
  };

  const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
  const allIps = new Set<string>();
  const hops: Array<{hop: number; raw: string; ips: string[]}> = [];

  const receivedLines = lines.filter((l) => l.toLowerCase().startsWith('received:'));
  receivedLines.reverse().forEach((line, idx) => {
    const val = line.slice('received:'.length).trim();
    const ips = Array.from(new Set(val.match(ipRegex) ?? [])).filter(
      (ip) => !ip.startsWith('127.') && !ip.startsWith('10.') && !ip.startsWith('192.168.')
    );
    ips.forEach((ip) => allIps.add(ip));
    hops.push({hop: idx + 1, raw: val, ips});
  });

  const xOrig = getHeader('x-originating-ip');
  if (xOrig) {
    (xOrig.match(ipRegex) ?? []).forEach((ip) => allIps.add(ip));
  }

  return {
    from: getHeader('from'),
    to: getHeader('to'),
    subject: getHeader('subject'),
    date: getHeader('date'),
    returnPath: getHeader('return-path'),
    messageId: getHeader('message-id'),
    authenticationResults: getHeader('authentication-results'),
    originatingIps: Array.from(allIps),
    hops,
  };
}

export interface ImageForensicsResult {
  fileName: string;
  sizeBytes: number;
  mimeType: string;
  sha256: string;
  width?: number;
  height?: number;
  exifTags: Array<{tag: string; value: string}>;
  geotagStatus?: 'gps_verified' | 'no_geotag';
  captureTimestamp?: string;
  gps?: {
    lat: number;
    lng: number;
    altitude?: number;
    bearing?: number;
    accuracyMeters?: number;
  };
}

const EXIF_TAG_NAMES: Record<number, string> = {
  0x010f: 'Device / Camera Make',
  0x0110: 'Device / Camera Model',
  0x0112: 'Orientation',
  0x0131: 'OS / Software',
  0x0132: 'Modify Date',
  0x013b: 'Artist / Owner',
  0x8298: 'Copyright',
  0x9003: 'DateTime Original',
  0x9004: 'Create Date',
  0xa430: 'Camera Owner Name',
  0xa431: 'Body Serial Number',
  0xa433: 'Lens Make',
  0xa434: 'Lens Model',
};

export async function inspectImageFileClient(file: File): Promise<ImageForensicsResult> {
  const buffer = await file.arrayBuffer();
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  const sha256 = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  const dimensions = await new Promise<{width?: number; height?: number}>((resolve) => {
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = () => {
      URL.revokeObjectURL(url);
      resolve({width: img.naturalWidth, height: img.naturalHeight});
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      resolve({});
    };
    img.src = url;
  });

  const normalizeClientExifDate = (raw: string): string | undefined => {
    const trimmed = raw.trim().replace(/\0/g, '');
    if (!trimmed) return undefined;
    const exifMatch = trimmed.match(/^(\d{4}):(\d{2}):(\d{2})(?:[ T](\d{2}):(\d{2}):(\d{2}))?/);
    if (exifMatch) {
      const datePart = `${exifMatch[1]}-${exifMatch[2]}-${exifMatch[3]}`;
      const timePart = exifMatch[4] ? `T${exifMatch[4]}:${exifMatch[5]}:${exifMatch[6]}Z` : 'T00:00:00Z';
      return `${datePart}${timePart}`;
    }
    const parsed = Date.parse(trimmed);
    return Number.isNaN(parsed) ? undefined : new Date(parsed).toISOString();
  };

  const exifTags: Array<{tag: string; value: string}> = [];
  let gps:
    | {
        lat: number;
        lng: number;
        altitude?: number;
        bearing?: number;
        accuracyMeters?: number;
      }
    | undefined;
  let captureTimestamp: string | undefined;
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);
  const readAsciiSlice = (start: number, len: number): string => {
    if (start < 0 || start + len > bytes.length) return '';
    let s = '';
    for (let i = 0; i < len; i++) s += String.fromCharCode(bytes[start + i]);
    return s;
  };
  const utf8Decoder = new TextDecoder('utf-8', {fatal: false});

  const parseTiffBrowser = (tiffStart: number) => {
    if (tiffStart < 0 || tiffStart + 8 > view.byteLength) return;
    const order = readAsciiSlice(tiffStart, 2);
    if (order !== 'II' && order !== 'MM') return;
    const littleEndian = order === 'II';
    const ifdOffset = view.getUint32(tiffStart + 4, littleEndian);

    const readAscii = (entryOffset: number, count: number): string => {
      if (count <= 1 || count >= 256) return '';
      const valOffset =
        count <= 4
          ? entryOffset + 8
          : tiffStart + view.getUint32(entryOffset + 8, littleEndian);
      if (valOffset < 0 || valOffset + count > view.byteLength) return '';
      let text = '';
      for (let c = 0; c < count - 1; c++) {
        const ch = view.getUint8(valOffset + c);
        if (ch === 0) break;
        text += String.fromCharCode(ch);
      }
      return text.trim();
    };

    const readRationals = (entryOffset: number, count: number): number[] => {
      if (count <= 0 || count > 8) return [];
      const valOffset = tiffStart + view.getUint32(entryOffset + 8, littleEndian);
      if (valOffset < 0 || valOffset + count * 8 > view.byteLength) return [];
      const out: number[] = [];
      for (let i = 0; i < count; i++) {
        const num = view.getUint32(valOffset + i * 8, littleEndian);
        const den = view.getUint32(valOffset + i * 8 + 4, littleEndian);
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
      gpsDate?: string;
      gpsTimeHms?: number[] | null;
      imgDirection?: number;
      imgDirectionRef?: string;
      hErrorMeters?: number;
    } = {
      latRef: 'N',
      lngRef: 'E',
      latDms: null,
      lngDms: null,
    };

    const readGpsIfd = (dirStart: number) => {
      if (dirStart < 0 || dirStart + 2 > view.byteLength) return;
      const entries = view.getUint16(dirStart, littleEndian);
      for (let i = 0; i < entries; i++) {
        const entryOffset = dirStart + 2 + i * 12;
        if (entryOffset + 12 > view.byteLength) break;
        const tagId = view.getUint16(entryOffset, littleEndian);
        const fieldType = view.getUint16(entryOffset + 2, littleEndian);
        const count = view.getUint32(entryOffset + 4, littleEndian);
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
          gpsRaw.altRef = view.getUint8(entryOffset + 8);
        } else if (tagId === 0x0006 && (fieldType === 5 || fieldType === 10) && count === 1) {
          const alt = readRationals(entryOffset, 1);
          if (alt.length === 1 && Number.isFinite(alt[0])) {
            gpsRaw.altitude = Math.round(alt[0] * 10) / 10;
          }
        } else if (tagId === 0x0007 && (fieldType === 5 || fieldType === 10) && count === 3) {
          gpsRaw.gpsTimeHms = readRationals(entryOffset, 3);
        } else if (tagId === 0x0010 && fieldType === 2) {
          const v = readAscii(entryOffset, count);
          if (v) gpsRaw.imgDirectionRef = v.toUpperCase();
        } else if (tagId === 0x0011 && (fieldType === 5 || fieldType === 10) && count === 1) {
          const dir = readRationals(entryOffset, 1);
          if (dir.length === 1 && Number.isFinite(dir[0]) && dir[0] >= 0 && dir[0] <= 360) {
            gpsRaw.imgDirection = Math.round(dir[0] * 10) / 10;
          }
        } else if (tagId === 0x001d && fieldType === 2) {
          const v = readAscii(entryOffset, count);
          if (v) gpsRaw.gpsDate = v;
        } else if (tagId === 0x001f && (fieldType === 5 || fieldType === 10) && count === 1) {
          const err = readRationals(entryOffset, 1);
          if (err.length === 1 && Number.isFinite(err[0]) && err[0] >= 0) {
            gpsRaw.hErrorMeters = Math.round(err[0] * 10) / 10;
          }
        }
      }
    };

    const visited = new Set<number>();
    const readIfd = (dirStart: number) => {
      if (dirStart < 0 || dirStart + 2 > view.byteLength || visited.has(dirStart)) return;
      visited.add(dirStart);
      const entries = view.getUint16(dirStart, littleEndian);
      for (let i = 0; i < entries; i++) {
        const entryOffset = dirStart + 2 + i * 12;
        if (entryOffset + 12 > view.byteLength) break;
        const tagId = view.getUint16(entryOffset, littleEndian);
        const fieldType = view.getUint16(entryOffset + 2, littleEndian);
        const count = view.getUint32(entryOffset + 4, littleEndian);

        if (tagId === 0x8769) {
          const subIfdRel = view.getUint32(entryOffset + 8, littleEndian);
          readIfd(tiffStart + subIfdRel);
        } else if (tagId === 0x8825) {
          const gpsIfdRel = view.getUint32(entryOffset + 8, littleEndian);
          readGpsIfd(tiffStart + gpsIfdRel);
        } else if (EXIF_TAG_NAMES[tagId] && fieldType === 2) {
          const text = readAscii(entryOffset, count);
          if (text && !exifTags.some((t) => t.tag === EXIF_TAG_NAMES[tagId])) {
            exifTags.push({tag: EXIF_TAG_NAMES[tagId], value: text});
          }
        }
      }
    };
    readIfd(tiffStart + ifdOffset);

    if (gpsRaw.gpsDate) {
      const hms =
        gpsRaw.gpsTimeHms && gpsRaw.gpsTimeHms.length === 3
          ? ` ${gpsRaw.gpsTimeHms.map((n) => String(Math.floor(n)).padStart(2, '0')).join(':')}`
          : '';
      const combined = `${gpsRaw.gpsDate}${hms}`;
      const normalizedGpsTs = normalizeClientExifDate(combined);
      if (normalizedGpsTs && !captureTimestamp) captureTimestamp = normalizedGpsTs;
      if (!exifTags.some((t) => t.tag === 'GPS Timestamp')) {
        exifTags.push({tag: 'GPS Timestamp', value: `${combined} UTC`.trim()});
      }
    }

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
          ...(gpsRaw.imgDirection !== undefined ? {bearing: gpsRaw.imgDirection} : {}),
          ...(gpsRaw.hErrorMeters !== undefined ? {accuracyMeters: gpsRaw.hErrorMeters} : {}),
        };
        if (!exifTags.some((t) => t.tag === 'GPS Coordinates')) {
          exifTags.push({
            tag: 'GPS Coordinates',
            value: `${lat.toFixed(6)}, ${lng.toFixed(6)}`,
          });
        }
        if (signedAlt !== undefined && !exifTags.some((t) => t.tag === 'GPS Altitude')) {
          exifTags.push({
            tag: 'GPS Altitude',
            value: `${signedAlt} m`,
          });
        }
        if (gpsRaw.imgDirection !== undefined && !exifTags.some((t) => t.tag === 'GPS Bearing')) {
          exifTags.push({
            tag: 'GPS Bearing',
            value: `${gpsRaw.imgDirection}° ${gpsRaw.imgDirectionRef || 'T'}`.trim(),
          });
        }
        if (gpsRaw.hErrorMeters !== undefined && !exifTags.some((t) => t.tag === 'GPS Accuracy')) {
          exifTags.push({
            tag: 'GPS Accuracy',
            value: `±${gpsRaw.hErrorMeters} m`,
          });
        }
      }
    }
  };

  let xmpPacket = '';

  // 1. JPEG APP1 segments (scan all APP1 without stopping on XMP)
  if (view.byteLength > 12 && view.getUint16(0, false) === 0xffd8) {
    let offset = 2;
    while (offset + 4 < view.byteLength) {
      const marker = view.getUint16(offset, false);
      if (marker === 0xffda || marker === 0xffd9) break;
      if ((marker & 0xff00) !== 0xff00) break;
      const segLen = view.getUint16(offset + 2, false);
      if (segLen < 2) break;
      const segEnd = Math.min(view.byteLength, offset + 2 + segLen);
      if (marker === 0xffe1 && segLen > 10) {
        const header = readAsciiSlice(offset + 4, 4);
        if (header === 'Exif') {
          parseTiffBrowser(offset + 10);
        } else if (offset + 33 <= segEnd && readAsciiSlice(offset + 4, 28).includes('ns.adobe.com/xap')) {
          xmpPacket += utf8Decoder.decode(bytes.subarray(offset + 33, segEnd));
        }
      }
      offset += 2 + segLen;
    }
  }
  // 2. PNG eXIf + XMP chunks
  else if (
    view.byteLength > 16 &&
    view.getUint32(0, false) === 0x89504e47 &&
    view.getUint32(4, false) === 0x0d0a1a0a
  ) {
    let offset = 8;
    while (offset + 12 <= view.byteLength) {
      const chunkLen = view.getUint32(offset, false);
      const chunkType = readAsciiSlice(offset + 4, 4);
      const dataStart = offset + 8;
      const dataEnd = Math.min(view.byteLength, dataStart + chunkLen);
      if (chunkType === 'eXIf' && dataEnd - dataStart >= 8) {
        const tiffOff = readAsciiSlice(dataStart, 4) === 'Exif' ? dataStart + 6 : dataStart;
        parseTiffBrowser(tiffOff);
      } else if (chunkType === 'iTXt' || chunkType === 'tEXt') {
        const chunkText = utf8Decoder.decode(bytes.subarray(dataStart, dataEnd));
        if (chunkText.includes('GPSLatitude') || chunkText.includes('ns.adobe.com/xap')) {
          xmpPacket += chunkText;
        }
      } else if (chunkType === 'IEND') {
        break;
      }
      if (chunkLen > view.byteLength) break;
      offset = dataStart + chunkLen + 4;
    }
  }
  // 3. WebP EXIF + XMP chunks
  else if (
    view.byteLength > 16 &&
    readAsciiSlice(0, 4) === 'RIFF' &&
    readAsciiSlice(8, 4) === 'WEBP'
  ) {
    let offset = 12;
    while (offset + 8 <= view.byteLength) {
      const chunkId = readAsciiSlice(offset, 4);
      const chunkSize = view.getUint32(offset + 4, true);
      const dataStart = offset + 8;
      const dataEnd = Math.min(view.byteLength, dataStart + chunkSize);
      if (chunkId === 'EXIF' && dataEnd - dataStart >= 8) {
        const tiffOff = readAsciiSlice(dataStart, 4) === 'Exif' ? dataStart + 6 : dataStart;
        parseTiffBrowser(tiffOff);
      } else if (chunkId === 'XMP ') {
        xmpPacket += utf8Decoder.decode(bytes.subarray(dataStart, dataEnd));
      }
      offset = dataStart + chunkSize + (chunkSize % 2);
    }
  }
  // 4. Raw TIFF
  else if (
    view.byteLength > 8 &&
    (readAsciiSlice(0, 4) === 'II*\0' || readAsciiSlice(0, 4) === 'MM\0*')
  ) {
    parseTiffBrowser(0);
  }

  // Fallback XMP GPS extraction
  if (!gps && xmpPacket) {
    const parseXmpCoord = (raw: string, isLat: boolean): number | null => {
      const cleaned = raw.trim();
      const m = cleaned.match(/^(-?\d{1,3}),(\d{1,2}(?:\.\d+)?)(?:,(\d{1,2}(?:\.\d+)?))?([NSEW])?$/i);
      if (m) {
        let val = Math.abs(Number(m[1])) + Number(m[2]) / 60 + (m[3] ? Number(m[3]) : 0) / 3600;
        const ref = (m[4] || '').toUpperCase();
        if (Number(m[1]) < 0 || ref === 'S' || ref === 'W') val = -val;
        const limit = isLat ? 90 : 180;
        if (Number.isFinite(val) && Math.abs(val) <= limit && val !== 0) return val;
      }
      const n = Number(cleaned);
      const limit = isLat ? 90 : 180;
      return Number.isFinite(n) && Math.abs(n) <= limit && n !== 0 ? n : null;
    };
    const latStr =
      xmpPacket.match(/exif:GPSLatitude\s*=\s*["']([^"']+)["']/i)?.[1] ??
      xmpPacket.match(/<exif:GPSLatitude>\s*([^<]+?)\s*<\/exif:GPSLatitude>/i)?.[1];
    const lngStr =
      xmpPacket.match(/exif:GPSLongitude\s*=\s*["']([^"']+)["']/i)?.[1] ??
      xmpPacket.match(/<exif:GPSLongitude>\s*([^<]+?)\s*<\/exif:GPSLongitude>/i)?.[1];
    if (latStr && lngStr) {
      const lat = parseXmpCoord(latStr, true);
      const lng = parseXmpCoord(lngStr, false);
      if (lat !== null && lng !== null) {
        gps = {lat, lng};
        exifTags.push({
          tag: 'GPS Coordinates (XMP)',
          value: `${lat.toFixed(6)}, ${lng.toFixed(6)}`,
        });
      }
    }
  }

  if (!captureTimestamp) {
    const dtTag =
      exifTags.find((t) => t.tag === 'DateTime Original')?.value ||
      exifTags.find((t) => t.tag === 'Create Date')?.value ||
      exifTags.find((t) => t.tag === 'Modify Date')?.value;
    if (dtTag) captureTimestamp = normalizeClientExifDate(dtTag);
  }
  if (!captureTimestamp && xmpPacket) {
    const xmpDt =
      xmpPacket.match(/(?:exif:GPSDateTime|xmp:CreateDate|photoshop:DateCreated)\s*=\s*["']([^"']+)["']/i)?.[1] ??
      xmpPacket.match(/<(?:exif:GPSDateTime|xmp:CreateDate|photoshop:DateCreated)>\s*([^<]+?)\s*<\/(?:exif:GPSDateTime|xmp:CreateDate|photoshop:DateCreated)>/i)?.[1];
    if (xmpDt) captureTimestamp = normalizeClientExifDate(xmpDt);
  }

  return {
    fileName: file.name,
    sizeBytes: file.size,
    mimeType: file.type || 'application/octet-stream',
    sha256,
    width: dimensions.width,
    height: dimensions.height,
    exifTags,
    geotagStatus: gps ? 'gps_verified' : 'no_geotag',
    ...(captureTimestamp ? {captureTimestamp} : {}),
    gps,
  };
}

export interface UploadedFileForExport extends FileAnalysisResult {
  previewUrl?: string;
}

export interface DossierExportContext {
  activeResult?: InvestigationResult | null;
  resultsHistory?: InvestigationResult[];
  uploadedFiles?: UploadedFileForExport[];
  headerTraces?: HeaderTraceResponse[];
  myIpTelemetry?: MyIpTelemetry | null;
}

function mdEscape(val: string | number | undefined | null): string {
  if (val === undefined || val === null) return '';
  return String(val).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim();
}

function htmlEscape(val: string | number | undefined | null): string {
  if (val === undefined || val === null) return '';
  return String(val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function appendInvestigationSection(lines: string[], res: InvestigationResult, index: number) {
  lines.push(
    ``,
    `---`,
    ``,
    `## Target Investigation #${index + 1}: \`${res.target}\` (${res.detectedType.toUpperCase()})`,
    `- **Investigated At**: ${res.timestamp}`,
    `- **Scan Duration**: ${res.durationMs} ms`,
    ...(res.warnings.length > 0 ? [`- **Warnings / Notes**: ${res.warnings.join('; ')}`] : [])
  );

  if (res.threatAssessment) {
    const ta = res.threatAssessment;
    lines.push(
      ``,
      `### Autonomous Trust & Threat Telemetry`,
      `- **Risk Score**: ${ta.riskScore}/100 · ${ta.threatLevel} Risk`,
      `- **Bot Probability**: ${ta.botProbability}%`,
      `- **Autonomous Defense Action**: ${ta.autonomousActionRecommended}`,
      `- **Key Risk Indicators**: ${ta.indicators.join('; ')}`
    );
  }

  if (res.threatIntel) {
    lines.push(
      ``,
      `### Live Threat Intelligence & Malware Repository Correlation`,
      `- **Correlated IOCs**: ${res.threatIntel.correlatedIocs.length}`,
      `- **Active Malware/C2 Hits**: ${res.threatIntel.activeMalwareMatches} · **CISA KEV Matches**: ${res.threatIntel.cisaKevMatches}`,
      ...(res.threatIntel.matches.length > 0
        ? res.threatIntel.matches.map(
            (m) =>
              `  - [${m.severity.toUpperCase()}] \`${m.ioc}\` (${m.feedSource}) — ${m.malwareFamily || m.threatType} (${m.confidence}% confidence)`
          )
        : [`  - Clean across ${res.threatIntel.feedsChecked.filter((f) => f.status !== 'unavailable').length} live repositories`])
    );
  }

  if (res.autonomousLog && res.autonomousLog.length > 0) {
    lines.push(
      ``,
      `### Autonomous Execution Hops`,
      ...res.autonomousLog.map(
        (h) => `- **Hop ${h.hop} (${h.action})**: \`${h.target}\` -> ${h.findings}`
      )
    );
  }

  if (res.transactionIntel) {
    const tx = res.transactionIntel;
    lines.push(
      ``,
      `### Financial Transaction Forensics`,
      `- **Payment Provider**: ${tx.provider}`,
      `- **Reference Code / TXID**: \`${tx.transactionCode}\``,
      ...(tx.amount ? [`- **Amount**: ${tx.amount}`] : []),
      ...(tx.senderName ? [`- **Sender Party**: ${tx.senderName}`] : []),
      ...(tx.recipientName ? [`- **Recipient Party**: ${tx.recipientName}`] : []),
      ...(tx.senderPhone ? [`- **Associated Phone Number**: ${tx.senderPhone}`] : []),
      `- **Legal Lookup Registries**: ${tx.legalLookupLinks.map((l) => `[${l.label}](${l.url})`).join(' | ')}`
    );
  }

  // 1. Names, Bios, Jobs/Companies, Websites & Locations gleaned from social/email/web
  const foundProfiles = (res.usernameChecks ?? []).filter((p) => p.status === 'found');
  const extractedNames = new Set<string>();
  const extractedCompaniesJobs = new Set<string>();
  const extractedWebsites = new Set<string>();
  const extractedLocations = new Set<string>();

  if (res.emailIntel?.gravatarDisplayName) {
    extractedNames.add(res.emailIntel.gravatarDisplayName);
  }
  if (res.geoIp) {
    const loc = [res.geoIp.city, res.geoIp.region, res.geoIp.country].filter(Boolean).join(', ');
    if (loc) extractedLocations.add(loc);
  }
  for (const p of foundProfiles) {
    const meta = p.metadata ?? {};
    if (typeof meta.Name === 'string' && meta.Name.trim()) extractedNames.add(meta.Name.trim());
    if (typeof meta.Company === 'string' && meta.Company.trim()) {
      extractedCompaniesJobs.add(meta.Company.trim());
    }
    if (typeof meta.Bio === 'string' && meta.Bio.trim()) {
      extractedCompaniesJobs.add(`${p.platform} Bio: ${meta.Bio.trim()}`);
    }
    if (typeof meta.Location === 'string' && meta.Location.trim()) {
      extractedLocations.add(`${meta.Location.trim()} (${p.platform})`);
    }
    if (typeof meta.Website === 'string' && meta.Website.trim()) {
      extractedWebsites.add(meta.Website.trim());
    }
  }
  for (const site of res.discoveredSites ?? []) {
    extractedWebsites.add(`https://${site.domain}`);
  }
  if (res.httpSurface?.url) {
    extractedWebsites.add(res.httpSurface.url);
  }
  for (const loc of res.profileLocations ?? []) {
    const coordStr =
      typeof loc.latitude === 'number' && typeof loc.longitude === 'number'
        ? ` · ${loc.latitude.toFixed(5)}, ${loc.longitude.toFixed(5)}`
        : '';
    extractedLocations.add(`${loc.locationText} (${loc.source}${coordStr})`);
  }

  if (
    extractedNames.size > 0 ||
    extractedCompaniesJobs.size > 0 ||
    extractedLocations.size > 0 ||
    extractedWebsites.size > 0
  ) {
    lines.push(``, `### Target Identity & Profile Snapshot`);
    if (extractedNames.size > 0) {
      lines.push(`- **Names / Aliases**: ${Array.from(extractedNames).join('; ')}`);
    }
    if (extractedCompaniesJobs.size > 0) {
      lines.push(`- **Jobs / Companies / Bios**: ${Array.from(extractedCompaniesJobs).join(' | ')}`);
    }
    if (extractedLocations.size > 0) {
      lines.push(`- **Locations**: ${Array.from(extractedLocations).join(' | ')}`);
    }
    if (extractedWebsites.size > 0) {
      lines.push(`- **Websites / URLs**: ${Array.from(extractedWebsites).join(', ')}`);
    }
  }

  // 2. Email & Gmail Intelligence
  if (res.emailIntel) {
    const em = res.emailIntel;
    lines.push(
      ``,
      `### Email & Gmail Intelligence`,
      `- **Email Address**: \`${em.email}\``,
      `- **Local Part / Username**: \`${em.localPart}\``,
      `- **Mail Domain**: \`${em.domain}\``,
      `- **Provider Type**: ${em.isFreeProvider ? 'Free / Webmail Provider' : 'Custom / Organization Domain'}${em.isDisposableCandidate ? ' (Disposable Candidate)' : ''}`,
      `- **Gravatar Profile**: ${em.gravatarFound ? `Found — ${em.gravatarDisplayName ?? 'No display name'} (${em.gravatarProfileUrl ?? em.gravatarUrl ?? ''})` : 'None found'}`,
      `- **MX Mail Servers (${em.mxHosts.length})**: ${em.mxHosts.length > 0 ? em.mxHosts.join(', ') : 'None'}`,
      `- **SPF Record**: ${em.spfRecord ? `\`${em.spfRecord}\`` : 'None'}`,
      `- **DMARC Record**: ${em.dmarcRecord ? `\`${em.dmarcRecord}\`` : 'None'}`
    );
    if (em.spfIncludes && em.spfIncludes.length > 0) {
      lines.push(`- **SPF Included Domains**: ${em.spfIncludes.join(', ')}`);
    }
    if (em.spfAuthorizedRanges && em.spfAuthorizedRanges.length > 0) {
      lines.push(`- **SPF Authorized IP Netblocks**: ${em.spfAuthorizedRanges.join(', ')}`);
    }
    if (em.gmailPrivacyNote) {
      lines.push(`- **Relay Note**: ${em.gmailPrivacyNote}`);
    }
    if (em.mxIps && em.mxIps.length > 0) {
      lines.push(
        ``,
        `#### Resolved Mail Server IPs & GeoIP`,
        `| MX Host | IP | Location | Coordinates | ASN / Org | Reverse DNS |`,
        `| --- | --- | --- | --- | --- | --- |`
      );
      for (const mx of em.mxIps) {
        const loc = [mx.city, mx.region, mx.country].filter(Boolean).join(', ') || 'Unknown';
        const coords =
          typeof mx.latitude === 'number' && typeof mx.longitude === 'number'
            ? `${mx.latitude.toFixed(5)}, ${mx.longitude.toFixed(5)}`
            : '-';
        const org = [mx.asn, mx.org].filter(Boolean).join(' ') || '-';
        lines.push(
          `| ${mdEscape(mx.mxHost)} | \`${mx.ip}\` | ${mdEscape(loc)} | ${coords} | ${mdEscape(org)} | ${mdEscape(mx.reverseDns) || '-'} |`
        );
      }
    }
  }

  // 3. IP Address, GeoIP Location & Multi-Source IP OSINT
  if (res.geoIp || res.ipOsint) {
    lines.push(``, `### IP Address, GeoIP Location & Network Infrastructure`);
    if (res.geoIp) {
      const g = res.geoIp;
      const loc = [g.city, g.region, g.country, g.countryCode ? `(${g.countryCode})` : '']
        .filter(Boolean)
        .join(', ');
      lines.push(
        `- **IP Address**: \`${g.ip}\``,
        `- **Location**: ${loc || 'Unknown'}`,
        `- **Timezone**: ${g.timezone ?? 'Unknown'}`,
        `- **ISP / Organization / ASN**: ${[g.asn, g.org, g.isp].filter(Boolean).join(' · ') || 'Unknown'}`,
        `- **Reverse DNS (PTR)**: ${g.reverseDns ? `\`${g.reverseDns}\`` : 'None'}`
      );
      if (typeof g.latitude === 'number' && typeof g.longitude === 'number') {
        const lat = g.latitude.toFixed(6);
        const lng = g.longitude.toFixed(6);
        lines.push(
          `- **GPS / Geo Coordinates**: \`${lat}, ${lng}\` ([Open in Google Maps](https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${lat},${lng}`)}))`
        );
      }
    }
    if (res.ipOsint) {
      const ipo = res.ipOsint;
      lines.push(
        `- **Network Classification**: ${ipo.networkClassification}${ipo.anycast ? ' (Anycast)' : ''}`,
        `- **Announced BGP Prefix**: ${ipo.bgpPrefix ? `\`${ipo.bgpPrefix}\`` : 'Unknown'}${ipo.asns && ipo.asns.length > 0 ? ` (ASNs: ${ipo.asns.join(', ')})` : ''}`,
        `- **Open Ports (Shodan InternetDB)**: ${ipo.openPorts.length > 0 ? ipo.openPorts.join(', ') : 'None reported'}`,
        `- **Hostnames**: ${ipo.hostnames.length > 0 ? ipo.hostnames.join(', ') : 'None'}`,
        ...(ipo.cpes.length > 0 ? [`- **Detected Software / CPEs**: ${ipo.cpes.join(', ')}`] : []),
        ...(ipo.vulns.length > 0 ? [`- **Known CVEs**: ${ipo.vulns.join(', ')}`] : []),
        ...(ipo.tags.length > 0 ? [`- **Host Tags**: ${ipo.tags.join(', ')}`] : [])
      );
      if (ipo.locatorSources.length > 0) {
        lines.push(
          ``,
          `#### Cross-Verified IP Locator Databases`,
          `| Provider | City | Region | Country | Coordinates | Org / ASN |`,
          `| --- | --- | --- | --- | --- | --- |`
        );
        for (const s of ipo.locatorSources) {
          const coords =
            typeof s.latitude === 'number' && typeof s.longitude === 'number'
              ? `${s.latitude.toFixed(4)}, ${s.longitude.toFixed(4)}`
              : '-';
          lines.push(
            `| ${mdEscape(s.provider)} | ${mdEscape(s.city) || '-'} | ${mdEscape(s.region) || '-'} | ${mdEscape(s.country) || '-'} | ${coords} | ${mdEscape(s.org) || '-'} |`
          );
        }
      }
    }
  }

  // 4. RDAP Ownership & Registration
  if (res.rdap) {
    const r = res.rdap;
    lines.push(
      ``,
      `### Ownership & Registration (RDAP / WHOIS)`,
      ...(r.registrar ? [`- **Registrar / Organization**: ${r.registrar}`] : []),
      ...(r.name ? [`- **Registry Name / Handle**: ${r.name}${r.handle ? ` (${r.handle})` : ''}`] : []),
      ...(r.cidr ? [`- **IP Netblock (CIDR)**: \`${r.cidr}\``] : []),
      ...(r.country ? [`- **Country**: ${r.country}`] : []),
      ...(r.createdAt ? [`- **Created**: ${r.createdAt}`] : []),
      ...(r.updatedAt ? [`- **Updated**: ${r.updatedAt}`] : []),
      ...(r.expiresAt ? [`- **Expires**: ${r.expiresAt}`] : []),
      ...(r.nameservers.length > 0 ? [`- **Nameservers**: ${r.nameservers.join(', ')}`] : []),
      ...(r.statuses.length > 0 ? [`- **Statuses**: ${r.statuses.join(', ')}`] : [])
    );
  }

  // 5. Websites, HTTP Surface, Discovered Sites, Subdomains & DNS
  if (res.httpSurface) {
    const h = res.httpSurface;
    lines.push(
      ``,
      `### Website & HTTP Server Profile`,
      `- **URL**: ${h.url}`,
      `- **HTTP Status**: ${h.statusCode}`,
      ...(h.title ? [`- **Page Title**: ${h.title}`] : []),
      ...(h.server ? [`- **Web Server**: ${h.server}`] : []),
      ...(h.poweredBy ? [`- **Powered By**: ${h.poweredBy}`] : []),
      ...(h.redirectLocation ? [`- **Redirect**: ${h.redirectLocation}`] : []),
      ...(h.technologies.length > 0 ? [`- **Detected Technologies**: ${h.technologies.join(', ')}`] : [])
    );
  }

  if (res.wayback?.available) {
    lines.push(
      `- **Wayback Archive Snapshot**: ${res.wayback.snapshotUrl ?? 'Available'}${res.wayback.timestamp ? ` (${res.wayback.timestamp})` : ''}`
    );
  }

  if (res.discoveredSites && res.discoveredSites.length > 0) {
    lines.push(
      ``,
      `### Matching / Discovered Websites (${res.discoveredSites.length})`,
      `| Website / Domain | Resolved IP | Mail Enabled |`,
      `| --- | --- | --- |`
    );
    for (const site of res.discoveredSites) {
      lines.push(`| ${mdEscape(site.domain)} | \`${site.ip}\` | ${site.hasMail ? 'Yes' : 'No'} |`);
    }
  }

  if (res.subdomains && res.subdomains.length > 0) {
    lines.push(
      ``,
      `### Certificate Transparency Subdomains (${res.subdomains.length})`,
      `| Hostname | Issuer | Valid Until |`,
      `| --- | --- | --- |`
    );
    for (const sub of res.subdomains.slice(0, 50)) {
      lines.push(
        `| \`${mdEscape(sub.hostname)}\` | ${mdEscape(sub.issuer) || '-'} | ${mdEscape(sub.notAfter) || '-'} |`
      );
    }
  }

  if (res.dns && res.dns.records.length > 0) {
    lines.push(
      ``,
      `### DNS Records (${res.dns.records.length})`,
      `| Type | Name | TTL | Data |`,
      `| --- | --- | --- | --- |`
    );
    for (const rec of res.dns.records.slice(0, 50)) {
      lines.push(
        `| ${mdEscape(rec.type)} | \`${mdEscape(rec.name)}\` | ${rec.ttl} | \`${mdEscape(rec.data)}\` |`
      );
    }
  }

  // 6. Social, Developer & Community Profiles
  if (foundProfiles.length > 0) {
    lines.push(
      ``,
      `### Discovered Online Accounts & Profiles (${foundProfiles.length})`,
      `| Platform | Category | Profile URL | Name / Job / Location / Details |`,
      `| --- | --- | --- | --- |`
    );
    for (const p of foundProfiles) {
      const metaEntries = Object.entries(p.metadata ?? {})
        .map(([k, v]) => `${k}: ${v}`)
        .join('; ');
      const detail = [p.summary, metaEntries].filter(Boolean).join(' · ');
      lines.push(
        `| ${mdEscape(p.platform)} | ${mdEscape(p.category)} | ${mdEscape(p.url)} | ${mdEscape(detail)} |`
      );
    }
  }

  if (res.profileLocations && res.profileLocations.length > 0) {
    lines.push(
      ``,
      `### Public Profile Locations (${res.profileLocations.length})`,
      `| Source | Location | Coordinates | Confidence | Evidence |`,
      `| --- | --- | --- | --- | --- |`
    );
    for (const loc of res.profileLocations) {
      const hasCoords = typeof loc.latitude === 'number' && typeof loc.longitude === 'number';
      const coordCell = hasCoords
        ? `[${loc.latitude!.toFixed(5)}, ${loc.longitude!.toFixed(5)}](https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${loc.latitude},${loc.longitude}`)})`
        : '-';
      const evCell = loc.evidenceUrl ? `[Source](${loc.evidenceUrl})` : '-';
      lines.push(
        `| ${mdEscape(loc.source)} | ${mdEscape(loc.locationText)}${loc.snippet ? ` — ${mdEscape(loc.snippet)}` : ''} | ${coordCell} | ${loc.confidence.toUpperCase()} | ${evCell} |`
      );
    }
  }

  // 7. Public Web Mentions & Articles
  if (res.webMentions && res.webMentions.length > 0) {
    lines.push(``, `### Public Web Mentions & Articles (${res.webMentions.length})`);
    for (const m of res.webMentions) {
      lines.push(
        `- **${m.source} (${m.category})**: [${m.title}](${m.url})${m.snippet ? ` — ${m.snippet}` : ''}`
      );
    }
  }

  // 7.5. Public Safety, Court & Registry Records
  if (res.publicRecords && res.publicRecords.length > 0) {
    lines.push(
      ``,
      `### Public Records, Law-Enforcement & Legal Checks (${res.publicRecords.length})`,
      `| Source | Category | Status | Record / Result | Reference |`,
      `| --- | --- | --- | --- | --- |`
    );
    for (const rec of res.publicRecords) {
      lines.push(
        `| ${mdEscape(rec.source)} | ${mdEscape(rec.category)} | ${rec.status.toUpperCase()} | ${mdEscape(rec.title)}${rec.summary ? ` — ${mdEscape(rec.summary)}` : ''} | [Open](${rec.url}) |`
      );
    }
  }

  // 8. Hash Intelligence
  if (res.hashIntel) {
    const hi = res.hashIntel;
    lines.push(
      ``,
      `### Cryptographic Hash Intelligence`,
      `- **Hash**: \`${hi.hash}\``,
      `- **Possible Algorithms**: ${hi.possibleTypes.join(', ')}`,
      `- **Length / Entropy**: ${hi.length} chars · ${hi.entropy.toFixed(2)} bits/char`,
      ...(hi.knownFile?.found
        ? [
            `- **Known File Match**: ${hi.knownFile.fileName ?? 'Unknown'} (${hi.knownFile.productName ?? 'N/A'}, ${hi.knownFile.source ?? ''})`,
          ]
        : [])
    );
  }

  // 8.5. MAC Address & Legal BSSID Location
  if (res.macIntel) {
    const mac = res.macIntel;
    lines.push(
      ``,
      `### MAC Address Vendor, Linked IP & Legal BSSID Location`,
      `- **Normalized MAC / OUI**: \`${mac.macNormalized}\` (OUI: \`${mac.ouiPrefix}\`)`,
      ...(mac.ipv6Eui64Suffix ? [`- **IPv6 EUI-64 Interface ID**: \`::${mac.ipv6Eui64Suffix}\``] : []),
      `- **Assignment Type**: ${mac.assignmentType} (${mac.isMulticast ? 'Multicast' : 'Unicast'})`,
      `- **Hardware Manufacturer**: ${mac.vendor || 'Unlisted / Randomized'}`,
      ...(mac.vendorAddress ? [`- **Manufacturer Address**: ${mac.vendorAddress}`] : []),
      `- **IP Hunt Summary**: ${mac.ipHuntNote}`,
      `- **Geolocation Note**: ${mac.geolocationNote}`
    );
    if (mac.linkedPublicIps.length > 0) {
      lines.push(
        ``,
        `| Linked Public IP | Source | Location / ISP | Evidence |`,
        `| --- | --- | --- | --- |`
      );
      for (const ipm of mac.linkedPublicIps) {
        const place = [ipm.city, ipm.region, ipm.country, ipm.org].filter(Boolean).join(', ') || '-';
        lines.push(
          `| \`${mdEscape(ipm.ip)}\` | ${mdEscape(ipm.source)} | ${mdEscape(place)} | ${ipm.evidenceUrl ? `[Open](${ipm.evidenceUrl})` : '-'} |`
        );
      }
    }
    if (mac.bssidLocations.length > 0) {
      lines.push(
        ``,
        `| Registry Source | Coordinates | Accuracy | Location / Address |`,
        `| --- | --- | --- | --- |`
      );
      for (const loc of mac.bssidLocations) {
        const coords = `${loc.latitude.toFixed(6)}, ${loc.longitude.toFixed(6)}`;
        lines.push(
          `| ${mdEscape(loc.source)} | [${coords}](https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${loc.latitude},${loc.longitude}`)}) | ${loc.rangeMeters ? `±${loc.rangeMeters}m` : '-'} | ${mdEscape(loc.address || [loc.city, loc.country].filter(Boolean).join(', ') || '-')} |`
        );
      }
    }
  }

  // 9. Discovered Entities & Relationships
  if (res.entities.length > 0) {
    lines.push(
      ``,
      `### Discovered Infrastructure & Entity Graph (${res.entities.length})`,
      `| Entity | Type | Relation | Details |`,
      `| --- | --- | --- | --- |`
    );
    for (const ent of res.entities.slice(0, 60)) {
      lines.push(
        `| \`${mdEscape(ent.label)}\` | ${mdEscape(ent.type)} | ${mdEscape(ent.relation)} | ${mdEscape(ent.metadata) || '-'} |`
      );
    }
  }

  // 10. Verity Verification Engine
  if (res.verity) {
    const v = res.verity;
    const corroboratedCount = v.claims.filter((c) => c.classification === 'corroborated').length;
    lines.push(
      ``,
      `### Verity Verification & Source Reliability`,
      `- **Overall Confidence**: ${v.overallConfidence.toUpperCase()} · **Facts**: ${v.factsCount} · **Corroborated**: ${corroboratedCount} · **Assumptions**: ${v.assumptionsCount}`,
      `- **Contradictions Detected**: ${v.contradictions.length}`
    );
    if (v.contradictions.length > 0) {
      for (const c of v.contradictions) {
        lines.push(`  - **[${c.severity.toUpperCase()}] ${c.title}**: ${c.description} (${c.sourceA}: ${c.valueA} vs ${c.sourceB}: ${c.valueB})`);
      }
    }
    if (v.claims.length > 0) {
      lines.push(
        ``,
        `| Claim | Classification | Tier | Source | Evidence Link |`,
        `| --- | --- | --- | --- | --- |`
      );
      for (const cl of v.claims.slice(0, 30)) {
        lines.push(
          `| ${mdEscape(cl.statement)} | ${cl.classification.toUpperCase()} | ${cl.reliabilityTier} | ${mdEscape(cl.source)} | ${cl.evidenceUrl ? `[Source](${cl.evidenceUrl})` : '-'} |`
        );
      }
    }
  }

  // 11. Chronos Event Timeline
  if (res.chronos && res.chronos.length > 0) {
    lines.push(
      ``,
      `### Chronos Historical Event Timeline (${res.chronos.length})`,
      `| Timestamp | Category | Title | Source | Description |`,
      `| --- | --- | --- | --- | --- |`
    );
    for (const ev of res.chronos.slice(0, 35)) {
      lines.push(
        `| \`${mdEscape(ev.timestamp)}\` | ${mdEscape(ev.category)} | ${mdEscape(ev.title)} | ${mdEscape(ev.source)} | ${mdEscape(ev.description)} |`
      );
    }
  }

  // 12. Oracle Gaps, Explanations & Business/Asset Links
  if (res.oracle) {
    const o = res.oracle;
    lines.push(
      ``,
      `### Oracle Gap Analysis & Business/Asset Intelligence`,
      `- **Synthesis**: ${o.summary}`
    );
    if (o.gaps.length > 0) {
      lines.push(``, `#### Identified Information Gaps (${o.gaps.length})`);
      for (const g of o.gaps) {
        lines.push(`- **${g.area}**: ${g.description} _Next step_: ${g.recommendedAction}`);
      }
    }
    if (o.businessAssets.length > 0) {
      lines.push(
        ``,
        `| Connected Business / Asset | Type | Jurisdiction / Identifier | Role / Relation | Source |`,
        `| --- | --- | --- | --- | --- |`
      );
      for (const b of o.businessAssets) {
        lines.push(
          `| ${mdEscape(b.name)} | ${mdEscape(b.assetType)} | ${mdEscape([b.jurisdiction, b.identifier].filter(Boolean).join(' · ') || '-')} | ${mdEscape(b.roleOrRelation)} | ${mdEscape(b.source)} |`
        );
      }
    }
  }

  // 13. Nexus Explainable Edges
  if (res.nexusEdges && res.nexusEdges.length > 0) {
    lines.push(
      ``,
      `### Nexus Explainable Evidence Links (${res.nexusEdges.length})`,
      `| From | Relation | To | Reliability | Evidence Source |`,
      `| --- | --- | --- | --- | --- |`
    );
    for (const edge of res.nexusEdges.slice(0, 40)) {
      lines.push(
        `| \`${mdEscape(edge.source)}\` | ${mdEscape(edge.relation)} | \`${mdEscape(edge.target)}\` | ${edge.reliabilityTier} (${Math.round(edge.confidence * 100)}%) | ${mdEscape(edge.evidenceSource)}${edge.evidenceSnippet ? `: ${mdEscape(edge.evidenceSnippet)}` : ''} |`
      );
    }
  }
}

interface MasterCaseSummary {
  allResults: InvestigationResult[];
  uploadedFiles: UploadedFileForExport[];
  headerTraces: HeaderTraceResponse[];
  myIp: MyIpTelemetry | null | undefined;
  allNames: string[];
  allEmails: string[];
  allPhones: string[];
  allMacs: string[];
  allTransactions: string[];
  allIps: string[];
  allLocations: string[];
  allGpsLinks: Array<{label: string; url: string}>;
  allJobsCompanies: string[];
  allWebsites: string[];
}

function collectMasterCaseSummary(
  dossier: IntelligenceDossier,
  context?: DossierExportContext
): MasterCaseSummary {
  const resultMap = new Map<string, InvestigationResult>();
  for (const r of context?.resultsHistory ?? []) {
    resultMap.set(`${r.detectedType}:${r.target.toLowerCase()}`, r);
  }
  if (context?.activeResult) {
    resultMap.set(
      `${context.activeResult.detectedType}:${context.activeResult.target.toLowerCase()}`,
      context.activeResult
    );
  }
  const allResults = Array.from(resultMap.values());
  const uploadedFiles = context?.uploadedFiles ?? [];
  const headerTraces = context?.headerTraces ?? [];
  const myIp = context?.myIpTelemetry;

  const allNames = new Set<string>();
  const allEmails = new Set<string>();
  const allPhones = new Set<string>();
  const allMacs = new Set<string>();
  const allTransactions = new Set<string>();
  const allIps = new Set<string>();
  const allLocations = new Set<string>();
  const gpsMap = new Map<string, string>();
  const allJobsCompanies = new Set<string>();
  const allWebsites = new Set<string>();

  for (const res of allResults) {
    if (res.detectedType === 'email') allEmails.add(res.target);
    if (res.detectedType === 'ip') allIps.add(res.target);
    if (res.detectedType === 'phone') allPhones.add(res.target);
    if (res.detectedType === 'mac') allMacs.add(res.macIntel?.macNormalized || res.target);
    if (res.detectedType === 'domain' || res.detectedType === 'url') allWebsites.add(res.target);
    if (res.transactionIntel) {
      allTransactions.add(
        `${res.transactionIntel.provider}: ${res.transactionIntel.transactionCode}${res.transactionIntel.amount ? ` (${res.transactionIntel.amount})` : ''}`
      );
      if (res.transactionIntel.senderName) allNames.add(res.transactionIntel.senderName);
      if (res.transactionIntel.recipientName) allNames.add(res.transactionIntel.recipientName);
      if (res.transactionIntel.senderPhone) allPhones.add(res.transactionIntel.senderPhone);
    }
    if (res.emailIntel) {
      allEmails.add(res.emailIntel.email);
      if (res.emailIntel.gravatarDisplayName) allNames.add(res.emailIntel.gravatarDisplayName);
      for (const mx of res.emailIntel.mxIps ?? []) {
        allIps.add(mx.ip);
        const mxLoc = [mx.city, mx.region, mx.country].filter(Boolean).join(', ');
        if (mxLoc) allLocations.add(`${mxLoc} (Mail Server ${mx.ip})`);
      }
    }
    if (res.geoIp) {
      allIps.add(res.geoIp.ip);
      const loc = [res.geoIp.city, res.geoIp.region, res.geoIp.country].filter(Boolean).join(', ');
      if (loc) allLocations.add(`${loc} (${res.geoIp.ip})`);
      if (typeof res.geoIp.latitude === 'number' && typeof res.geoIp.longitude === 'number') {
        const lat = res.geoIp.latitude.toFixed(6);
        const lng = res.geoIp.longitude.toFixed(6);
        gpsMap.set(
          `${lat}, ${lng}`,
          `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${lat},${lng}`)}`
        );
      }
    }
    if (res.macIntel) {
      allMacs.add(res.macIntel.macNormalized);
      for (const ipm of res.macIntel.linkedPublicIps) {
        allIps.add(ipm.ip);
        const place = [ipm.city, ipm.region, ipm.country].filter(Boolean).join(', ');
        if (place) allLocations.add(`${place} (${ipm.ip} via MAC ${res.macIntel.macNormalized})`);
      }
      for (const loc of res.macIntel.bssidLocations) {
        const lat = loc.latitude.toFixed(6);
        const lng = loc.longitude.toFixed(6);
        const place = loc.address || [loc.city, loc.country].filter(Boolean).join(', ');
        if (place) allLocations.add(`${place} (BSSID ${res.macIntel.macNormalized})`);
        gpsMap.set(
          `${lat}, ${lng} (BSSID ${res.macIntel.macNormalized})`,
          `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${lat},${lng}`)}`
        );
      }
    }
    for (const site of res.discoveredSites ?? []) {
      allWebsites.add(`https://${site.domain}`);
      allIps.add(site.ip);
    }
    if (res.httpSurface?.url) allWebsites.add(res.httpSurface.url);
    for (const p of res.usernameChecks ?? []) {
      if (p.status !== 'found') continue;
      const meta = p.metadata ?? {};
      if (typeof meta.Name === 'string' && meta.Name.trim()) allNames.add(meta.Name.trim());
      if (typeof meta.Company === 'string' && meta.Company.trim()) allJobsCompanies.add(meta.Company.trim());
      if (typeof meta.Bio === 'string' && meta.Bio.trim()) allJobsCompanies.add(meta.Bio.trim());
      if (typeof meta.Location === 'string' && meta.Location.trim()) allLocations.add(meta.Location.trim());
      if (typeof meta.Website === 'string' && meta.Website.trim()) allWebsites.add(meta.Website.trim());
    }
    for (const loc of res.profileLocations ?? []) {
      allLocations.add(`${loc.locationText} (${loc.source})`);
      if (typeof loc.latitude === 'number' && typeof loc.longitude === 'number') {
        const lat = loc.latitude.toFixed(6);
        const lng = loc.longitude.toFixed(6);
        gpsMap.set(
          `${lat}, ${lng} (${loc.source}: ${loc.locationText})`,
          `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${lat},${lng}`)}`
        );
      }
    }
  }

  for (const file of uploadedFiles) {
    for (const t of file.targets) {
      if (t.type === 'email') allEmails.add(t.value);
      if (t.type === 'ip') allIps.add(t.value);
      if (t.type === 'phone') allPhones.add(t.value);
      if (t.type === 'mac') allMacs.add(t.value);
      if (t.type === 'domain' || t.type === 'url') allWebsites.add(t.value);
    }
    for (const loc of file.locationClues ?? []) {
      allLocations.add(loc.label);
      if (typeof loc.lat === 'number' && typeof loc.lng === 'number') {
        const lat = loc.lat.toFixed(6);
        const lng = loc.lng.toFixed(6);
        gpsMap.set(
          `${lat}, ${lng} (${file.fileName})`,
          `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${lat},${lng}`)}`
        );
      }
    }
  }

  for (const trace of headerTraces) {
    if (trace.from) {
      const emailMatch = trace.from.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
      if (emailMatch) allEmails.add(emailMatch[0]);
    }
    for (const hop of trace.hops) {
      allIps.add(hop.ip);
      const g = hop.geoIp;
      if (g) {
        const place = [g.city, g.region, g.country].filter(Boolean).join(', ');
        if (place) allLocations.add(`${place} (Header Hop ${hop.ip})`);
        if (typeof g.latitude === 'number' && typeof g.longitude === 'number') {
          const lat = g.latitude.toFixed(6);
          const lng = g.longitude.toFixed(6);
          gpsMap.set(
            `${lat}, ${lng} (Hop ${hop.ip})`,
            `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${lat},${lng}`)}`
          );
        }
      }
    }
  }

  if (myIp?.ip) {
    allIps.add(myIp.ip);
    const place = myIp.geoIp ? [myIp.geoIp.city, myIp.geoIp.region, myIp.geoIp.country].filter(Boolean).join(', ') : '';
    if (place) allLocations.add(`${place} (Analyst IP ${myIp.ip})`);
  }

  for (const obs of dossier.observables) {
    if (obs.type === 'email') allEmails.add(obs.value);
    if (obs.type === 'ip') allIps.add(obs.value);
    if (obs.type === 'phone') allPhones.add(obs.value);
    if (obs.type === 'mac') allMacs.add(obs.value);
    if (obs.type === 'domain' || obs.type === 'url') allWebsites.add(obs.value);
  }

  return {
    allResults,
    uploadedFiles,
    headerTraces,
    myIp,
    allNames: Array.from(allNames),
    allEmails: Array.from(allEmails),
    allPhones: Array.from(allPhones),
    allMacs: Array.from(allMacs),
    allTransactions: Array.from(allTransactions),
    allIps: Array.from(allIps),
    allLocations: Array.from(allLocations),
    allGpsLinks: Array.from(gpsMap.entries()).map(([label, url]) => ({label, url})),
    allJobsCompanies: Array.from(allJobsCompanies),
    allWebsites: Array.from(allWebsites),
  };
}

export function exportDossierMarkdown(
  dossier: IntelligenceDossier,
  context?: DossierExportContext
): string {
  const generatedAt = new Date().toISOString();
  const summary = collectMasterCaseSummary(dossier, context);
  const {allResults, uploadedFiles, headerTraces} = summary;

  const lines: string[] = [
    `# FindMe Intelligence Report: ${dossier.title}`,
    ``,
    `- **Classification**: ${dossier.tlp}`,
    `- **Primary Target**: \`${dossier.primaryTarget || allResults[0]?.target || 'N/A'}\` (${dossier.primaryType})`,
    `- **Report Generated**: ${generatedAt}`,
    `- **Notebook Created**: ${dossier.createdAt}`,
    `- **Notebook Updated**: ${dossier.updatedAt}`,
    `- **Targets Investigated**: ${allResults.length}`,
    `- **Files / Screenshots Scanned**: ${uploadedFiles.length}`,
    `- **Email Header Traces**: ${headerTraces.length}`,
    ``,
    `## Master Target Summary (All Discovered Identifiers)`,
    `- **Names / Aliases**: ${summary.allNames.length > 0 ? summary.allNames.join('; ') : 'None discovered yet'}`,
    `- **Emails / Gmail**: ${summary.allEmails.length > 0 ? summary.allEmails.join(', ') : 'None discovered yet'}`,
    `- **Phone Numbers**: ${summary.allPhones.length > 0 ? summary.allPhones.join(', ') : 'None discovered yet'}`,
    `- **MAC / BSSID Addresses**: ${summary.allMacs.length > 0 ? summary.allMacs.join(', ') : 'None discovered yet'}`,
    `- **Financial & Transactions**: ${summary.allTransactions.length > 0 ? summary.allTransactions.join(' | ') : 'None discovered yet'}`,
    `- **IP Addresses**: ${summary.allIps.length > 0 ? summary.allIps.join(', ') : 'None discovered yet'}`,
    `- **Locations**: ${summary.allLocations.length > 0 ? summary.allLocations.join(' | ') : 'None discovered yet'}`,
    `- **GPS Coordinates & Google Maps**: ${summary.allGpsLinks.length > 0 ? summary.allGpsLinks.map((g) => `${g.label} — ${g.url}`).join(' | ') : 'None discovered yet'}`,
    `- **Jobs / Companies / Bios**: ${summary.allJobsCompanies.length > 0 ? summary.allJobsCompanies.join(' | ') : 'None discovered yet'}`,
    `- **Websites / Domains / Links**: ${summary.allWebsites.length > 0 ? summary.allWebsites.join(', ') : 'None discovered yet'}`,
    ``,
    `## Executive Analyst Notes`,
    dossier.summaryNotes.trim() || '_No summary notes recorded._',
  ];

  // Append complete sections for every searched target
  allResults.forEach((res, idx) => {
    appendInvestigationSection(lines, res, idx);
  });

  // Uploaded Evidence Files, Screenshots, EXIF & GPS Metadata
  if (uploadedFiles.length > 0) {
    lines.push(``, `---`, ``, `## Uploaded Files, Screenshots & Forensic Metadata (${uploadedFiles.length})`);
    uploadedFiles.forEach((file, idx) => {
      lines.push(
        ``,
        `### File #${idx + 1}: ${file.fileName}`,
        `- **Type & Size**: ${file.mimeType} · ${file.sizeBytes.toLocaleString()} bytes`,
        `- **SHA-256 Digest**: \`${file.sha256}\``,
        `- **Summary**: ${file.summary}`
      );
      if (file.deviceClues && file.deviceClues.length > 0) {
        lines.push(`- **Device / Camera / OS Clues**: ${file.deviceClues.join(' · ')}`);
      }
      if (file.exifTags && file.exifTags.length > 0) {
        lines.push(
          `- **Extracted EXIF Metadata**: ${file.exifTags.map((t) => `${t.tag}: ${t.value}`).join(' | ')}`
        );
      }
      if (file.locationClues && file.locationClues.length > 0) {
        const locStrings = file.locationClues.map((l) =>
          typeof l.lat === 'number' && typeof l.lng === 'number'
            ? `${l.label} ([Google Maps](https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${l.lat},${l.lng}`)}))`
            : l.label
        );
        lines.push(`- **Location & GPS Clues**: ${locStrings.join(' | ')}`);
      }
      if (file.faceRecognition && file.faceRecognition.faces.length > 0) {
        lines.push(
          `- **Face Recognition & Visual Search**: ${file.faceRecognition.facesDetected} subject(s) identified (pHash: \`${file.faceRecognition.visualPerceptualHash}\`)`
        );
        for (const face of file.faceRecognition.faces) {
          const attrs = face.attributes
            ? [
                face.attributes.genderExpression,
                face.attributes.estimatedAge ? `Age ~${face.attributes.estimatedAge}` : '',
                face.attributes.hairColor ? `Hair: ${face.attributes.hairColor}` : '',
                face.attributes.facialHair && face.attributes.facialHair !== 'None' ? `Facial Hair: ${face.attributes.facialHair}` : '',
                face.attributes.glasses && face.attributes.glasses !== 'None' ? `Glasses: ${face.attributes.glasses}` : '',
                ...(face.attributes.features ?? []),
              ]
                .filter(Boolean)
                .join(', ')
            : 'Visual Subject';
          lines.push(`  - **${face.label}** (${face.confidence} confidence): ${attrs}`);
          if (face.pulledResults && face.pulledResults.length > 0) {
            lines.push(`    - Auto-Pulled Web Matches (${face.pulledResults.length}):`);
            for (const m of face.pulledResults) {
              lines.push(`      - **${m.source}**: [${m.title}](${m.url})${m.snippet ? ` — ${m.snippet}` : ''}`);
            }
          }
          lines.push(`    - Reverse Search Engines: ${face.reverseSearchLinks.map((l) => `[${l.engine}](${l.url})`).join(' | ')}`);
        }
      }
      if (file.targets.length > 0) {
        lines.push(
          ``,
          `| Extracted Value | Type | Confidence | Source / Reason |`,
          `| --- | --- | --- | --- |`
        );
        for (const t of file.targets) {
          lines.push(
            `| \`${mdEscape(t.value)}\` | ${t.type} | ${t.confidence} | ${mdEscape(t.reason)} |`
          );
        }
      }
    });
  }

  // What's My IP / Analyst Network Telemetry (if scanned)
  if (context?.myIpTelemetry) {
    const my = context.myIpTelemetry;
    const loc = my.geoIp ? [my.geoIp.city, my.geoIp.region, my.geoIp.country].filter(Boolean).join(', ') : 'Unknown';
    lines.push(
      ``,
      `---`,
      ``,
      `## Analyst / Observer Network Telemetry (What's My IP)`,
      `- **Observed Public IP**: \`${my.ip}\` (${my.observationSource})`,
      `- **Location**: ${loc}`,
      `- **Operator / ASN**: ${[my.geoIp?.asn, my.geoIp?.org ?? my.geoIp?.isp].filter(Boolean).join(' · ') || 'Unknown'}`,
      `- **Shodan Open Ports**: ${my.ipOsint?.openPorts.length ? my.ipOsint.openPorts.join(', ') : 'None indexed'}`,
      `- **Checked At**: ${my.checkedAt}`
    );
  }

  // Email Header Hop Traces from Lab
  if (headerTraces.length > 0) {
    lines.push(``, `---`, ``, `## Email Header Hop Traces (${headerTraces.length})`);
    headerTraces.forEach((trace, idx) => {
      lines.push(
        ``,
        `### Trace #${idx + 1}`,
        ...(trace.from ? [`- **From**: ${trace.from}`] : []),
        ...(trace.returnPath ? [`- **Return-Path**: ${trace.returnPath}`] : []),
        ...(trace.gmailStrippedNote ? [`- **Note**: ${trace.gmailStrippedNote}`] : [])
      );
      if (trace.hops.length > 0) {
        lines.push(
          `| IP | Role | Location | Coordinates | ASN / Org | CIDR |`,
          `| --- | --- | --- | --- | --- | --- |`
        );
        for (const hop of trace.hops) {
          const g = hop.geoIp;
          const loc = g ? [g.city, g.region, g.country].filter(Boolean).join(', ') : '-';
          const coords =
            g && typeof g.latitude === 'number' && typeof g.longitude === 'number'
              ? `${g.latitude.toFixed(5)}, ${g.longitude.toFixed(5)}`
              : '-';
          const org = g ? [g.asn, g.org].filter(Boolean).join(' ') : '-';
          lines.push(
            `| \`${hop.ip}\` | ${mdEscape(hop.role)} | ${mdEscape(loc)} | ${coords} | ${mdEscape(org)} | ${mdEscape(hop.cidr) || '-'} |`
          );
        }
      }
    });
  }

  lines.push(``, `---`, ``, `## Intel Vault Observables & Integrity (${dossier.observables.length})`);
  if (dossier.accessControl) {
    lines.push(`- **Vault Access Mode**: ${dossier.accessControl.accessMode} · **Investigator**: ${dossier.accessControl.authorizedInvestigator}`);
  }
  if (dossier.observables.length === 0) {
    lines.push('_No pinned observables._');
  } else {
    lines.push('| Observable | Type | Relation | Reliability | SHA-256 Integrity | Source Target | Note |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- |');
    for (const obs of dossier.observables) {
      lines.push(
        `| \`${mdEscape(obs.value)}\` | ${obs.type} | ${mdEscape(obs.relation)} | ${obs.reliabilityTier ?? 'B2'} | \`${obs.sha256Integrity ? obs.sha256Integrity.slice(0, 16) + '…' : 'unhashed'}\` | \`${mdEscape(obs.sourceTarget)}\` | ${mdEscape(obs.note)} |`
      );
    }
  }

  if (dossier.customLinks.length > 0) {
    lines.push('', `## Custom Nexus Links (${dossier.customLinks.length})`);
    for (const lnk of dossier.customLinks) {
      lines.push(
        `- \`${lnk.sourceLabel}\` —[${lnk.relation}]→ \`${lnk.targetLabel}\`${lnk.evidenceSource ? ` _(Evidence: ${lnk.evidenceSource})_` : ''}`
      );
    }
  }

  if (dossier.revisions && dossier.revisions.length > 0) {
    lines.push('', `## Intel Vault Revision History (${dossier.revisions.length})`);
    for (const rev of dossier.revisions.slice(0, 30)) {
      lines.push(`- \`${rev.timestamp}\` · **${rev.action}** (${rev.actor}) — ${rev.summary}`);
    }
  }

  const checkedTools = Object.entries(dossier.frameworkChecks).filter(([, v]) => v.status !== 'unchecked');
  lines.push('', `## OSINT Framework Checklist Progress (${checkedTools.length})`);
  if (checkedTools.length === 0) {
    lines.push('_No framework tools marked._');
  } else {
    for (const [toolId, state] of checkedTools) {
      lines.push(`- **${toolId}**: ${state.status}${state.note ? ` — ${state.note}` : ''}`);
    }
  }

  lines.push('', `## Search & Pivot History (${dossier.pivotHistory.length})`);
  if (dossier.pivotHistory.length === 0) {
    lines.push('_No pivot history recorded._');
  } else {
    for (const p of dossier.pivotHistory) {
      lines.push(`- \`${p.target}\` (${p.type}) at ${p.timestamp}`);
    }
  }

  return lines.join('\n');
}

export function exportDossierHtmlReport(
  dossier: IntelligenceDossier,
  context?: DossierExportContext
): string {
  const generatedAt = new Date().toISOString();
  const summary = collectMasterCaseSummary(dossier, context);
  const {allResults, uploadedFiles, headerTraces, myIp} = summary;

  const portraits: Array<{label: string; source: string; url: string}> = [];
  const seenImg = new Set<string>();
  for (const r of allResults) {
    for (const p of r.subjectPortraits ?? []) {
      if (!seenImg.has(p.url)) {
        seenImg.add(p.url);
        portraits.push(p);
      }
    }
  }
  for (const f of uploadedFiles) {
    for (const face of f.faceRecognition?.faces ?? []) {
      for (const m of face.pulledResults ?? []) {
        if (m.thumbnailUrl && !seenImg.has(m.thumbnailUrl)) {
          seenImg.add(m.thumbnailUrl);
          portraits.push({label: m.title, source: m.source, url: m.thumbnailUrl});
        }
      }
    }
  }

  const allPublicRecords = allResults.flatMap((r) =>
    (r.publicRecords ?? []).map((rec) => ({target: r.target, ...rec}))
  );
  const checkedTools = Object.entries(dossier.frameworkChecks).filter(([, v]) => v.status !== 'unchecked');
  const primaryTarget = dossier.primaryTarget || allResults[0]?.target || 'Subject Investigation';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>FindMe Intelligence Dossier — ${htmlEscape(primaryTarget)}</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px 20px; line-height: 1.5; }
    .container { max-width: 1080px; margin: 0 auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 32px; }
    .header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 2px solid #0f172a; padding-bottom: 20px; margin-bottom: 24px; }
    .title { font-size: 22px; font-weight: 700; margin: 4px 0 0; }
    .eyebrow { font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: #475569; font-weight: 600; }
    .meta { font-size: 12px; color: #475569; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .print-btn { background: #0f172a; color: #fff; border: 0; padding: 8px 14px; border-radius: 6px; font-size: 12px; font-weight: 600; cursor: pointer; }
    .section { margin-top: 28px; }
    .section h2 { font-size: 15px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: #0f172a; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; margin-bottom: 14px; }
    .section h3 { font-size: 13px; font-weight: 700; color: #1e293b; margin: 16px 0 8px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
    .box { border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; background: #f8fafc; }
    .box-label { font-size: 11px; color: #64748b; text-transform: uppercase; font-weight: 600; }
    .box-val { font-size: 13px; font-weight: 600; margin-top: 4px; word-break: break-word; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 10px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 600; color: #334155; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .portrait-grid { display: flex; flex-wrap: wrap; gap: 12px; }
    .portrait { width: 140px; border: 1px solid #e2e8f0; border-radius: 8px; padding: 8px; background: #f8fafc; }
    .portrait img { width: 100%; height: 110px; object-fit: cover; border-radius: 6px; display: block; }
    .portrait .cap { font-size: 11px; font-weight: 600; margin-top: 6px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .portrait .src { font-size: 10px; color: #64748b; }
    .status-match { color: #b91c1c; font-weight: 700; }
    .status-clear { color: #047857; font-weight: 600; }
    .status-unavailable { color: #64748b; }
    ul { margin: 6px 0 0; padding-left: 18px; font-size: 12px; }
    li { margin: 3px 0; }
    a { color: #2563eb; text-decoration: none; }
    a:hover { text-decoration: underline; }
    @media print {
      body { background: #fff; padding: 0; }
      .container { border: 0; padding: 0; }
      .print-btn { display: none; }
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <div class="eyebrow">FindMe Collective OSINT Case File · ${htmlEscape(dossier.tlp)}</div>
        <h1 class="title">${htmlEscape(dossier.title)} — ${htmlEscape(primaryTarget)}</h1>
        <div class="meta">Generated: ${htmlEscape(generatedAt)} · Targets: ${allResults.length} · Evidence Files: ${uploadedFiles.length} · Header Traces: ${headerTraces.length}</div>
      </div>
      <button class="print-btn" onclick="window.print()">Print / Save PDF</button>
    </div>

    <div class="section" style="margin-top:0;">
      <h2>Master Connected Identifiers (All Tools Linked)</h2>
      <div class="grid">
        <div class="box"><div class="box-label">Names / Aliases (${summary.allNames.length})</div><div class="box-val">${htmlEscape(summary.allNames.join('; ') || 'None discovered')}</div></div>
        <div class="box"><div class="box-label">Emails (${summary.allEmails.length})</div><div class="box-val mono">${htmlEscape(summary.allEmails.join(', ') || 'None discovered')}</div></div>
        <div class="box"><div class="box-label">Phone Numbers (${summary.allPhones.length})</div><div class="box-val mono">${htmlEscape(summary.allPhones.join(', ') || 'None discovered')}</div></div>
        <div class="box"><div class="box-label">MAC / BSSID (${summary.allMacs.length})</div><div class="box-val mono">${htmlEscape(summary.allMacs.join(', ') || 'None discovered')}</div></div>
        <div class="box"><div class="box-label">IP Addresses (${summary.allIps.length})</div><div class="box-val mono">${htmlEscape(summary.allIps.join(', ') || 'None discovered')}</div></div>
        <div class="box"><div class="box-label">Locations (${summary.allLocations.length})</div><div class="box-val">${htmlEscape(summary.allLocations.join(' | ') || 'None discovered')}</div></div>
        ${summary.allTransactions.length > 0 ? `<div class="box"><div class="box-label">Financial References (${summary.allTransactions.length})</div><div class="box-val">${htmlEscape(summary.allTransactions.join(' | '))}</div></div>` : ''}
        ${summary.allJobsCompanies.length > 0 ? `<div class="box"><div class="box-label">Jobs / Companies / Bios (${summary.allJobsCompanies.length})</div><div class="box-val">${htmlEscape(summary.allJobsCompanies.slice(0, 6).join(' | '))}</div></div>` : ''}
        ${summary.allWebsites.length > 0 ? `<div class="box"><div class="box-label">Websites &amp; Domains (${summary.allWebsites.length})</div><div class="box-val mono">${htmlEscape(summary.allWebsites.slice(0, 8).join(', '))}</div></div>` : ''}
      </div>
      ${summary.allGpsLinks.length > 0 ? `
        <div class="box" style="margin-top:12px;">
          <div class="box-label">Verified GPS Coordinates &amp; Google Maps</div>
          <ul>
            ${summary.allGpsLinks.map((g) => `<li class="mono"><a href="${htmlEscape(g.url)}" target="_blank" rel="noopener noreferrer">${htmlEscape(g.label)}</a></li>`).join('')}
          </ul>
        </div>
      ` : ''}
    </div>

    ${portraits.length > 0 ? `
    <div class="section">
      <h2>Discovered Subject Portraits &amp; Visual Matches (${portraits.length})</h2>
      <div class="portrait-grid">
        ${portraits.slice(0, 12).map((p) => `
          <div class="portrait">
            <img src="${htmlEscape(p.url)}" alt="${htmlEscape(p.label)}" referrerpolicy="no-referrer" />
            <div class="cap" title="${htmlEscape(p.label)}">${htmlEscape(p.label)}</div>
            <div class="src">${htmlEscape(p.source)}</div>
          </div>
        `).join('')}
      </div>
    </div>` : ''}

    ${allPublicRecords.length > 0 ? `
    <div class="section">
      <h2>Public Safety, Court &amp; Lawful Registry Checks (${allPublicRecords.length})</h2>
      <table>
        <thead><tr><th>Target</th><th>Registry Source</th><th>Status</th><th>Summary</th><th>Link</th></tr></thead>
        <tbody>
          ${allPublicRecords.map((rec) => `
            <tr>
              <td class="mono">${htmlEscape(rec.target)}</td>
              <td>${htmlEscape(rec.source)}<br><span style="color:#64748b;font-size:11px;">${htmlEscape(rec.category)}</span></td>
              <td class="status-${rec.status}">${rec.status.toUpperCase()}</td>
              <td><strong>${htmlEscape(rec.title)}</strong>${rec.summary ? `<br>${htmlEscape(rec.summary)}` : ''}</td>
              <td><a href="${htmlEscape(rec.url)}" target="_blank" rel="noopener noreferrer">View</a></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>` : ''}

    ${myIp ? `
    <div class="section">
      <h2>Analyst / Observer Network Context (What's My IP)</h2>
      <div class="grid">
        <div class="box"><div class="box-label">Public IP (${htmlEscape(myIp.observationSource)})</div><div class="box-val mono">${htmlEscape(myIp.ip)}</div></div>
        <div class="box"><div class="box-label">Location</div><div class="box-val">${htmlEscape([myIp.geoIp?.city, myIp.geoIp?.region, myIp.geoIp?.country].filter(Boolean).join(', ') || 'Unknown')}</div></div>
        <div class="box"><div class="box-label">ISP / ASN</div><div class="box-val">${htmlEscape([myIp.geoIp?.asn, myIp.geoIp?.org ?? myIp.geoIp?.isp].filter(Boolean).join(' · ') || 'Unknown')}</div></div>
        <div class="box"><div class="box-label">Shodan Ports</div><div class="box-val mono">${htmlEscape(myIp.ipOsint?.openPorts.length ? myIp.ipOsint.openPorts.join(', ') : 'None indexed')}</div></div>
      </div>
    </div>` : ''}

    ${headerTraces.length > 0 ? `
    <div class="section">
      <h2>Email Header Hop Traces (${headerTraces.length})</h2>
      ${headerTraces.map((trace, tIdx) => `
        <h3>Trace #${tIdx + 1}${trace.from ? ` — From: ${htmlEscape(trace.from)}` : ''}</h3>
        ${trace.returnPath ? `<p style="font-size:12px;margin:4px 0;"><strong>Return-Path:</strong> <span class="mono">${htmlEscape(trace.returnPath)}</span></p>` : ''}
        ${trace.gmailStrippedNote ? `<p style="font-size:12px;color:#475569;margin:4px 0;">${htmlEscape(trace.gmailStrippedNote)}</p>` : ''}
        ${trace.hops.length > 0 ? `
          <table>
            <thead><tr><th>IP</th><th>Role</th><th>Location</th><th>Coordinates</th><th>ASN / Org</th><th>CIDR</th></tr></thead>
            <tbody>
              ${trace.hops.map((hop) => {
                const g = hop.geoIp;
                const loc = g ? [g.city, g.region, g.country].filter(Boolean).join(', ') : '-';
                const hasCoords = g && typeof g.latitude === 'number' && typeof g.longitude === 'number';
                const coordsText = hasCoords ? `${g.latitude!.toFixed(5)}, ${g.longitude!.toFixed(5)}` : '-';
                const org = g ? [g.asn, g.org].filter(Boolean).join(' ') : '-';
                return `<tr>
                  <td class="mono">${htmlEscape(hop.ip)}</td>
                  <td>${htmlEscape(hop.role)}</td>
                  <td>${htmlEscape(loc || '-')}</td>
                  <td class="mono">${hasCoords ? `<a href="https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${g.latitude},${g.longitude}`)}" target="_blank" rel="noopener noreferrer">${htmlEscape(coordsText)}</a>` : '-'}</td>
                  <td>${htmlEscape(org || '-')}</td>
                  <td class="mono">${htmlEscape(hop.cidr || '-')}</td>
                </tr>`;
              }).join('')}
            </tbody>
          </table>
        ` : ''}
      `).join('')}
    </div>` : ''}

    ${allResults.map((res, idx) => `
    <div class="section">
      <h2>Target #${idx + 1}: ${htmlEscape(res.target)} (${htmlEscape(res.detectedType.toUpperCase())})</h2>
      <div class="meta" style="margin-bottom:10px;">Investigated: ${htmlEscape(res.timestamp)} · Duration: ${res.durationMs} ms</div>
      <div class="grid">
        ${res.threatAssessment ? `<div class="box"><div class="box-label">Risk Assessment</div><div class="box-val">${res.threatAssessment.riskScore}/100 (${htmlEscape(res.threatAssessment.threatLevel)}) · ${htmlEscape(res.threatAssessment.autonomousActionRecommended)}</div></div>` : ''}
        ${res.geoIp ? `<div class="box"><div class="box-label">IP &amp; Location</div><div class="box-val">${htmlEscape(res.geoIp.ip)} · ${htmlEscape([res.geoIp.city, res.geoIp.region, res.geoIp.country].filter(Boolean).join(', '))}${typeof res.geoIp.latitude === 'number' && typeof res.geoIp.longitude === 'number' ? ` (<a href="https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${res.geoIp.latitude},${res.geoIp.longitude}`)}" target="_blank" rel="noopener noreferrer">Map</a>)` : ''}</div></div>` : ''}
        ${res.ipOsint ? `<div class="box"><div class="box-label">Shodan Host Ports / CVEs</div><div class="box-val mono">Ports: ${htmlEscape(res.ipOsint.openPorts.join(', ') || 'None')}${res.ipOsint.vulns.length ? ` · CVEs: ${htmlEscape(res.ipOsint.vulns.join(', '))}` : ''}${res.ipOsint.hostnames.length ? ` · Hosts: ${htmlEscape(res.ipOsint.hostnames.slice(0, 3).join(', '))}` : ''}</div></div>` : ''}
        ${res.rdap ? `<div class="box"><div class="box-label">RDAP / Registrar</div><div class="box-val">${htmlEscape(res.rdap.registrar || res.rdap.name || res.rdap.cidr || 'Available')}${res.rdap.country ? ` (${htmlEscape(res.rdap.country)})` : ''}</div></div>` : ''}
        ${res.macIntel ? `<div class="box"><div class="box-label">MAC Vendor &amp; BSSID Geo</div><div class="box-val">${htmlEscape(res.macIntel.vendor || res.macIntel.assignmentType)}${res.macIntel.bssidLocations[0] ? ` · ${res.macIntel.bssidLocations[0].latitude.toFixed(5)}, ${res.macIntel.bssidLocations[0].longitude.toFixed(5)}` : ''}</div></div>` : ''}
        ${res.httpSurface ? `<div class="box"><div class="box-label">HTTP Surface</div><div class="box-val">HTTP ${res.httpSurface.statusCode}${res.httpSurface.server ? ` · ${htmlEscape(res.httpSurface.server)}` : ''}${res.httpSurface.technologies.length ? ` · ${htmlEscape(res.httpSurface.technologies.slice(0, 4).join(', '))}` : ''}</div></div>` : ''}
        ${res.hashIntel ? `<div class="box"><div class="box-label">File Hash Intel</div><div class="box-val mono">${htmlEscape(res.hashIntel.possibleTypes.join('/'))} · Entropy ${res.hashIntel.entropy.toFixed(2)}${res.hashIntel.knownFile?.fileName ? ` · ${htmlEscape(res.hashIntel.knownFile.fileName)}` : ''}</div></div>` : ''}
        ${res.threatIntel ? `<div class="box"><div class="box-label">Threat Intel Feeds</div><div class="box-val">${res.threatIntel.matches.length > 0 ? `${res.threatIntel.matches.length} Malware/KEV Hit(s)` : `Clean (${res.threatIntel.correlatedIocs.length} IOCs swept)`}</div></div>` : ''}
      </div>

      ${res.threatIntel && res.threatIntel.matches.length > 0 ? `
        <h3>Live Threat Intelligence IOC Matches (${res.threatIntel.matches.length})</h3>
        <table>
          <thead><tr><th>Severity</th><th>IOC</th><th>Feed Source</th><th>Threat / Malware Family</th><th>Confidence</th></tr></thead>
          <tbody>
            ${res.threatIntel.matches.map((m) => `
              <tr>
                <td class="status-match">${htmlEscape(m.severity.toUpperCase())}</td>
                <td class="mono">${htmlEscape(m.ioc)}</td>
                <td>${htmlEscape(m.feedSource)}</td>
                <td>${htmlEscape(m.malwareFamily || m.threatType)}</td>
                <td class="mono">${m.confidence}%</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      ` : ''}

      ${res.ipOsint && res.ipOsint.locatorSources.length > 0 ? `
        <h3>Cross-Verified IP Locator Databases</h3>
        <table>
          <thead><tr><th>Provider</th><th>City</th><th>Region</th><th>Country</th><th>Coordinates</th><th>Org / ASN</th></tr></thead>
          <tbody>
            ${res.ipOsint.locatorSources.map((s) => `
              <tr>
                <td>${htmlEscape(s.provider)}</td>
                <td>${htmlEscape(s.city || '-')}</td>
                <td>${htmlEscape(s.region || '-')}</td>
                <td>${htmlEscape(s.country || '-')}</td>
                <td class="mono">${typeof s.latitude === 'number' && typeof s.longitude === 'number' ? `${s.latitude.toFixed(4)}, ${s.longitude.toFixed(4)}` : '-'}</td>
                <td>${htmlEscape(s.org || '-')}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      ` : ''}

      ${res.emailIntel ? `
        <h3>Email &amp; Mail Infrastructure (${htmlEscape(res.emailIntel.email)})</h3>
        <p style="font-size:12px;margin:4px 0;">
          <strong>Provider:</strong> ${res.emailIntel.isFreeProvider ? 'Free / Webmail' : 'Custom Domain'} ·
          <strong>MX Hosts:</strong> ${htmlEscape(res.emailIntel.mxHosts.join(', ') || 'None')} ·
          <strong>SPF:</strong> <span class="mono">${htmlEscape(res.emailIntel.spfRecord ? 'Configured' : 'Missing')}</span> ·
          <strong>DMARC:</strong> <span class="mono">${htmlEscape(res.emailIntel.dmarcRecord ? 'Configured' : 'Missing')}</span>
          ${res.emailIntel.gravatarFound ? ` · <strong>Gravatar:</strong> ${htmlEscape(res.emailIntel.gravatarDisplayName || 'Profile Found')}` : ''}
        </p>
        ${res.emailIntel.mxIps && res.emailIntel.mxIps.length > 0 ? `
          <table>
            <thead><tr><th>MX Host</th><th>IP</th><th>Location</th><th>ASN / Org</th></tr></thead>
            <tbody>
              ${res.emailIntel.mxIps.map((mx) => `
                <tr>
                  <td class="mono">${htmlEscape(mx.mxHost)}</td>
                  <td class="mono">${htmlEscape(mx.ip)}</td>
                  <td>${htmlEscape([mx.city, mx.region, mx.country].filter(Boolean).join(', ') || '-')}</td>
                  <td>${htmlEscape([mx.asn, mx.org].filter(Boolean).join(' ') || '-')}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        ` : ''}
      ` : ''}

      ${res.macIntel ? `
        <h3>MAC Address Hardware, Linked Public IPs &amp; BSSID Coordinates</h3>
        <p style="font-size:12px;margin:4px 0;"><strong>MAC / OUI (${htmlEscape(res.macIntel.macNormalized)}):</strong> ${htmlEscape(res.macIntel.assignmentType)}${res.macIntel.ipv6Eui64Suffix ? ` · EUI-64: <span class="mono">::${htmlEscape(res.macIntel.ipv6Eui64Suffix)}</span>` : ''}${res.macIntel.vendorAddress ? ` · HQ: ${htmlEscape(res.macIntel.vendorAddress)}` : ''} — ${htmlEscape(res.macIntel.ipHuntNote)} ${htmlEscape(res.macIntel.geolocationNote)}</p>
        ${res.macIntel.linkedPublicIps.length > 0 ? `
          <table>
            <thead><tr><th>MAC-Linked Public IP</th><th>Source</th><th>Location / Operator</th></tr></thead>
            <tbody>
              ${res.macIntel.linkedPublicIps.map((ipm) => `
                <tr>
                  <td class="mono">${htmlEscape(ipm.ip)}</td>
                  <td>${htmlEscape(ipm.source)}</td>
                  <td>${htmlEscape([ipm.city, ipm.region, ipm.country, ipm.org].filter(Boolean).join(', ') || '-')}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        ` : ''}
        ${res.macIntel.bssidLocations.length > 0 ? `
          <table>
            <thead><tr><th>BSSID Registry</th><th>Coordinates</th><th>Range</th><th>Address</th></tr></thead>
            <tbody>
              ${res.macIntel.bssidLocations.map((loc) => `
                <tr>
                  <td>${htmlEscape(loc.source)}</td>
                  <td class="mono"><a href="https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${loc.latitude},${loc.longitude}`)}" target="_blank" rel="noopener noreferrer">${loc.latitude.toFixed(6)}, ${loc.longitude.toFixed(6)}</a></td>
                  <td>${loc.rangeMeters ? `±${loc.rangeMeters}m` : '-'}</td>
                  <td>${htmlEscape(loc.address || [loc.city, loc.country].filter(Boolean).join(', ') || '-')}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        ` : ''}
      ` : ''}

      ${res.transactionIntel ? `
        <p style="font-size:12px;margin-top:10px;"><strong>Financial Transaction (${htmlEscape(res.transactionIntel.provider)}):</strong> Ref <span class="mono">${htmlEscape(res.transactionIntel.transactionCode)}</span>${res.transactionIntel.amount ? ` · Amount: ${htmlEscape(res.transactionIntel.amount)}` : ''}${res.transactionIntel.senderName ? ` · Sender: ${htmlEscape(res.transactionIntel.senderName)}` : ''}${res.transactionIntel.senderPhone ? ` · Phone: ${htmlEscape(res.transactionIntel.senderPhone)}` : ''}</p>
      ` : ''}

      ${(res.discoveredSites && res.discoveredSites.length > 0) ? `
        <h3>Discovered Matching Websites (${res.discoveredSites.length})</h3>
        <table>
          <thead><tr><th>Domain</th><th>Resolved IP</th><th>Mail Enabled</th></tr></thead>
          <tbody>
            ${res.discoveredSites.slice(0, 15).map((site) => `
              <tr><td class="mono">${htmlEscape(site.domain)}</td><td class="mono">${htmlEscape(site.ip)}</td><td>${site.hasMail ? 'Yes' : 'No'}</td></tr>
            `).join('')}
          </tbody>
        </table>
      ` : ''}

      ${(res.dns && res.dns.records.length > 0) || (res.subdomains && res.subdomains.length > 0) ? `
        <p style="font-size:12px;margin-top:10px;">
          ${res.dns && res.dns.records.length > 0 ? `<strong>DNS Records (${res.dns.records.length}):</strong> ${htmlEscape(res.dns.records.slice(0, 10).map((r) => `${r.type} ${r.data}`).join(' | '))}` : ''}
          ${res.subdomains && res.subdomains.length > 0 ? `<br><strong>CT Subdomains (${res.subdomains.length}):</strong> <span class="mono">${htmlEscape(res.subdomains.slice(0, 15).map((s) => s.hostname).join(', '))}</span>` : ''}
        </p>
      ` : ''}

      ${(res.usernameChecks ?? []).filter((u) => u.status === 'found').length > 0 ? `
        <h3>Discovered Online Accounts &amp; Profiles</h3>
        <table>
          <thead><tr><th>Platform</th><th>Category</th><th>Details</th><th>Profile</th></tr></thead>
          <tbody>
            ${(res.usernameChecks ?? []).filter((u) => u.status === 'found').map((u) => `
              <tr>
                <td><strong>${htmlEscape(u.platform)}</strong></td>
                <td>${htmlEscape(u.category)}</td>
                <td>${htmlEscape(u.summary || 'Active account')}</td>
                <td><a href="${htmlEscape(u.url)}" target="_blank" rel="noopener noreferrer">Open</a></td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      ` : ''}

      ${(res.profileLocations && res.profileLocations.length > 0) ? `
        <h3>Public Profile Locations &amp; Coordinates (${res.profileLocations.length})</h3>
        <table>
          <thead><tr><th>Source</th><th>Location &amp; Context</th><th>Coordinates</th><th>Confidence</th><th>Evidence</th></tr></thead>
          <tbody>
            ${res.profileLocations.map((loc) => {
              const hasCoords = typeof loc.latitude === 'number' && typeof loc.longitude === 'number';
              return `
              <tr>
                <td><strong>${htmlEscape(loc.source)}</strong></td>
                <td>${htmlEscape(loc.locationText)}${loc.snippet ? `<br><span style="color:#64748b;font-size:11px;">${htmlEscape(loc.snippet)}</span>` : ''}</td>
                <td class="mono">${hasCoords ? `<a href="https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${loc.latitude},${loc.longitude}`)}" target="_blank" rel="noopener noreferrer">${loc.latitude!.toFixed(5)}, ${loc.longitude!.toFixed(5)}</a>` : '-'}</td>
                <td>${htmlEscape(loc.confidence.toUpperCase())}</td>
                <td>${loc.evidenceUrl ? `<a href="${htmlEscape(loc.evidenceUrl)}" target="_blank" rel="noopener noreferrer">Open</a>` : '-'}</td>
              </tr>`;
            }).join('')}
          </tbody>
        </table>
      ` : ''}

      ${(res.webMentions && res.webMentions.length > 0) ? `
        <h3>Open-Web Mentions &amp; Articles (${res.webMentions.length})</h3>
        <ul>
          ${res.webMentions.slice(0, 15).map((m) => `<li><strong>${htmlEscape(m.source)} (${htmlEscape(m.category)}):</strong> <a href="${htmlEscape(m.url)}" target="_blank" rel="noopener noreferrer">${htmlEscape(m.title)}</a>${m.snippet ? ` — ${htmlEscape(m.snippet)}` : ''}</li>`).join('')}
        </ul>
      ` : ''}

      ${res.verity ? `
        <h3>Verity Verification Engine (${res.verity.factsCount} Facts · ${res.verity.claims.filter((c) => c.classification === 'corroborated').length} Corroborated · ${res.verity.assumptionsCount} Assumptions)</h3>
        ${res.verity.contradictions.length > 0 ? `
          <ul>
            ${res.verity.contradictions.map((c) => `<li><strong>[${htmlEscape(c.severity.toUpperCase())}] ${htmlEscape(c.title)}:</strong> ${htmlEscape(c.description)} (${htmlEscape(c.sourceA)}: ${htmlEscape(c.valueA)} vs ${htmlEscape(c.sourceB)}: ${htmlEscape(c.valueB)})</li>`).join('')}
          </ul>
        ` : '<p style="font-size:12px;color:#047857;">No source contradictions detected across queried providers.</p>'}
        ${res.verity.claims.length > 0 ? `
          <table>
            <thead><tr><th>Claim</th><th>Classification</th><th>Reliability</th><th>Source</th><th>Reference</th></tr></thead>
            <tbody>
              ${res.verity.claims.slice(0, 20).map((c) => `
                <tr>
                  <td>${htmlEscape(c.statement)}</td>
                  <td>${htmlEscape(c.classification.toUpperCase())}</td>
                  <td class="mono">${htmlEscape(c.reliabilityTier)}</td>
                  <td>${htmlEscape(c.source)}</td>
                  <td>${c.evidenceUrl ? `<a href="${htmlEscape(c.evidenceUrl)}" target="_blank" rel="noopener noreferrer">Source</a>` : '-'}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        ` : ''}
      ` : ''}

      ${res.chronos && res.chronos.length > 0 ? `
        <h3>Chronos Event Timeline (${res.chronos.length})</h3>
        <table>
          <thead><tr><th>Timestamp</th><th>Category</th><th>Event</th><th>Source</th></tr></thead>
          <tbody>
            ${res.chronos.slice(0, 25).map((ev) => `
              <tr>
                <td class="mono">${htmlEscape(ev.timestamp)}</td>
                <td>${htmlEscape(ev.category)}</td>
                <td><strong>${htmlEscape(ev.title)}</strong><br><span style="color:#64748b;font-size:11px;">${htmlEscape(ev.description)}</span></td>
                <td>${htmlEscape(ev.source)}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      ` : ''}

      ${res.oracle ? `
        <h3>Oracle Gap Analysis &amp; Business/Asset Linkages</h3>
        <p style="font-size:12px;margin:4px 0;">${htmlEscape(res.oracle.summary)}</p>
        ${res.oracle.gaps.length > 0 ? `
          <ul>
            ${res.oracle.gaps.map((g) => `<li><strong>${htmlEscape(g.area)}:</strong> ${htmlEscape(g.description)} <em>Recommended:</em> ${htmlEscape(g.recommendedAction)}</li>`).join('')}
          </ul>
        ` : ''}
        ${res.oracle.businessAssets.length > 0 ? `
          <table>
            <thead><tr><th>Business / Asset</th><th>Type</th><th>Jurisdiction / ID</th><th>Role</th><th>Source</th></tr></thead>
            <tbody>
              ${res.oracle.businessAssets.map((b) => `
                <tr>
                  <td><strong>${htmlEscape(b.name)}</strong></td>
                  <td>${htmlEscape(b.assetType)}</td>
                  <td class="mono">${htmlEscape([b.jurisdiction, b.identifier].filter(Boolean).join(' · ') || '-')}</td>
                  <td>${htmlEscape(b.roleOrRelation)}</td>
                  <td>${b.evidenceUrl ? `<a href="${htmlEscape(b.evidenceUrl)}" target="_blank" rel="noopener noreferrer">${htmlEscape(b.source)}</a>` : htmlEscape(b.source)}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        ` : ''}
      ` : ''}
    </div>`).join('')}

    ${uploadedFiles.length > 0 ? `
    <div class="section">
      <h2>Uploaded Evidence, EXIF, Device Clues &amp; Face Recognition (${uploadedFiles.length})</h2>
      ${uploadedFiles.map((f) => `
        <div class="box" style="margin-bottom:12px;">
          <div class="box-val">${htmlEscape(f.fileName)} <span class="mono" style="font-weight:400;font-size:11px;color:#64748b;">(${htmlEscape(f.mimeType)} · SHA-256: ${htmlEscape(f.sha256.slice(0, 16))}…)</span></div>
          <p style="font-size:12px;margin:6px 0;">${htmlEscape(f.summary)}</p>
          ${f.deviceClues?.length ? `<div style="font-size:12px;margin-top:4px;"><strong>Device / Camera / OS Clues:</strong> ${f.deviceClues.map((d) => htmlEscape(d)).join(' · ')}</div>` : ''}
          ${f.exifTags?.length ? `<div style="font-size:12px;margin-top:4px;"><strong>EXIF Metadata:</strong> ${f.exifTags.slice(0, 14).map((t) => `${htmlEscape(t.tag)}: <span class="mono">${htmlEscape(t.value)}</span>`).join(' | ')}</div>` : ''}
          ${f.locationClues?.length ? `<div style="font-size:12px;margin-top:4px;"><strong>Location &amp; GPS Clues:</strong> ${f.locationClues.map((l) => typeof l.lat === 'number' && typeof l.lng === 'number' ? `${htmlEscape(l.label)} (<a href="https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${l.lat},${l.lng}`)}" target="_blank" rel="noopener noreferrer">Google Maps</a>)` : htmlEscape(l.label)).join(' · ')}</div>` : ''}
          ${f.targets.length > 0 ? `
            <table>
              <thead><tr><th>Extracted Identifier</th><th>Type</th><th>Confidence</th><th>Source</th></tr></thead>
              <tbody>
                ${f.targets.map((t) => `<tr><td class="mono">${htmlEscape(t.value)}</td><td>${htmlEscape(t.type)}</td><td>${htmlEscape(t.confidence)}</td><td>${htmlEscape(t.reason)}</td></tr>`).join('')}
              </tbody>
            </table>
          ` : ''}
          ${f.faceRecognition?.faces?.map((face) => `
            <div style="margin-top:8px;padding-top:8px;border-top:1px solid #e2e8f0;font-size:12px;">
              <strong>Face Subject:</strong> ${htmlEscape(face.label)} (${htmlEscape(face.confidence)})
              ${face.pulledResults?.length ? `
                <ul>
                  ${face.pulledResults.map((m) => `<li><strong>${htmlEscape(m.source)}:</strong> <a href="${htmlEscape(m.url)}" target="_blank" rel="noopener noreferrer">${htmlEscape(m.title)}</a>${m.snippet ? ` — ${htmlEscape(m.snippet)}` : ''}</li>`).join('')}
                </ul>
              ` : ''}
            </div>
          `).join('') || ''}
        </div>
      `).join('')}
    </div>` : ''}

    <div class="section">
      <h2>Intel Vault Notes, Observables, Integrity &amp; Audit History</h2>
      <p style="font-size:13px;">${htmlEscape(dossier.summaryNotes.trim() || 'No summary notes recorded.')}</p>
      ${dossier.observables.length > 0 ? `
        <table>
          <thead><tr><th>Observable</th><th>Type</th><th>Relation</th><th>Tier</th><th>SHA-256 Integrity</th><th>Source</th><th>Note</th></tr></thead>
          <tbody>
            ${dossier.observables.map((o) => `<tr><td class="mono">${htmlEscape(o.value)}</td><td>${htmlEscape(o.type)}</td><td>${htmlEscape(o.relation)}</td><td class="mono">${htmlEscape(o.reliabilityTier || 'B2')}</td><td class="mono">${o.sha256Integrity ? htmlEscape(o.sha256Integrity.slice(0, 14) + '…') : 'unhashed'}</td><td>${htmlEscape(o.sourceTarget)}</td><td>${htmlEscape(o.note)}</td></tr>`).join('')}
          </tbody>
        </table>
      ` : ''}
      ${dossier.customLinks.length > 0 ? `
        <h3>Nexus Custom Relationship Links (${dossier.customLinks.length})</h3>
        <ul>
          ${dossier.customLinks.map((lnk) => `<li><span class="mono">${htmlEscape(lnk.sourceLabel)}</span> —[${htmlEscape(lnk.relation)}]→ <span class="mono">${htmlEscape(lnk.targetLabel)}</span>${lnk.evidenceSource ? ` <em>(${htmlEscape(lnk.evidenceSource)})</em>` : ''}</li>`).join('')}
        </ul>
      ` : ''}
      ${dossier.revisions && dossier.revisions.length > 0 ? `
        <h3>Intel Vault Version History (${dossier.revisions.length})</h3>
        <ul>
          ${dossier.revisions.slice(0, 20).map((rev) => `<li><span class="mono">${htmlEscape(rev.timestamp)}</span> · <strong>${htmlEscape(rev.action)}</strong> (${htmlEscape(rev.actor)}) — ${htmlEscape(rev.summary)}</li>`).join('')}
        </ul>
      ` : ''}
      ${checkedTools.length > 0 ? `
        <h3>OSINT Framework Checklist (${checkedTools.length})</h3>
        <ul>
          ${checkedTools.map(([id, st]) => `<li><strong>${htmlEscape(id)}:</strong> ${htmlEscape(st.status)}${st.note ? ` — ${htmlEscape(st.note)}` : ''}</li>`).join('')}
        </ul>
      ` : ''}
    </div>
  </div>
</body>
</html>`;
}
