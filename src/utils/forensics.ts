import type {IntelligenceDossier, TargetType} from '../types/osint';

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
}

const EXIF_TAG_NAMES: Record<number, string> = {
  0x010f: 'Camera Make',
  0x0110: 'Camera Model',
  0x0112: 'Orientation',
  0x0131: 'Software',
  0x0132: 'Modify Date',
  0x9003: 'DateTime Original',
  0x9004: 'Create Date',
  0xa431: 'Serial Number',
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

  const exifTags: Array<{tag: string; value: string}> = [];
  const view = new DataView(buffer);

  // Parse JPEG APP1 EXIF block if present
  if (view.byteLength > 12 && view.getUint16(0, false) === 0xffd8) {
    let offset = 2;
    while (offset + 4 < view.byteLength) {
      const marker = view.getUint16(offset, false);
      if (marker === 0xffda || marker === 0xffd9) break;
      const segLen = view.getUint16(offset + 2, false);
      if (marker === 0xffe1 && segLen > 10) {
        const header = String.fromCharCode(
          view.getUint8(offset + 4),
          view.getUint8(offset + 5),
          view.getUint8(offset + 6),
          view.getUint8(offset + 7)
        );
        if (header === 'Exif') {
          const tiffStart = offset + 10;
          const littleEndian = view.getUint16(tiffStart, false) === 0x4949;
          const ifdOffset = view.getUint32(tiffStart + 4, littleEndian);
          const readIfd = (dirStart: number) => {
            if (dirStart + 2 > view.byteLength) return;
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
              } else if (EXIF_TAG_NAMES[tagId] && fieldType === 2 && count > 1 && count < 256) {
                const valOffset = count <= 4 ? entryOffset + 8 : tiffStart + view.getUint32(entryOffset + 8, littleEndian);
                if (valOffset + count <= view.byteLength) {
                  let text = '';
                  for (let c = 0; c < count - 1; c++) {
                    const ch = view.getUint8(valOffset + c);
                    if (ch === 0) break;
                    text += String.fromCharCode(ch);
                  }
                  if (text.trim()) {
                    exifTags.push({tag: EXIF_TAG_NAMES[tagId], value: text.trim()});
                  }
                }
              }
            }
          };
          readIfd(tiffStart + ifdOffset);
        }
        break;
      }
      offset += 2 + segLen;
    }
  }

  return {
    fileName: file.name,
    sizeBytes: file.size,
    mimeType: file.type || 'application/octet-stream',
    sha256,
    width: dimensions.width,
    height: dimensions.height,
    exifTags,
  };
}

export function exportDossierMarkdown(dossier: IntelligenceDossier): string {
  const lines: string[] = [
    `# Intelligence Profile: ${dossier.title}`,
    ``,
    `- **Classification**: ${dossier.tlp}`,
    `- **Primary Target**: \`${dossier.primaryTarget}\` (${dossier.primaryType})`,
    `- **Created**: ${dossier.createdAt}`,
    `- **Updated**: ${dossier.updatedAt}`,
    ``,
    `## Executive Analyst Notes`,
    dossier.summaryNotes.trim() || '_No summary notes recorded._',
    ``,
    `## Pinned Observables & Indicators (${dossier.observables.length})`,
  ];

  if (dossier.observables.length === 0) {
    lines.push('_No pinned observables._');
  } else {
    lines.push('| Observable | Type | Relation | Source Target | Note |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const obs of dossier.observables) {
      lines.push(
        `| \`${obs.value.replace(/\|/g, '\\|')}\` | ${obs.type} | ${obs.relation} | \`${obs.sourceTarget}\` | ${(obs.note ?? '').replace(/\|/g, '\\|')} |`
      );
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

  lines.push('', `## Pivot History (${dossier.pivotHistory.length})`);
  for (const p of dossier.pivotHistory) {
    lines.push(`- \`${p.target}\` (${p.type}) at ${p.timestamp}`);
  }

  return lines.join('\n');
}
