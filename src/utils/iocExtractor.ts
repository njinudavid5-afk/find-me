import type {TargetType} from '../types/osint';

export type ExtractedIocKind =
  | 'ip'
  | 'domain'
  | 'url'
  | 'email'
  | 'sha256'
  | 'sha1'
  | 'md5'
  | 'cve'
  | 'mac'
  | 'btc';

export interface ExtractedIocItem {
  value: string;
  kind: ExtractedIocKind;
  defangedDetected: boolean;
  pivotType?: TargetType;
}

export function refangText(raw: string): {refanged: string; changesCount: number} {
  let count = 0;
  let out = raw;
  const replacements: Array<[RegExp, string]> = [
    [/\bhxxps:\/\//gi, 'https://'],
    [/\bhxxp:\/\//gi, 'http://'],
    [/\bhxxps\[:\]\/\//gi, 'https://'],
    [/\bhxxp\[:\]\/\//gi, 'http://'],
    [/\bfxp:\/\//gi, 'ftp://'],
    [/\[\.\]/g, '.'],
    [/\(\.\)/g, '.'],
    [/\{\.\}/g, '.'],
    [/\s*\[dot\]\s*/gi, '.'],
    [/\s*\(dot\)\s*/gi, '.'],
    [/\[:\]/g, ':'],
    [/\[\/\]/g, '/'],
    [/\s*\[at\]\s*/gi, '@'],
    [/\s*\(at\)\s*/gi, '@'],
    [/\[@\]/g, '@'],
  ];
  for (const [regex, replacement] of replacements) {
    out = out.replace(regex, () => {
      count += 1;
      return replacement;
    });
  }
  return {refanged: out, changesCount: count};
}

const VALID_IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const COMMON_FALSE_DOMAINS = new Set([
  'example.com',
  'example.org',
  'localhost.localdomain',
]);

export function extractBatchIocs(rawInput: string): {
  items: ExtractedIocItem[];
  refangReplacements: number;
} {
  const {refanged, changesCount} = refangText(rawInput);
  const seen = new Set<string>();
  const items: ExtractedIocItem[] = [];

  const pushUnique = (value: string, kind: ExtractedIocKind, pivotType?: TargetType) => {
    const norm = value.trim().replace(/[.,;:)\]]+$/, '');
    const key = `${kind}:${norm.toLowerCase()}`;
    if (!norm || seen.has(key)) return;
    seen.add(key);
    items.push({
      value: norm,
      kind,
      defangedDetected: changesCount > 0 && !rawInput.includes(norm),
      pivotType,
    });
  };

  for (const m of refanged.matchAll(/\bhttps?:\/\/[^\s"'<>]+/gi)) {
    pushUnique(m[0], 'url', 'url');
  }
  for (const m of refanged.matchAll(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}\b/g)) {
    pushUnique(m[0].toLowerCase(), 'email', 'email');
  }
  for (const m of refanged.matchAll(/\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g)) {
    if (VALID_IPV4.test(m[0])) {
      pushUnique(m[0], 'ip', 'ip');
    }
  }
  for (const m of refanged.matchAll(/\b[a-fA-F0-9]{64}\b/g)) {
    pushUnique(m[0].toLowerCase(), 'sha256', 'hash');
  }
  for (const m of refanged.matchAll(/\b[a-fA-F0-9]{40}\b/g)) {
    pushUnique(m[0].toLowerCase(), 'sha1', 'hash');
  }
  for (const m of refanged.matchAll(/\b[a-fA-F0-9]{32}\b/g)) {
    pushUnique(m[0].toLowerCase(), 'md5', 'hash');
  }
  for (const m of refanged.matchAll(/\bCVE-\d{4}-\d{4,7}\b/gi)) {
    pushUnique(m[0].toUpperCase(), 'cve');
  }
  for (const m of refanged.matchAll(/\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b/g)) {
    pushUnique(m[0].toUpperCase(), 'mac', 'mac');
  }
  for (const m of refanged.matchAll(/\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g)) {
    pushUnique(m[0], 'btc');
  }
  for (const m of refanged.matchAll(/\b(?:[a-zA-Z0-9-]+\.)+(?:com|org|net|io|co|uk|de|ru|cn|info|biz|xyz|top|app|dev|ai|gov|edu|me|tv|cc|tk|ke|za|ng|fr|nl|se|no|ch|jp|br|in|au|ca)\b/gi)) {
    const dom = m[0].toLowerCase();
    if (COMMON_FALSE_DOMAINS.has(dom)) continue;
    // Skip if already captured as the domain part of an email
    if (seen.has(`domain:${dom}`)) continue;
    pushUnique(dom, 'domain', 'domain');
  }

  return {items, refangReplacements: changesCount};
}

function stixPatternFor(item: ExtractedIocItem): string | null {
  switch (item.kind) {
    case 'ip':
      return `[ipv4-addr:value = '${item.value}']`;
    case 'domain':
      return `[domain-name:value = '${item.value}']`;
    case 'url':
      return `[url:value = '${item.value.replace(/'/g, "\\'")}']`;
    case 'email':
      return `[email-addr:value = '${item.value}']`;
    case 'sha256':
      return `[file:hashes.'SHA-256' = '${item.value}']`;
    case 'sha1':
      return `[file:hashes.'SHA-1' = '${item.value}']`;
    case 'md5':
      return `[file:hashes.'MD5' = '${item.value}']`;
    case 'mac':
      return `[mac-addr:value = '${item.value}']`;
    default:
      return null;
  }
}

export function exportBatchStix21(items: ExtractedIocItem[], caseLabel: string): string {
  const now = new Date().toISOString();
  const objects = items
    .map((item, idx) => {
      const pattern = stixPatternFor(item);
      if (!pattern) return null;
      return {
        type: 'indicator',
        spec_version: '2.1',
        id: `indicator--findme-${idx}-${crypto.randomUUID()}`,
        created: now,
        modified: now,
        name: `${item.kind.toUpperCase()}: ${item.value}`,
        description: `Extracted and refanged in FindMe Batch IOC Triage (${caseLabel}).`,
        pattern,
        pattern_type: 'stix',
        valid_from: now,
      };
    })
    .filter(Boolean);

  return JSON.stringify(
    {
      type: 'bundle',
      id: `bundle--${crypto.randomUUID()}`,
      objects,
    },
    null,
    2
  );
}

export function exportBatchMispEvent(items: ExtractedIocItem[], caseLabel: string): string {
  const typeMap: Record<ExtractedIocKind, string> = {
    ip: 'ip-dst',
    domain: 'domain',
    url: 'url',
    email: 'email-src',
    sha256: 'sha256',
    sha1: 'sha1',
    md5: 'md5',
    cve: 'vulnerability',
    mac: 'mac-address',
    btc: 'btc',
  };
  return JSON.stringify(
    {
      Event: {
        info: `FindMe Batch Triage — ${caseLabel}`,
        date: new Date().toISOString().slice(0, 10),
        threat_level_id: '2',
        analysis: '1',
        distribution: '1',
        Attribute: items.map((item) => ({
          type: typeMap[item.kind],
          category: item.kind === 'cve' ? 'Payload delivery' : 'Network activity',
          value: item.value,
          to_ids: item.kind !== 'cve',
          comment: 'Extracted via FindMe Batch IOC Triage',
        })),
      },
    },
    null,
    2
  );
}

export function exportBatchCsv(items: ExtractedIocItem[]): string {
  const rows = [['kind', 'value', 'defanged_detected'].join(',')];
  for (const item of items) {
    rows.push(
      [
        item.kind,
        `"${item.value.replace(/"/g, '""')}"`,
        String(item.defangedDetected),
      ].join(',')
    );
  }
  return rows.join('\n');
}
