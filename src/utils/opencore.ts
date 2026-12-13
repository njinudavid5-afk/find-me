import type {
  IntelligenceDossier,
  InvestigationResult,
  PinnedObservable,
  SourceReliabilityTier,
  TargetType,
} from '../types/osint';
import {detectTargetTypeClient} from '../data/osintFramework';

export async function computeSha256HexClient(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function computeObservableIntegrityHash(
  obs: Pick<PinnedObservable, 'value' | 'type' | 'relation' | 'sourceTarget' | 'addedAt'>
): Promise<string> {
  const canonical = `${obs.type}|${obs.value}|${obs.relation}|${obs.sourceTarget}|${obs.addedAt}`;
  return computeSha256HexClient(canonical);
}

export async function verifyObservableIntegrity(obs: PinnedObservable): Promise<'verified' | 'unhashed' | 'modified'> {
  if (!obs.sha256Integrity) return 'unhashed';
  const expected = await computeObservableIntegrityHash(obs);
  return expected === obs.sha256Integrity ? 'verified' : 'modified';
}

function csvEscape(val: unknown): string {
  const str = String(val ?? '');
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function exportOpencoreCsv(
  dossier: IntelligenceDossier,
  results: InvestigationResult[]
): string {
  const rows: string[][] = [
    ['RecordKind', 'Type', 'Value', 'RelationOrRole', 'SourceAttribution', 'ReliabilityTier', 'Timestamp', 'IntegritySHA256'],
  ];

  for (const obs of dossier.observables) {
    rows.push([
      'VaultObservable',
      obs.type,
      obs.value,
      obs.relation,
      obs.sourceAttribution || obs.sourceTarget,
      obs.reliabilityTier || 'B2',
      obs.addedAt,
      obs.sha256Integrity || '',
    ]);
  }

  for (const res of results) {
    rows.push([
      'InvestigationTarget',
      res.detectedType,
      res.target,
      'Primary Subject',
      'FindMe Omniscope',
      'A1',
      res.timestamp,
      '',
    ]);
    for (const ent of res.entities) {
      rows.push([
        'Entity',
        ent.type,
        ent.label,
        ent.relation,
        ent.evidenceSource || 'FindMe Telemetry',
        ent.reliabilityTier || 'B2',
        res.timestamp,
        '',
      ]);
    }
    for (const asset of res.oracle?.businessAssets ?? []) {
      rows.push([
        'BusinessAsset',
        asset.assetType,
        asset.name,
        asset.roleOrRelation,
        asset.source,
        asset.reliabilityTier,
        res.timestamp,
        '',
      ]);
    }
    for (const ev of res.chronos ?? []) {
      rows.push([
        'TimelineEvent',
        ev.category,
        ev.title,
        ev.description,
        ev.source,
        'A1',
        ev.timestamp,
        '',
      ]);
    }
  }

  return rows.map((r) => r.map(csvEscape).join(',')).join('\r\n');
}

function stixUuid(prefix: string): string {
  const raw = crypto.randomUUID();
  return `${prefix}--${raw}`;
}

export function exportStix21Bundle(
  dossier: IntelligenceDossier,
  results: InvestigationResult[]
): string {
  const now = new Date().toISOString();
  const objects: Array<Record<string, unknown>> = [];
  const identityId = stixUuid('identity');

  objects.push({
    type: 'identity',
    spec_version: '2.1',
    id: identityId,
    created: dossier.createdAt || now,
    modified: dossier.updatedAt || now,
    name: dossier.title || 'FindMe OpenCore Case',
    identity_class: 'organization',
  });

  const scoIdByValue = new Map<string, string>();
  const registerSco = (value: string, type: string): string => {
    const key = `${type}:${value.toLowerCase()}`;
    const existing = scoIdByValue.get(key);
    if (existing) return existing;

    let scoType = 'x-findme-entity';
    const obj: Record<string, unknown> = {
      type: scoType,
      spec_version: '2.1',
      id: stixUuid('x-findme-entity'),
      value,
    };

    if (type === 'ip') {
      scoType = 'ipv4-addr';
      obj.type = 'ipv4-addr';
      obj.id = stixUuid('ipv4-addr');
    } else if (type === 'domain' || type === 'subdomain') {
      scoType = 'domain-name';
      obj.type = 'domain-name';
      obj.id = stixUuid('domain-name');
    } else if (type === 'email') {
      scoType = 'email-addr';
      obj.type = 'email-addr';
      obj.id = stixUuid('email-addr');
    } else if (type === 'mac') {
      scoType = 'mac-addr';
      obj.type = 'mac-addr';
      obj.id = stixUuid('mac-addr');
    } else if (type === 'url') {
      scoType = 'url';
      obj.type = 'url';
      obj.id = stixUuid('url');
    } else if (type === 'username' || type === 'social') {
      scoType = 'user-account';
      obj.type = 'user-account';
      obj.id = stixUuid('user-account');
      obj.account_login = value;
      delete obj.value;
    }

    objects.push(obj);
    scoIdByValue.set(key, String(obj.id));
    return String(obj.id);
  };

  for (const obs of dossier.observables) {
    const obsScoId = registerSco(obs.value, obs.type);
    objects.push({
      type: 'note',
      spec_version: '2.1',
      id: stixUuid('note'),
      created: obs.addedAt,
      modified: obs.addedAt,
      created_by_ref: identityId,
      content: `${obs.relation} (Source: ${obs.sourceAttribution || obs.sourceTarget}, Reliability: ${obs.reliabilityTier || 'B2'})`,
      object_refs: [obsScoId],
      ...(obs.sha256Integrity ? {'x_findme_sha256': obs.sha256Integrity} : {}),
    });
  }

  const objectRefs: string[] = [];
  for (const res of results) {
    const rootId = registerSco(res.target, res.detectedType);
    objectRefs.push(rootId);
    for (const ent of res.entities.slice(0, 40)) {
      const entId = registerSco(ent.label, ent.type);
      objectRefs.push(entId);
      if (entId !== rootId) {
        objects.push({
          type: 'relationship',
          spec_version: '2.1',
          id: stixUuid('relationship'),
          created: res.timestamp,
          modified: res.timestamp,
          relationship_type: 'related-to',
          description: `${ent.relation}${ent.evidenceSource ? ` [Evidence: ${ent.evidenceSource}]` : ''}`,
          source_ref: rootId,
          target_ref: entId,
        });
      }
    }
  }

  objects.push({
    type: 'report',
    spec_version: '2.1',
    id: stixUuid('report'),
    created: dossier.createdAt || now,
    modified: dossier.updatedAt || now,
    created_by_ref: identityId,
    name: dossier.title,
    description: dossier.summaryNotes || `FindMe Opencore STIX 2.1 bundle for ${dossier.primaryTarget}`,
    published: now,
    report_types: ['threat-report', 'investigative-dossier'],
    object_refs: objectRefs.length > 0 ? Array.from(new Set(objectRefs)) : [identityId],
  });

  return JSON.stringify(
    {
      type: 'bundle',
      id: stixUuid('bundle'),
      objects,
    },
    null,
    2
  );
}

export function exportOpencoreJson(
  dossier: IntelligenceDossier,
  results: InvestigationResult[]
): string {
  return JSON.stringify(
    {
      schema: 'findme-opencore/v1',
      exportedAt: new Date().toISOString(),
      standard: 'Open Portable Case Schema (Unencrypted JSON)',
      dossier,
      investigations: results,
    },
    null,
    2
  );
}

export interface ParsedOpencoreImport {
  format: 'STIX 2.1 Bundle' | 'FindMe OpenCore JSON' | 'CSV Indicators';
  observables: Array<{
    value: string;
    type: TargetType | 'entity' | 'note' | 'financial';
    relation: string;
    sourceAttribution: string;
    reliabilityTier: SourceReliabilityTier;
  }>;
  importedTitle?: string;
  importedNotes?: string;
}

export function parseOpencoreImport(rawText: string, fileName: string): ParsedOpencoreImport {
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error('Imported file is empty.');
  }

  if (trimmed.startsWith('{') || fileName.toLowerCase().endsWith('.json')) {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;

    // STIX 2.1 Bundle
    if (parsed.type === 'bundle' && Array.isArray(parsed.objects)) {
      const observables: ParsedOpencoreImport['observables'] = [];
      let importedTitle: string | undefined;
      let importedNotes: string | undefined;

      for (const obj of parsed.objects as Array<Record<string, unknown>>) {
        const objType = String(obj.type ?? '');
        if (objType === 'report') {
          if (typeof obj.name === 'string') importedTitle = obj.name;
          if (typeof obj.description === 'string') importedNotes = obj.description;
          continue;
        }
        const val =
          typeof obj.value === 'string'
            ? obj.value
            : typeof obj.account_login === 'string'
              ? obj.account_login
              : typeof obj.pattern === 'string'
                ? obj.pattern
                : '';
        if (!val.trim()) continue;
        const mappedType: TargetType | 'entity' =
          objType === 'ipv4-addr' || objType === 'ipv6-addr'
            ? 'ip'
            : objType === 'domain-name'
              ? 'domain'
              : objType === 'email-addr'
                ? 'email'
                : objType === 'mac-addr'
                  ? 'mac'
                  : objType === 'url'
                    ? 'url'
                    : objType === 'user-account'
                      ? 'username'
                      : detectTargetTypeClient(val);
        observables.push({
          value: val.trim(),
          type: mappedType,
          relation: `Imported STIX ${objType}`,
          sourceAttribution: `STIX 2.1 (${fileName})`,
          reliabilityTier: 'B2',
        });
      }
      return {
        format: 'STIX 2.1 Bundle',
        observables: observables.slice(0, 100),
        importedTitle,
        importedNotes,
      };
    }

    // FindMe OpenCore JSON
    const dossierObj = (parsed.dossier as Record<string, unknown> | undefined) ?? parsed;
    if (Array.isArray(dossierObj.observables)) {
      const observables: ParsedOpencoreImport['observables'] = [];
      for (const o of dossierObj.observables as Array<Record<string, unknown>>) {
        if (typeof o.value !== 'string' || !o.value.trim()) continue;
        observables.push({
          value: o.value.trim(),
          type: (typeof o.type === 'string' ? o.type : detectTargetTypeClient(o.value)) as TargetType,
          relation: typeof o.relation === 'string' ? o.relation : 'Imported Observable',
          sourceAttribution: typeof o.sourceAttribution === 'string' ? o.sourceAttribution : `OpenCore JSON (${fileName})`,
          reliabilityTier:
            o.reliabilityTier === 'A1' || o.reliabilityTier === 'B2' || o.reliabilityTier === 'C3' || o.reliabilityTier === 'D4'
              ? o.reliabilityTier
              : 'B2',
        });
      }
      return {
        format: 'FindMe OpenCore JSON',
        observables: observables.slice(0, 100),
        importedTitle: typeof dossierObj.title === 'string' ? dossierObj.title : undefined,
        importedNotes: typeof dossierObj.summaryNotes === 'string' ? dossierObj.summaryNotes : undefined,
      };
    }
  }

  // Fallback CSV / IOC list parser
  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const observables: ParsedOpencoreImport['observables'] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (i === 0 && /^recordkind,type,value/i.test(line)) continue;
    const cols = line.split(',').map((c) => c.replace(/^"|"$/g, '').trim());
    const value = cols.length >= 3 && cols[2] ? cols[2] : cols[0];
    if (!value || value.length < 2) continue;
    const detected = detectTargetTypeClient(value);
    observables.push({
      value,
      type: detected,
      relation: cols[3] || 'Imported CSV Indicator',
      sourceAttribution: cols[4] || `CSV Import (${fileName})`,
      reliabilityTier:
        cols[5] === 'A1' || cols[5] === 'B2' || cols[5] === 'C3' || cols[5] === 'D4'
          ? cols[5]
          : 'B2',
    });
    if (observables.length >= 100) break;
  }

  if (observables.length === 0) {
    throw new Error('Could not parse any valid STIX 2.1, OpenCore JSON, or CSV indicators.');
  }

  return {
    format: 'CSV Indicators',
    observables,
  };
}
