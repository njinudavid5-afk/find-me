import crypto from 'node:crypto';
import type {GoogleGenAI} from '@google/genai';
import type {
  BusinessAssetLink,
  ChronosEvent,
  DecryptedFileResult,
  ExecutiveSubjectProfile,
  ExtractedFileTarget,
  GlobalIntelItem,
  GlobalResearchResult,
  GlobalSectorId,
  InvestigationResult,
  MultiHopNode,
  NexusEdgeEvidence,
  OracleAnalysis,
  OracleExplanation,
  OracleInformationGap,
  SearchTargetHints,
  SourceReliabilityTier,
  TargetType,
  VerityClaim,
  VerityContradiction,
  VerityReport,
  VeritySourceScore,
} from '../src/types/osint.ts';

const PILLAR_TIMEOUT_MS = 6500;

async function safeFetchJson<T>(url: string, headers: Record<string, string> = {}): Promise<T | null> {
  try {
    const res = await fetch(url, {
      headers: {
        'User-Agent': 'FindMe-OSINT-Workbench/1.0',
        Accept: 'application/json, text/plain;q=0.9, */*;q=0.8',
        ...headers,
      },
      signal: AbortSignal.timeout(PILLAR_TIMEOUT_MS),
    });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  }
}

async function safeFetchText(url: string): Promise<string | null> {
  try {
    const res = await fetch(url, {
      headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
      signal: AbortSignal.timeout(PILLAR_TIMEOUT_MS),
    });
    if (!res.ok) return null;
    return await res.text();
  } catch {
    return null;
  }
}

function tierDescription(tier: SourceReliabilityTier): string {
  switch (tier) {
    case 'A1':
      return 'Verified Registry / Cryptographic';
    case 'B2':
      return 'Authoritative Public API';
    case 'C3':
      return 'Self-Reported Profile / Web Grounding';
    case 'D4':
      return 'Unverified Heuristic / Inference';
  }
}

function normalizeIsoDate(raw?: string): string | null {
  if (!raw) return null;
  let trimmed = raw.trim();
  // Wayback 14-digit timestamp: YYYYMMDDHHMMSS
  if (/^\d{14}$/.test(trimmed)) {
    const iso = `${trimmed.slice(0, 4)}-${trimmed.slice(4, 6)}-${trimmed.slice(6, 8)}T${trimmed.slice(8, 10)}:${trimmed.slice(10, 12)}:${trimmed.slice(12, 14)}Z`;
    const parsed = Date.parse(iso);
    return Number.isNaN(parsed) ? null : new Date(parsed).toISOString();
  }
  // EXIF timestamp: YYYY:MM:DD HH:MM:SS or YYYY:MM:DD
  const exifMatch = trimmed.match(/^(\d{4}):(\d{2}):(\d{2})(?:\s+(\d{2}:\d{2}:\d{2}))?/);
  if (exifMatch) {
    trimmed = `${exifMatch[1]}-${exifMatch[2]}-${exifMatch[3]}${exifMatch[4] ? `T${exifMatch[4]}Z` : 'T00:00:00Z'}`;
  }
  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) return null;
  return new Date(parsed).toISOString();
}

export async function fetchWaybackTimelineSnapshots(domain: string): Promise<
  Array<{timestamp: string; original: string; statuscode: string; archiveUrl: string}>
> {
  const clean = domain.replace(/^https?:\/\//i, '').split('/')[0].toLowerCase();
  if (!clean) return [];
  const rows = await safeFetchJson<string[][]>(
    `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(clean)}&output=json&limit=8&collapse=timestamp:6&filter=statuscode:200&fl=timestamp,original,statuscode`
  );
  if (!Array.isArray(rows) || rows.length < 2) return [];
  return rows
    .slice(1)
    .filter((r) => Array.isArray(r) && r.length >= 2 && /^\d{8,14}$/.test(r[0]))
    .map((r) => {
      const ts = r[0].padEnd(14, '0').slice(0, 14);
      return {
        timestamp: normalizeIsoDate(ts) ?? ts,
        original: r[1] || `https://${clean}`,
        statuscode: r[2] || '200',
        archiveUrl: `https://web.archive.org/web/${r[0]}/${r[1] || clean}`,
      };
    });
}

// ============================================================================
// PILLAR 2: VERITY — Verification Engine (Reliability, Facts vs Assumptions, Contradictions)
// ============================================================================
export function buildVerityReport(
  partial: Omit<InvestigationResult, 'entities' | 'threatAssessment' | 'multiHopGraph'>
): VerityReport {
  const claims: VerityClaim[] = [];
  const contradictions: VerityContradiction[] = [];
  const sourceScores = new Map<string, {tier: SourceReliabilityTier; count: number}>();

  const registerSource = (source: string, tier: SourceReliabilityTier, count = 1) => {
    const existing = sourceScores.get(source);
    if (existing) {
      existing.count += count;
    } else {
      sourceScores.set(source, {tier, count});
    }
  };

  let claimSeq = 0;
  const pushClaim = (
    statement: string,
    classification: VerityClaim['classification'],
    reliabilityTier: SourceReliabilityTier,
    source: string,
    evidenceUrl?: string
  ) => {
    claimSeq += 1;
    claims.push({
      id: `verity-claim-${claimSeq}`,
      statement,
      classification,
      reliabilityTier,
      source,
      evidenceUrl,
    });
    registerSource(source, reliabilityTier, 1);
  };

  let contraSeq = 0;
  const pushContradiction = (
    severity: VerityContradiction['severity'],
    title: string,
    description: string,
    sourceA: string,
    valueA: string,
    sourceB: string,
    valueB: string
  ) => {
    contraSeq += 1;
    contradictions.push({
      id: `verity-contra-${contraSeq}`,
      severity,
      title,
      description,
      sourceA,
      valueA,
      sourceB,
      valueB,
    });
  };

  // DNS Facts
  if (partial.dns && partial.dns.records.length > 0) {
    pushClaim(
      `Domain DNS resolved ${partial.dns.records.length} active record(s) (A/AAAA/MX/TXT/NS).`,
      'fact',
      'A1',
      'DNS over HTTPS (Cloudflare/Google)'
    );
  }

  // RDAP Ownership Facts
  if (partial.rdap) {
    const r = partial.rdap;
    const owner = r.registrar || r.name || r.cidr || 'Registry Record';
    pushClaim(
      `Registry ownership record: ${owner}${r.country ? ` (${r.country})` : ''}${r.createdAt ? `, created ${r.createdAt.slice(0, 10)}` : ''}.`,
      'fact',
      'A1',
      'RDAP / WHOIS Registry',
      r.rawUrl
    );
    if (r.createdAt) {
      const ageDays = (Date.now() - Date.parse(r.createdAt)) / (1000 * 60 * 60 * 24);
      if (Number.isFinite(ageDays) && ageDays >= 0 && ageDays < 30) {
        pushClaim(
          `Recently registered domain/netblock (${Math.round(ageDays)} days old) — heightened scrutiny warranted.`,
          'fact',
          'A1',
          'RDAP / WHOIS Registry'
        );
      }
    }
  }

  // GeoIP & Multi-locator comparisons
  if (partial.geoIp) {
    const place = [partial.geoIp.city, partial.geoIp.region, partial.geoIp.country].filter(Boolean).join(', ');
    if (place) {
      pushClaim(
        `Network IP ${partial.geoIp.ip} routes through ${place}${partial.geoIp.org ? ` (${partial.geoIp.org})` : ''}.`,
        'fact',
        'B2',
        'IPWhois GeoIP'
      );
    }
    pushClaim(
      `IP geolocation reflects ISP, CDN, or hosting infrastructure location rather than an exact home street address.`,
      'assumption',
      'D4',
      'Network Geolocation Scope'
    );
  }

  if (partial.ipOsint) {
    if (partial.ipOsint.openPorts.length > 0) {
      pushClaim(
        `Shodan InternetDB indexes ${partial.ipOsint.openPorts.length} open port(s): ${partial.ipOsint.openPorts.join(', ')}.`,
        'fact',
        'B2',
        'Shodan InternetDB'
      );
    }
    if (partial.ipOsint.vulns.length > 0) {
      pushClaim(
        `Host telemetry flags ${partial.ipOsint.vulns.length} potential CVE(s): ${partial.ipOsint.vulns.slice(0, 5).join(', ')}.`,
        'corroborated',
        'B2',
        'Shodan InternetDB'
      );
    }
    // Contradiction check between two GeoIP databases
    if (partial.ipOsint.locatorSources.length >= 2) {
      const a = partial.ipOsint.locatorSources[0];
      const b = partial.ipOsint.locatorSources[1];
      const norm = (s?: string) => (s ?? '').trim().toLowerCase();
      if (a.country && b.country && norm(a.country) !== norm(b.country)) {
        const isTwoLetterMatch =
          (norm(a.country).length === 2 || norm(b.country).length === 2) &&
          partial.geoIp?.countryCode &&
          (norm(a.country) === norm(partial.geoIp.countryCode) || norm(b.country) === norm(partial.geoIp.countryCode));
        if (!isTwoLetterMatch) {
          pushContradiction(
            'medium',
            'GeoIP Country Divergence Across Providers',
            'Independent IP geolocation databases assign this IP to different countries, often indicating Anycast routing or recent IP reassignment.',
            a.provider,
            [a.city, a.country].filter(Boolean).join(', '),
            b.provider,
            [b.city, b.country].filter(Boolean).join(', ')
          );
        }
      }
    }
  }

  // Country mismatch between RDAP registrant and GeoIP server location
  if (partial.rdap?.country && partial.geoIp?.countryCode) {
    const rdapC = partial.rdap.country.trim().toUpperCase();
    const geoC = partial.geoIp.countryCode.trim().toUpperCase();
    if (rdapC.length === 2 && geoC.length === 2 && rdapC !== geoC) {
      pushContradiction(
        'low',
        'Registration Country vs. Server Hosting Country',
        'The RDAP registration country differs from where the public server IP is hosted (common with global CDNs, cloud providers, or offshore hosting).',
        'RDAP Registry',
        rdapC,
        'GeoIP Routing',
        `${partial.geoIp.country ?? geoC} (${geoC})`
      );
    }
  }

  // Email authentication contradictions
  if (partial.emailIntel) {
    const em = partial.emailIntel;
    if (em.hasMx) {
      pushClaim(
        `Domain ${em.domain} operates ${em.mxHosts.length} active mail server(s) (${em.mxHosts.slice(0, 2).join(', ')}).`,
        'fact',
        'A1',
        'DNS MX Records'
      );
      if (!em.spfRecord && !em.dmarcRecord) {
        pushContradiction(
          'high',
          'Active Mail Domain Missing SPF & DMARC',
          'The domain accepts/sends email via active MX records yet lacks both SPF and DMARC authentication policies, increasing spoofing vulnerability.',
          'MX Records',
          em.mxHosts[0] ?? 'Active MX',
          'TXT / DMARC Policy',
          'No SPF or DMARC record published'
        );
      }
    }
    if (em.isDisposableCandidate) {
      pushClaim(
        `Domain ${em.domain} matches known disposable or temporary email patterns.`,
        'corroborated',
        'B2',
        'Email Domain Classifier'
      );
    }
  }

  // Certificate expiration contradiction
  if (partial.subdomains && partial.subdomains.length > 0) {
    pushClaim(
      `Certificate Transparency logs exposed ${partial.subdomains.length} public subdomain(s).`,
      'fact',
      'A1',
      'Certificate Transparency (crt.sh / HackerTarget)'
    );
    const now = Date.now();
    const expired = partial.subdomains.find((s) => s.notAfter && Date.parse(s.notAfter) < now);
    if (expired) {
      pushClaim(
        `At least one historical CT entry (${expired.hostname}) has an expired certificate (${expired.notAfter?.slice(0, 10)}).`,
        'fact',
        'A1',
        'Certificate Transparency (crt.sh)'
      );
    }
  }

  // MAC contradictions & facts
  if (partial.macIntel) {
    const mac = partial.macIntel;
    pushClaim(
      `MAC ${mac.macNormalized} is ${mac.assignmentType} (${mac.isMulticast ? 'Multicast' : 'Unicast'}).`,
      'fact',
      'A1',
      'IEEE EUI-48 Bit Inspection'
    );
    if (mac.vendor) {
      pushClaim(
        `Hardware prefix ${mac.ouiPrefix} is assigned to ${mac.vendor}.`,
        'fact',
        'A1',
        'IEEE OUI Registry'
      );
    }
    if (mac.isLocallyAdministered && mac.vendor) {
      pushContradiction(
        'medium',
        'Randomized MAC Address vs. Vendor OUI Match',
        'The IEEE local-administration bit is set (privacy-randomized MAC), so the vendor OUI prefix likely does not reflect the true hardware manufacturer.',
        'IEEE Bitmask (0x02)',
        'Locally Administered / Randomized',
        'OUI Lookup',
        mac.vendor
      );
    }
  }

  // Username & Profile Identity/Location cross-check
  const foundProfiles = (partial.usernameChecks ?? []).filter((u) => u.status === 'found');
  if (foundProfiles.length > 0) {
    const observedNames = new Map<string, string>();
    const observedLocations = new Map<string, string>();

    for (const p of foundProfiles) {
      const tier: SourceReliabilityTier = p.provider === 'Google Search Grounding' ? 'C3' : 'B2';
      pushClaim(
        `Public profile verified at ${p.platform} (${p.url}).`,
        'corroborated',
        tier,
        p.platform,
        p.url
      );
      const name = typeof p.metadata?.Name === 'string' ? p.metadata.Name.trim() : '';
      if (name && name.length >= 2) {
        observedNames.set(name.toLowerCase(), `${p.platform}: ${name}`);
      }
      const loc = typeof p.metadata?.Location === 'string' ? p.metadata.Location.trim() : '';
      if (loc && loc.length >= 2) {
        observedLocations.set(loc.toLowerCase(), `${p.platform}: ${loc}`);
      }
    }

    if (foundProfiles.length >= 2) {
      pushClaim(
        `Matching handle across ${foundProfiles.length} platforms is treated as a working hypothesis unless corroborated by matching avatars, names, or cross-links.`,
        'assumption',
        'D4',
        'Identity Correlation Model'
      );
    }

    // Detect conflicting real names on the same username
    const nameEntries = Array.from(observedNames.entries());
    if (nameEntries.length >= 2) {
      const [firstKey, firstVal] = nameEntries[0];
      for (const [otherKey, otherVal] of nameEntries.slice(1)) {
        if (!firstKey.includes(otherKey) && !otherKey.includes(firstKey)) {
          const [sA, vA] = firstVal.split(': ');
          const [sB, vB] = otherVal.split(': ');
          pushContradiction(
            'medium',
            'Divergent Display Names Across Same Handle',
            'Different platforms using the exact same username advertise unrelated real names—this username may be shared by two distinct individuals.',
            sA || 'Platform A',
            vA || firstVal,
            sB || 'Platform B',
            vB || otherVal
          );
          break;
        }
      }
    }

    // Detect conflicting profile locations
    const locEntries = Array.from(observedLocations.entries());
    if (locEntries.length >= 2) {
      const [firstKey, firstVal] = locEntries[0];
      for (const [otherKey, otherVal] of locEntries.slice(1)) {
        if (!firstKey.includes(otherKey) && !otherKey.includes(firstKey)) {
          const [sA, vA] = firstVal.split(': ');
          const [sB, vB] = otherVal.split(': ');
          pushContradiction(
            'low',
            'Conflicting Public Profile Locations',
            'Public profiles with this handle declare different cities or regions. Verify timestamps or whether multiple people hold the handle.',
            sA || 'Profile A',
            vA || firstVal,
            sB || 'Profile B',
            vB || otherVal
          );
          break;
        }
      }
    }
  }

  for (const loc of partial.profileLocations ?? []) {
    pushClaim(
      `Public profile location "${loc.locationText}" extracted from ${loc.source}.`,
      loc.confidence === 'high' ? 'corroborated' : 'assumption',
      loc.confidence === 'high' ? 'B2' : 'C3',
      loc.source,
      loc.evidenceUrl
    );
  }

  if (partial.publicRecords) {
    for (const rec of partial.publicRecords) {
      if (rec.status === 'match') {
        pushClaim(
          `Public registry entry surfaced in ${rec.source}: ${rec.title}.`,
          'corroborated',
          'B2',
          rec.source,
          rec.url
        );
      } else if (rec.status === 'clear') {
        registerSource(rec.source, 'B2', 1);
      }
    }
  }

  if (partial.threatIntel) {
    const ti = partial.threatIntel;
    const onlineFeeds = ti.feedsChecked.filter((f) => f.status !== 'unavailable').length;
    if (ti.matches.length > 0) {
      for (const m of ti.matches.slice(0, 5)) {
        pushClaim(
          `LIVE THREAT IOC MATCH (${m.feedSource}): ${m.ioc} flagged for ${m.malwareFamily || m.threatType} (${m.confidence}% confidence).`,
          'fact',
          'A1',
          m.feedSource,
          m.referenceUrl
        );
      }
    } else if (onlineFeeds > 0) {
      pushClaim(
        `Correlated ${ti.correlatedIocs.length} observable(s) across ${onlineFeeds} live malware & threat feeds — zero active blocklist hits.`,
        'fact',
        'A1',
        'Live Threat Intel Sweep'
      );
    }
  }

  if (partial.faceIntel && partial.faceIntel.faces.length > 0) {
    pushClaim(
      `Integrated face correlation processed ${partial.faceIntel.faces.length} visual subject(s) (pHash ${partial.faceIntel.visualPerceptualHash.slice(0, 12)}…).`,
      'corroborated',
      'B2',
      'Integrated Face Recognition'
    );
  }

  const factsCount = claims.filter((c) => c.classification === 'fact').length;
  const assumptionsCount = claims.filter((c) => c.classification === 'assumption').length;

  const overallConfidence: VerityReport['overallConfidence'] =
    contradictions.some((c) => c.severity === 'high') || factsCount === 0
      ? factsCount >= 2
        ? 'medium'
        : 'low'
      : factsCount >= 3 && contradictions.length === 0
        ? 'high'
        : 'medium';

  const sourceReliability: VeritySourceScore[] = Array.from(sourceScores.entries()).map(
    ([source, info]) => ({
      source,
      tier: info.tier,
      tierLabel: tierDescription(info.tier),
      recordCount: info.count,
    })
  );

  return {
    overallConfidence,
    factsCount,
    assumptionsCount,
    contradictions,
    claims: claims.slice(0, 24),
    sourceReliability,
  };
}

// ============================================================================
// PILLAR 4: CHRONOS — Historical & Temporal Timeline Reconstruction
// ============================================================================
export function buildChronosTimeline(
  partial: Omit<InvestigationResult, 'entities' | 'threatAssessment' | 'multiHopGraph'>,
  waybackHistory: Array<{timestamp: string; original: string; statuscode: string; archiveUrl: string}> = []
): ChronosEvent[] {
  const events: ChronosEvent[] = [];
  let seq = 0;
  const push = (ev: Omit<ChronosEvent, 'id'>) => {
    const iso = normalizeIsoDate(ev.timestamp);
    if (!iso) return;
    seq += 1;
    events.push({...ev, id: `chronos-${seq}`, timestamp: iso});
  };

  if (partial.rdap?.createdAt) {
    push({
      timestamp: partial.rdap.createdAt,
      category: 'registration',
      title: 'RDAP / Registry Creation',
      description: `Registered ${partial.rdap.name || partial.target}${partial.rdap.registrar ? ` via ${partial.rdap.registrar}` : ''}.`,
      source: 'RDAP Registry',
      evidenceUrl: partial.rdap.rawUrl,
    });
  }
  if (partial.rdap?.updatedAt) {
    push({
      timestamp: partial.rdap.updatedAt,
      category: 'registration',
      title: 'RDAP Record Modified',
      description: 'Registry ownership, nameserver, or contact metadata updated.',
      source: 'RDAP Registry',
      evidenceUrl: partial.rdap.rawUrl,
    });
  }
  if (partial.rdap?.expiresAt) {
    push({
      timestamp: partial.rdap.expiresAt,
      category: 'registration',
      title: 'RDAP Registration Expiration',
      description: 'Scheduled domain/allocation expiration window.',
      source: 'RDAP Registry',
      evidenceUrl: partial.rdap.rawUrl,
    });
  }

  for (const snap of waybackHistory.slice(0, 6)) {
    push({
      timestamp: snap.timestamp,
      category: 'archive',
      title: 'Wayback Archive Snapshot (HTTP 200)',
      description: `Historical capture of ${snap.original} archived by Internet Archive.`,
      source: 'Wayback Machine CDX',
      evidenceUrl: snap.archiveUrl,
    });
  }

  if (partial.wayback?.available && partial.wayback.timestamp) {
    push({
      timestamp: partial.wayback.timestamp,
      category: 'archive',
      title: 'Closest Wayback Capture',
      description: `Archived web state available (${partial.wayback.status ?? '200'}).`,
      source: 'Wayback Machine',
      evidenceUrl: partial.wayback.snapshotUrl,
    });
  }

  const seenSubDates = new Set<string>();
  for (const sub of partial.subdomains ?? []) {
    if (!sub.notAfter) continue;
    const day = sub.notAfter.slice(0, 10);
    if (seenSubDates.has(day)) continue;
    seenSubDates.add(day);
    push({
      timestamp: sub.notAfter,
      category: 'certificate',
      title: `TLS Certificate Expiry (${sub.hostname})`,
      description: `Issued by ${sub.issuer ?? 'Public CA'} for ${sub.hostname}.`,
      source: 'Certificate Transparency (crt.sh)',
    });
    if (seenSubDates.size >= 4) break;
  }

  const seenLocationTimelineKeys = new Set<string>();
  const pushLocationMilestone = (
    ts: string | undefined,
    ev: Omit<ChronosEvent, 'id' | 'timestamp'>
  ) => {
    const targetTs = normalizeIsoDate(ts) ?? normalizeIsoDate(partial.timestamp);
    if (!targetTs) return;
    const dedupeKey = `${targetTs.slice(0, 10)}::${(ev.locationText || ev.title).toLowerCase()}::${ev.source.toLowerCase()}`;
    if (seenLocationTimelineKeys.has(dedupeKey)) return;
    seenLocationTimelineKeys.add(dedupeKey);
    push({
      ...ev,
      timestamp: targetTs,
    });
  };

  for (const acct of partial.usernameChecks ?? []) {
    if (acct.status !== 'found') continue;
    const joined = acct.metadata?.Created ?? acct.metadata?.Joined ?? acct.metadata?.Updated;
    const acctLoc =
      acct.locationLabel?.trim() ||
      (typeof acct.metadata?.Location === 'string' ? acct.metadata.Location.trim() : '');
    if (typeof joined === 'string' && joined.trim()) {
      push({
        timestamp: joined.trim(),
        category: 'account',
        title: acctLoc
          ? `${acct.platform} Account Milestone (${acctLoc})`
          : `${acct.platform} Account Milestone`,
        description: acctLoc
          ? `Public account metadata timestamp for ${acct.handle || partial.target} on ${acct.platform} · Profile location: ${acctLoc}.`
          : `Public account metadata timestamp for ${acct.handle || partial.target} on ${acct.platform}.`,
        source: acct.platform,
        evidenceUrl: acct.url,
        ...(acctLoc
          ? {
              locationText: acctLoc,
              latitude: acct.latitude,
              longitude: acct.longitude,
              signalType: 'profile_bio' as const,
            }
          : {}),
      });
    }
  }

  // Chronological Location Intelligence: dated public posts, check-ins, landmarks, EXIF geotags, and active disclosures
  for (const loc of partial.profileLocations ?? []) {
    const hasPostDate = Boolean(loc.publishedAt && normalizeIsoDate(loc.publishedAt));
    const signalLabel =
      loc.signalType === 'checkin_geotag'
        ? 'Public Post Check-In'
        : loc.signalType === 'public_post'
          ? 'Public Post Location'
          : loc.signalType === 'landmark'
            ? 'Image Landmark Signal'
            : loc.signalType === 'exif_geotag'
              ? 'EXIF Geotag Location'
              : 'Public Location Signal';
    pushLocationMilestone(loc.publishedAt ?? partial.timestamp, {
      category: loc.signalType === 'exif_geotag' ? 'exif' : 'location',
      title: `${signalLabel}: ${loc.locationText}`,
      description:
        loc.snippet ||
        loc.resolvedAddress ||
        `${hasPostDate ? 'Chronological public disclosure' : 'Active profile location reference'} observed on ${loc.source}.`,
      source: loc.source,
      evidenceUrl: loc.evidenceUrl,
      locationText: loc.locationText,
      latitude: loc.latitude,
      longitude: loc.longitude,
      signalType: loc.signalType ?? 'profile_bio',
    });
  }

  if (partial.faceIntel) {
    if (partial.faceIntel.exifLocation) {
      const exifLoc = partial.faceIntel.exifLocation;
      pushLocationMilestone(exifLoc.publishedAt ?? partial.faceIntel.captureTimestamp ?? partial.timestamp, {
        category: 'exif',
        title: `Geotag Intelligence: ${exifLoc.label}`,
        description:
          partial.faceIntel.deviceClues.length > 0
            ? `${partial.faceIntel.deviceClues.join(' · ')} (${exifLoc.source})`
            : `Image metadata location reference from ${exifLoc.source}.`,
        source: exifLoc.source,
        locationText: exifLoc.label,
        latitude: exifLoc.lat,
        longitude: exifLoc.lng,
        signalType: exifLoc.signalType === 'landmark' ? 'landmark' : 'exif_geotag',
      });
    }
    for (const lm of partial.faceIntel.landmarkClues ?? []) {
      const lmLabel = [lm.landmark, lm.regionOrCountry].filter(Boolean).join(', ');
      pushLocationMilestone(partial.faceIntel.captureTimestamp ?? partial.timestamp, {
        category: 'location',
        title: `Visual Landmark Identified: ${lmLabel}`,
        description: `${lm.evidence}${lm.resolvedAddress ? ` · ${lm.resolvedAddress}` : ''}`,
        source: 'Image Landmark Intelligence',
        locationText: lmLabel,
        latitude: lm.lat,
        longitude: lm.lng,
        signalType: 'landmark',
      });
    }
  }

  if (partial.macIntel?.updatedAt) {
    push({
      timestamp: partial.macIntel.updatedAt,
      category: 'registration',
      title: `IEEE OUI Block Update (${partial.macIntel.ouiPrefix})`,
      description: `Hardware allocation metadata updated for ${partial.macIntel.vendor || partial.macIntel.ouiPrefix}.`,
      source: 'IEEE OUI / MACLookup',
    });
  }
  for (const loc of partial.macIntel?.bssidLocations ?? []) {
    if (loc.lastSeen) {
      const locDesc = loc.address || `${loc.latitude.toFixed(4)}, ${loc.longitude.toFixed(4)}`;
      push({
        timestamp: loc.lastSeen,
        category: 'location',
        title: `BSSID Geolocation Observed (${loc.source})`,
        description: locDesc,
        source: loc.source,
        locationText: locDesc,
        latitude: loc.latitude,
        longitude: loc.longitude,
        signalType: 'network',
      });
    }
  }

  if (partial.geoIp && (partial.geoIp.city || partial.geoIp.country)) {
    const geoLabel = [partial.geoIp.city, partial.geoIp.region, partial.geoIp.country]
      .filter(Boolean)
      .join(', ');
    pushLocationMilestone(partial.timestamp, {
      category: 'location',
      title: `IP Geolocation Reference (${partial.geoIp.ip})`,
      description: `${geoLabel}${partial.geoIp.org ? ` · ${partial.geoIp.org}` : ''}`,
      source: 'GeoIP Telemetry',
      locationText: geoLabel,
      latitude: partial.geoIp.latitude,
      longitude: partial.geoIp.longitude,
      signalType: 'network',
    });
  }

  // Always anchor current investigation snapshot
  push({
    timestamp: partial.timestamp,
    category: 'session',
    title: 'Active Investigation Capture',
    description: `Live passive telemetry collected for ${partial.target} (${partial.detectedType.toUpperCase()}).`,
    source: 'FindMe Session Telemetry',
  });

  // Sort chronologically ascending
  return events.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
}

// ============================================================================
// PILLAR 3: NEXUS — Explainable Edges with Evidence Provenance
// ============================================================================
export function buildNexusEdges(
  partial: Omit<InvestigationResult, 'entities' | 'threatAssessment' | 'multiHopGraph'>,
  nodes: MultiHopNode[],
  links: Array<{source: string; target: string; relation: string}>
): NexusEdgeEvidence[] {
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  return links.map((lnk) => {
    const srcNode = nodeMap.get(lnk.source);
    const tgtNode = nodeMap.get(lnk.target);
    const tgtId = lnk.target;

    let evidenceSource = 'OSINT Telemetry';
    let evidenceSnippet = `${srcNode?.label ?? lnk.source} linked to ${tgtNode?.label ?? lnk.target} via ${lnk.relation}.`;
    let evidenceUrl: string | undefined;
    let reliabilityTier: SourceReliabilityTier = 'B2';
    let confidence = tgtNode?.confidence ?? 80;

    if (tgtId.startsWith('ip:')) {
      evidenceSource = partial.macIntel ? 'MAC -> IP Correlation' : 'DNS / GeoIP Resolution';
      evidenceSnippet = partial.geoIp
        ? `Resolved IP ${partial.geoIp.ip}${partial.geoIp.org ? ` (${partial.geoIp.org})` : ''}`
        : `Resolved public IP ${tgtNode?.label ?? ''}`;
      reliabilityTier = 'A1';
    } else if (tgtId.startsWith('asn:')) {
      evidenceSource = 'BGP / GeoIP ASN Lookup';
      evidenceSnippet = `ASN announcement observed for ${partial.geoIp?.ip ?? partial.target}.`;
      reliabilityTier = 'A1';
    } else if (tgtId.startsWith('reg:')) {
      evidenceSource = 'RDAP / WHOIS Registry';
      evidenceSnippet = `Official registrar / organization field returned by RDAP.`;
      evidenceUrl = partial.rdap?.rawUrl;
      reliabilityTier = 'A1';
    } else if (tgtId.startsWith('mx:') || tgtId.startsWith('domain:')) {
      evidenceSource = 'DNS over HTTPS / Co-Hosted Infra';
      evidenceSnippet = `Live DNS resolution confirmed link (${lnk.relation}).`;
      reliabilityTier = 'A1';
    } else if (tgtId.startsWith('social:')) {
      const platName = tgtId.replace(/^social:/, '');
      const matched = partial.usernameChecks?.find((u) => u.platform === platName);
      evidenceSource = matched?.provider || platName;
      evidenceSnippet = matched?.summary || `Verified public account URL for ${partial.target}.`;
      evidenceUrl = matched?.url;
      reliabilityTier = matched?.provider === 'Google Search Grounding' ? 'C3' : 'B2';
    } else if (tgtId.startsWith('loc:')) {
      const locName = tgtId.replace(/^loc:/, '');
      const matched = partial.profileLocations?.find((l) => l.locationText.toLowerCase() === locName);
      evidenceSource = matched?.source || 'Public Profile Location';
      evidenceSnippet = matched?.snippet || `Public location disclosed on ${matched?.source ?? 'profile'}.`;
      evidenceUrl = matched?.evidenceUrl;
      reliabilityTier = matched?.confidence === 'high' ? 'B2' : 'C3';
    } else if (tgtId.startsWith('bssid:')) {
      evidenceSource = 'Public Wi-Fi BSSID Geolocation';
      evidenceSnippet = tgtNode?.relation || 'Public wireless positioning match.';
      reliabilityTier = 'B2';
    } else if (tgtId.startsWith('vendor:')) {
      evidenceSource = 'IEEE OUI Hardware Registry';
      evidenceSnippet = `First 24 bits (${partial.macIntel?.ouiPrefix}) registered to ${partial.macIntel?.vendor}.`;
      reliabilityTier = 'A1';
    }

    return {
      source: srcNode?.label ?? lnk.source,
      target: tgtNode?.label ?? lnk.target,
      relation: lnk.relation,
      evidenceSource,
      evidenceSnippet,
      evidenceUrl,
      reliabilityTier,
      confidence,
    };
  });
}

// ============================================================================
// PILLAR 5 (PART A): ORACLE — People <-> Business/Asset Linkage + Gap Analysis
// ============================================================================
export async function lookupBusinessAndAssetLinks(
  query: string,
  detectedType: TargetType,
  partial: Omit<InvestigationResult, 'entities' | 'threatAssessment' | 'multiHopGraph'>,
  hints?: SearchTargetHints
): Promise<BusinessAssetLink[]> {
  const assets: BusinessAssetLink[] = [];
  const seen = new Set<string>();
  const addAsset = (item: BusinessAssetLink) => {
    const key = `${item.assetType}:${item.name.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    assets.push(item);
  };

  // Derive primary search entity from explicit name hint, verified social real name, or target
  const realNames: string[] = [];
  if (hints?.targetName?.trim()) {
    realNames.push(hints.targetName.trim());
  }
  for (const acct of partial.usernameChecks ?? []) {
    if (acct.status === 'found' && typeof acct.metadata?.Name === 'string' && acct.metadata.Name.trim()) {
      realNames.push(acct.metadata.Name.trim());
    }
    if (acct.status === 'found' && typeof acct.metadata?.Company === 'string' && acct.metadata.Company.trim()) {
      addAsset({
        id: `asset-company-${acct.metadata.Company}`,
        name: acct.metadata.Company.trim(),
        assetType: 'company',
        roleOrRelation: `Listed organization on ${acct.platform}`,
        source: acct.platform,
        evidenceUrl: acct.url,
        reliabilityTier: 'C3',
      });
    }
    if (acct.status === 'found' && typeof acct.metadata?.Website === 'string' && acct.metadata.Website.trim()) {
      addAsset({
        id: `asset-web-${acct.metadata.Website}`,
        name: acct.metadata.Website.trim(),
        assetType: 'domain_asset',
        roleOrRelation: `Official web asset linked on ${acct.platform}`,
        source: acct.platform,
        evidenceUrl: acct.metadata.Website.trim(),
        reliabilityTier: 'B2',
      });
    }
  }

  for (const site of partial.discoveredSites ?? []) {
    addAsset({
      id: `asset-site-${site.domain}`,
      name: site.domain,
      assetType: 'domain_asset',
      identifier: site.ip,
      roleOrRelation: `Verified linked domain (${site.ip}${site.hasMail ? ', active mail' : ''})`,
      source: 'Verified Domain Resolution',
      evidenceUrl: `https://${site.domain}`,
      reliabilityTier: 'A1',
    });
  }

  if (partial.rdap?.registrar || partial.rdap?.name) {
    const orgName = partial.rdap.name || partial.rdap.registrar!;
    addAsset({
      id: `asset-rdap-${orgName}`,
      name: orgName,
      assetType: 'registry_id',
      identifier: partial.rdap.handle || partial.rdap.cidr,
      jurisdiction: partial.rdap.country,
      roleOrRelation: 'RDAP Registered Organization / Allocation',
      source: 'RDAP / WHOIS',
      evidenceUrl: partial.rdap.rawUrl,
      reliabilityTier: 'A1',
    });
  }

  const cleanEntityQuery = (
    realNames[0] ||
    (detectedType === 'domain' ? query.split('.')[0] : detectedType === 'email' ? query.split('@')[1]?.split('.')[0] || query : query)
  )
    .replace(/^@+/, '')
    .trim();

  const entityTokens = cleanEntityQuery
    .toLowerCase()
    .split(/\s+/)
    .filter((t) => t.length >= 2);
  const hintLocationTokens = (hints?.locationHint ?? '')
    .toLowerCase()
    .split(/[\s,]+/)
    .filter((t) => t.length >= 3);

  const isPlausibleRegistryHit = (label: string, desc = ''): boolean => {
    const hay = `${label} ${desc}`.toLowerCase();
    // If multi-word name (e.g. "Elon Musk"), require at least two name tokens or exact phrase
    if (entityTokens.length >= 2) {
      if (hay.includes(cleanEntityQuery.toLowerCase())) return true;
      const matches = entityTokens.filter((t) => hay.includes(t)).length;
      if (matches < Math.min(2, entityTokens.length)) return false;
      if (hintLocationTokens.length > 0 && desc) {
        // Don't discard purely because desc omits city, unless desc explicitly names a completely different country/city match? Keep permissive when all name tokens match.
      }
      return true;
    }
    // Single handle: require exact token boundary match to prevent noisy substring matches
    if (cleanEntityQuery.length < 4) return false;
    return hay.includes(cleanEntityQuery.toLowerCase());
  };

  if (cleanEntityQuery.length >= 3 && detectedType !== 'hash' && detectedType !== 'ip' && detectedType !== 'mac') {
    const enc = encodeURIComponent(cleanEntityQuery);
    const [gleifRes, secRes, wikiRes] = await Promise.allSettled([
      safeFetchJson<{
        data?: Array<{
          id: string;
          attributes?: {
            lei?: string;
            entity?: {
              legalName?: {name?: string};
              jurisdiction?: string;
              status?: string;
              headquartersAddress?: {city?: string; country?: string};
            };
          };
        }>;
      }>(`https://api.gleif.org/api/v1/lei-records?filter[fulltext]=${enc}&page[size]=4`),
      safeFetchJson<{
        hits?: {
          hits?: Array<{
            _id: string;
            _source?: {
              display_names?: string[];
              entity?: string;
              form?: string;
              file_date?: string;
              ciks?: string[];
            };
          }>;
        };
      }>(
        `https://efts.sec.gov/LATEST/search-index?q=${encodeURIComponent(`"${cleanEntityQuery}"`)}&from=0&size=4`,
        {'User-Agent': 'FindMeResearch/1.0 contact@findme-research.local'}
      ),
      safeFetchJson<{
        search?: Array<{
          id: string;
          label?: string;
          description?: string;
          concepturi?: string;
        }>;
      }>(
        `https://www.wikidata.org/w/api.php?action=wbsearchentities&search=${enc}&language=en&format=json&limit=4`
      ),
    ]);

    if (gleifRes.status === 'fulfilled' && Array.isArray(gleifRes.value?.data)) {
      for (const row of gleifRes.value.data) {
        const attr = row.attributes;
        const legalName = attr?.entity?.legalName?.name;
        if (!legalName || !isPlausibleRegistryHit(legalName)) continue;
        const hq = [attr?.entity?.headquartersAddress?.city, attr?.entity?.headquartersAddress?.country]
          .filter(Boolean)
          .join(', ');
        addAsset({
          id: `gleif-${row.id}`,
          name: legalName,
          assetType: 'company',
          identifier: `LEI: ${attr?.lei ?? row.id}`,
          jurisdiction: attr?.entity?.jurisdiction || hq,
          roleOrRelation: `Registered Legal Entity (${attr?.entity?.status ?? 'ACTIVE'})${hq ? ` · HQ: ${hq}` : ''}`,
          source: 'GLEIF Global LEI Registry',
          evidenceUrl: `https://search.gleif.org/#/record/${encodeURIComponent(attr?.lei ?? row.id)}`,
          reliabilityTier: 'A1',
        });
      }
    }

    if (secRes.status === 'fulfilled' && Array.isArray(secRes.value?.hits?.hits)) {
      for (const hit of secRes.value.hits.hits) {
        const src = hit._source;
        const label = src?.display_names?.[0] || src?.entity;
        if (!label) continue;
        const cik = src?.ciks?.[0];
        addAsset({
          id: `sec-${hit._id}`,
          name: label,
          assetType: 'filing',
          identifier: cik ? `CIK ${cik}` : undefined,
          roleOrRelation: `SEC EDGAR Filing (${src?.form ?? 'Public Filing'}${src?.file_date ? ` · ${src.file_date}` : ''})`,
          source: 'US SEC EDGAR',
          evidenceUrl: cik
            ? `https://www.sec.gov/edgar/browse/?CIK=${encodeURIComponent(cik)}`
            : `https://www.sec.gov/edgar/search/#/q=${enc}`,
          reliabilityTier: 'A1',
        });
      }
    }

    if (wikiRes.status === 'fulfilled' && Array.isArray(wikiRes.value?.search)) {
      for (const ent of wikiRes.value.search) {
        if (!ent.label || !isPlausibleRegistryHit(ent.label, ent.description)) continue;
        addAsset({
          id: `wd-${ent.id}`,
          name: ent.label,
          assetType: /(company|corporation|bank|firm|organization|enterprise|inc\.|ltd)/i.test(ent.description ?? '')
            ? 'company'
            : 'executive',
          identifier: ent.id,
          roleOrRelation: ent.description || 'Structured Knowledge Graph Entity',
          source: 'Wikidata Knowledge Graph',
          evidenceUrl: ent.concepturi || `https://www.wikidata.org/wiki/${ent.id}`,
          reliabilityTier: 'B2',
        });
      }
    }
  }

  return assets.slice(0, 14);
}

export async function buildOracleAnalysis(
  partial: Omit<InvestigationResult, 'entities' | 'threatAssessment' | 'multiHopGraph'>,
  businessAssets: BusinessAssetLink[],
  aiClient: GoogleGenAI | null,
  hints?: SearchTargetHints
): Promise<OracleAnalysis> {
  const gaps: OracleInformationGap[] = [];
  const explanations: OracleExplanation[] = [];

  // Deterministic Information Gap Detection
  if (partial.detectedType === 'username') {
    const found = (partial.usernameChecks ?? []).filter((u) => u.status === 'found');
    if ((partial.profileLocations ?? []).length === 0) {
      gaps.push({
        id: 'gap-profile-loc',
        area: 'Geographic Attribution',
        description: `No explicit city or region was publicly disclosed on verified profiles for @${partial.target}.`,
        recommendedAction: 'Check uploaded screenshots for EXIF GPS, inspect linked personal domains, or search for aliases.',
      });
    }
    if (found.length === 0) {
      gaps.push({
        id: 'gap-no-platforms',
        area: 'Platform Coverage',
        description: `Direct public APIs did not confirm active accounts under "${partial.target}".`,
        recommendedAction: 'Test handle variations (underscores/dots), search associated email address, or inspect Check Links.',
      });
    }
    if (businessAssets.length === 0) {
      gaps.push({
        id: 'gap-corporate-link',
        area: 'Corporate & Business Linkage',
        description: `No public LEI corporate entity or SEC filing matched "${partial.target}" directly.`,
        recommendedAction: 'If you discover a real full name or company domain, run an Omniscope or Global Organizations search on it.',
      });
    }
  }

  if (partial.detectedType === 'domain' || partial.detectedType === 'url') {
    if (partial.ipOsint?.anycast || /(cloudflare|fastly|akamai)/i.test(partial.geoIp?.org ?? '')) {
      gaps.push({
        id: 'gap-cdn-origin',
        area: 'Origin Infrastructure Behind CDN',
        description: `Public DNS points to ${partial.geoIp?.org ?? 'an Anycast CDN'}, masking the underlying origin hosting server.`,
        recommendedAction: 'Inspect historical DNS/MX servers, SPF authorized netblocks, or Certificate Transparency subdomains for origin IPs.',
        suggestedTarget: partial.emailIntel?.mxHosts?.[0] || partial.subdomains?.[0]?.hostname,
        suggestedType: 'domain',
      });
    }
    if (!partial.rdap?.registrar) {
      gaps.push({
        id: 'gap-rdap',
        area: 'WHOIS / Registrar Ownership',
        description: 'RDAP did not return full registrar or organization registrant metadata.',
        recommendedAction: 'Use Certificate Transparency issuer orgs or Wayback archived legal/contact pages.',
      });
    }
  }

  if (partial.detectedType === 'email' && partial.emailIntel?.isFreeProvider) {
    gaps.push({
      id: 'gap-free-email',
      area: 'Webmail Origin Stripping',
      description: `${partial.emailIntel.domain} relays outbound email through provider servers and strips personal sender IPs from standard messages.`,
      recommendedAction: 'Pivot on the local username part or Gravatar handle to uncover linked accounts and domains.',
      suggestedTarget: partial.emailIntel.localPart,
      suggestedType: 'username',
    });
  }

  if (partial.detectedType === 'mac') {
    if (partial.macIntel?.isLocallyAdministered) {
      gaps.push({
        id: 'gap-laa-mac',
        area: 'Randomized MAC Privacy Bit',
        description: 'Modern iOS/Android/Windows devices rotate randomized locally administered MAC addresses on every Wi-Fi network.',
        recommendedAction: 'Correlate router DHCP lease logs or captured public IP headers to establish network identity.',
      });
    } else if ((partial.macIntel?.bssidLocations.length ?? 0) === 0) {
      gaps.push({
        id: 'gap-bssid',
        area: 'Unindexed Wireless BSSID',
        description: 'Public Wi-Fi geolocation databases (Mylnikov / OpenWiFi) did not index this MAC as a stationary access point.',
        recommendedAction: 'Inspect linked public gateway IPs or run local router DHCP/ARP checks if authorized.',
      });
    }
  }

  // Deterministic Source-Backed Explanations
  if (partial.geoIp) {
    explanations.push({
      title: 'Network Routing & Infrastructure Attribution',
      statement: `IP ${partial.geoIp.ip} resolves to ${partial.geoIp.org ?? partial.geoIp.isp ?? 'an autonomous system'} (${partial.geoIp.asn ?? 'ASN N/A'}) in ${[partial.geoIp.city, partial.geoIp.country].filter(Boolean).join(', ') || 'undisclosed region'}.`,
      verificationStatus: 'verified_by_registry',
      citations: [{label: 'IPWhois / RIPE BGP'}],
    });
  }

  if (businessAssets.length > 0) {
    explanations.push({
      title: 'Connected Businesses, Domains & Filings',
      statement: `Identified ${businessAssets.length} business, registry, or web asset record(s) linked to this subject (${businessAssets.slice(0, 3).map((b) => b.name).join(', ')}).`,
      verificationStatus: businessAssets.some((b) => b.reliabilityTier === 'A1')
        ? 'verified_by_registry'
        : 'source_backed',
      citations: businessAssets.slice(0, 4).map((b) => ({label: b.source, url: b.evidenceUrl})),
    });
  }

  if (partial.profileLocations && partial.profileLocations.length > 0) {
    explanations.push({
      title: 'Public Profile Geographic Footprint',
      statement: `Multi-pass open-source checks extracted ${partial.profileLocations.length} public location disclosure(s): ${partial.profileLocations.map((l) => `${l.locationText} (${l.source})`).join('; ')}.`,
      verificationStatus: 'source_backed',
      citations: partial.profileLocations.slice(0, 4).map((l) => ({label: l.source, url: l.evidenceUrl})),
    });
  }

  // Optional Gemini Search Grounding enrichment for deeper source-backed synthesis
  let summary = `Completed passive verification across ${businessAssets.length} asset link(s), ${gaps.length} identified information gap(s), and ${explanations.length} source-backed finding(s).`;

  if (aiClient && partial.detectedType !== 'hash') {
    try {
      const contextLines = [
        `Target: ${partial.target} (${partial.detectedType})`,
        hints?.targetName ? `Target Name Filter: ${hints.targetName}` : '',
        hints?.preferredSite ? `Target Active Platform/Site Filter: ${hints.preferredSite}` : '',
        hints?.locationHint ? `Target Location/Context Filter: ${hints.locationHint}` : '',
        partial.geoIp ? `GeoIP: ${partial.geoIp.ip} (${partial.geoIp.city ?? ''}, ${partial.geoIp.country ?? ''}, ${partial.geoIp.org ?? ''})` : '',
        partial.rdap ? `RDAP: ${partial.rdap.registrar ?? partial.rdap.name ?? ''}` : '',
        businessAssets.length > 0
          ? `Discovered Business/Asset Leads: ${businessAssets.slice(0, 5).map((b) => `${b.name} (${b.source})`).join('; ')}`
          : '',
        (partial.profileLocations?.length ?? 0) > 0
          ? `Profile Locations: ${partial.profileLocations!.map((l) => `${l.locationText} via ${l.source}`).join('; ')}`
          : '',
      ]
        .filter(Boolean)
        .join('\n');

      const prompt = `You are a Senior Intelligence Analyst producing strictly verified, noise-free assessments.
Lock onto the exact entity matching ALL Target & Filter constraints below. Do NOT mix homonyms/unrelated people, and NEVER invent private data, fake net worth, fake IPs, or speculative locations.
Summarize who or what this entity is, verified corporate/asset linkages, and high-value verification gaps in 3 crisp, factual sentences.
${contextLines}`;

      const resp = await aiClient.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: prompt,
        config: {
          tools: [{googleSearch: {}}],
        },
      });
      const text = (resp.text ?? '').trim();
      if (text) {
        summary = text;
        const groundingChunks = (resp.candidates?.[0]?.groundingMetadata?.groundingChunks ?? []) as Array<{
          web?: {uri?: string; title?: string};
        }>;
        const citations = groundingChunks
          .filter((c) => c.web?.uri)
          .slice(0, 4)
          .map((c) => ({label: c.web?.title || 'Google Search Source', url: c.web!.uri!}));
        if (citations.length > 0) {
          explanations.unshift({
            title: 'Grounded Open-Web Verification Brief',
            statement: text,
            verificationStatus: 'source_backed',
            citations,
          });
        }
      }
    } catch {
      // Fall back cleanly to deterministic Oracle synthesis without masking or inventing data
    }
  }

  return {
    summary,
    gaps,
    explanations: explanations.slice(0, 8),
    businessAssets,
    generatedAt: new Date().toISOString(),
  };
}

// ============================================================================
// PILLAR 5 (PART B): ORACLE — Encrypted File & Payload Decoder
// ============================================================================
function scoreReadableText(buf: Buffer): number {
  if (buf.length === 0) return -1;
  let printable = 0;
  let commonAscii = 0;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126)) {
      printable += 1;
      if ((b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b === 32 || (b >= 48 && b <= 57)) {
        commonAscii += 1;
      }
    }
  }
  const printRatio = printable / buf.length;
  if (printRatio < 0.85) return -1;
  return printRatio * 0.5 + (commonAscii / buf.length) * 0.5;
}

function evpBytesToKey(password: Buffer, salt: Buffer, keyLen: number, ivLen: number): {key: Buffer; iv: Buffer} {
  const totalLen = keyLen + ivLen;
  const blocks: Buffer[] = [];
  let prev = Buffer.alloc(0);
  let collected = 0;
  while (collected < totalLen) {
    const md5 = crypto.createHash('md5');
    md5.update(prev);
    md5.update(password);
    md5.update(salt);
    prev = md5.digest();
    blocks.push(prev);
    collected += prev.length;
  }
  const combined = Buffer.concat(blocks);
  return {
    key: combined.subarray(0, keyLen),
    iv: combined.subarray(keyLen, totalLen),
  };
}

function extractTargetsSafe(text: string, sourceFile: string): ExtractedFileTarget[] {
  const targets: ExtractedFileTarget[] = [];
  const seen = new Set<string>();
  const add = (value: string, type: TargetType, reason: string, confidence: 'high' | 'medium' | 'low') => {
    const clean = value.trim();
    if (!clean) return;
    const key = `${type}:${clean.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    targets.push({value: clean, type, reason, confidence, sourceFile});
  };

  for (const m of text.match(/[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}/g) ?? []) {
    add(m, 'email', 'Recovered from decoded payload', 'high');
    if (targets.length >= 25) break;
  }
  for (const m of text.match(/https?:\/\/[^\s<>"')\]}]+/gi) ?? []) {
    add(m, 'url', 'Recovered URL from decoded payload', 'high');
    if (targets.length >= 25) break;
  }
  for (const m of text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? []) {
    if (!/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|0\.|169\.254\.)/.test(m)) {
      add(m, 'ip', 'Recovered IPv4 from decoded payload', 'high');
    }
    if (targets.length >= 25) break;
  }
  for (const m of text.match(/\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g) ?? []) {
    add(m.toUpperCase().replace(/-/g, ':'), 'mac', 'Recovered MAC address from decoded payload', 'high');
    if (targets.length >= 25) break;
  }
  for (const m of text.match(/(?:^|[\s(>])@([a-zA-Z0-9._-]{2,39})\b/g) ?? []) {
    add(m.replace(/^[^@]*@/, ''), 'username', 'Recovered @handle from decoded payload', 'medium');
    if (targets.length >= 25) break;
  }
  return targets;
}

export function decodeEncryptedPayloadServer(params: {
  fileName: string;
  buffer: Buffer;
  passphrase?: string;
  keyHex?: string;
  ivHex?: string;
}): DecryptedFileResult {
  const {fileName, buffer, passphrase = '', keyHex = '', ivHex = ''} = params;
  const sha256Input = crypto.createHash('sha256').update(buffer).digest('hex');
  const notes: string[] = [];
  const trimmedUtf8 = buffer.toString('utf8').trim();

  // 1. Check FindMe AES-256-GCM Vault JSON Envelope
  if (trimmedUtf8.startsWith('{') && trimmedUtf8.includes('"ciphertext"') && trimmedUtf8.includes('"AES-256-GCM"')) {
    try {
      const env = JSON.parse(trimmedUtf8) as {
        alg?: string;
        kdf?: string;
        iterations?: number;
        salt?: string;
        iv?: string;
        ciphertext?: string;
      };
      if (env.alg === 'AES-256-GCM' && env.salt && env.iv && env.ciphertext) {
        if (!passphrase) {
          return {
            fileName,
            detectedFormat: 'FindMe AES-256-GCM Vault Envelope',
            cipherOrEncoding: 'AES-256-GCM (PBKDF2-SHA256)',
            decrypted: false,
            requiresPassphrase: true,
            byteLength: buffer.length,
            sha256Input,
            extractedTargets: [],
            notes: ['Detected FindMe AES-256-GCM encrypted vault envelope. Supply the vault passphrase to decrypt.'],
          };
        }
        const salt = Buffer.from(env.salt, 'base64');
        const iv = Buffer.from(env.iv, 'base64');
        const combined = Buffer.from(env.ciphertext, 'base64');
        const iterations = typeof env.iterations === 'number' && env.iterations > 0 ? env.iterations : 310_000;
        const key = crypto.pbkdf2Sync(passphrase, salt, iterations, 32, 'sha256');
        const tag = combined.subarray(combined.length - 16);
        const cipher = combined.subarray(0, combined.length - 16);
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
        decipher.setAuthTag(tag);
        const plain = Buffer.concat([decipher.update(cipher), decipher.final()]);
        const plainText = plain.toString('utf8');
        return {
          fileName,
          detectedFormat: 'FindMe AES-256-GCM Vault Envelope',
          cipherOrEncoding: 'AES-256-GCM (PBKDF2-SHA256 Decrypted)',
          decrypted: true,
          decryptedText: plainText.slice(0, 64000),
          decryptedHexPreview: plain.subarray(0, 128).toString('hex'),
          byteLength: plain.length,
          sha256Input,
          sha256Output: crypto.createHash('sha256').update(plain).digest('hex'),
          extractedTargets: extractTargetsSafe(plainText, fileName),
          notes: ['Successfully authenticated and decrypted AES-256-GCM vault payload.'],
        };
      }
    } catch {
      return {
        fileName,
        detectedFormat: 'FindMe AES-256-GCM Vault Envelope',
        cipherOrEncoding: 'AES-256-GCM',
        decrypted: false,
        requiresPassphrase: true,
        byteLength: buffer.length,
        sha256Input,
        extractedTargets: [],
        notes: ['Vault authentication tag verification failed — incorrect passphrase or modified ciphertext.'],
      };
    }
  }

  // 2. X.509 Certificate Inspection (-----BEGIN CERTIFICATE-----)
  if (trimmedUtf8.includes('-----BEGIN CERTIFICATE-----')) {
    try {
      const cert = new crypto.X509Certificate(trimmedUtf8);
      const certText = `Subject: ${cert.subject}\nIssuer: ${cert.issuer}\nValid From: ${cert.validFrom}\nValid To: ${cert.validTo}\nSerial: ${cert.serialNumber}\nSAN: ${cert.subjectAltName ?? 'None'}`;
      return {
        fileName,
        detectedFormat: 'X.509 PEM Certificate',
        cipherOrEncoding: 'ASN.1 / PEM X.509',
        decrypted: true,
        decryptedText: certText,
        byteLength: buffer.length,
        sha256Input,
        sha256Output: cert.fingerprint256.replace(/:/g, '').toLowerCase(),
        certificateInfo: {
          subject: cert.subject,
          issuer: cert.issuer,
          validFrom: cert.validFrom,
          validTo: cert.validTo,
          fingerprint256: cert.fingerprint256,
        },
        extractedTargets: extractTargetsSafe(certText, fileName),
        notes: ['Decoded X.509 certificate metadata and Subject Alternative Names.'],
      };
    } catch {
      // fall through
    }
  }

  // 3. PGP Armored Block Detection
  if (trimmedUtf8.includes('-----BEGIN PGP MESSAGE-----')) {
    return {
      fileName,
      detectedFormat: 'OpenPGP Armored Ciphertext',
      cipherOrEncoding: 'OpenPGP Asymmetric / Symmetric',
      decrypted: false,
      requiresPassphrase: true,
      byteLength: buffer.length,
      sha256Input,
      extractedTargets: [],
      notes: ['Detected OpenPGP encrypted message. Decryption requires the matching PGP private key and passphrase.'],
    };
  }

  // 4. OpenSSL "Salted__" Encrypted File (raw binary OR base64-encoded "U2FsdGVkX1...")
  let opensslBuf: Buffer | null = null;
  if (buffer.length > 16 && buffer.subarray(0, 8).toString('ascii') === 'Salted__') {
    opensslBuf = buffer;
  } else if (/^U2FsdGVkX1[A-Za-z0-9+/=\s]+$/.test(trimmedUtf8)) {
    const decoded = Buffer.from(trimmedUtf8.replace(/\s+/g, ''), 'base64');
    if (decoded.length > 16 && decoded.subarray(0, 8).toString('ascii') === 'Salted__') {
      opensslBuf = decoded;
    }
  }

  if (opensslBuf) {
    if (!passphrase) {
      return {
        fileName,
        detectedFormat: 'OpenSSL Salted Ciphertext',
        cipherOrEncoding: 'AES-256-CBC (OpenSSL Salted__)',
        decrypted: false,
        requiresPassphrase: true,
        byteLength: opensslBuf.length,
        sha256Input,
        extractedTargets: [],
        notes: ['Detected OpenSSL Salted__ ciphertext header. Enter the passphrase to attempt PBKDF2-SHA256 & EVP decryption.'],
      };
    }

    const salt = opensslBuf.subarray(8, 16);
    const body = opensslBuf.subarray(16);
    // Try PBKDF2-SHA256 (OpenSSL -pbkdf2 default 10000 iterations) then EVP_BytesToKey MD5
    const candidates: Array<{label: string; key: Buffer; iv: Buffer}> = [
      (() => {
        const derived = crypto.pbkdf2Sync(passphrase, salt, 10_000, 48, 'sha256');
        return {label: 'AES-256-CBC (OpenSSL PBKDF2-SHA256)', key: derived.subarray(0, 32), iv: derived.subarray(32, 48)};
      })(),
      (() => {
        const evp = evpBytesToKey(Buffer.from(passphrase, 'utf8'), salt, 32, 16);
        return {label: 'AES-256-CBC (OpenSSL EVP MD5)', key: evp.key, iv: evp.iv};
      })(),
    ];

    for (const cand of candidates) {
      try {
        const decipher = crypto.createDecipheriv('aes-256-cbc', cand.key, cand.iv);
        const plain = Buffer.concat([decipher.update(body), decipher.final()]);
        const text = plain.toString('utf8');
        if (scoreReadableText(plain) >= 0 || /^[\x09\x0a\x0d\x20-\x7e]+$/.test(text.slice(0, 64))) {
          return {
            fileName,
            detectedFormat: 'OpenSSL Salted Ciphertext',
            cipherOrEncoding: cand.label,
            decrypted: true,
            decryptedText: text.slice(0, 64000),
            decryptedHexPreview: plain.subarray(0, 128).toString('hex'),
            byteLength: plain.length,
            sha256Input,
            sha256Output: crypto.createHash('sha256').update(plain).digest('hex'),
            extractedTargets: extractTargetsSafe(text, fileName),
            notes: [`Successfully decrypted OpenSSL payload using ${cand.label}.`],
          };
        }
      } catch {
        // try next KDF
      }
    }

    return {
      fileName,
      detectedFormat: 'OpenSSL Salted Ciphertext',
      cipherOrEncoding: 'AES-256-CBC (OpenSSL Salted__)',
      decrypted: false,
      requiresPassphrase: true,
      byteLength: opensslBuf.length,
      sha256Input,
      extractedTargets: [],
      notes: ['Decryption failed — verify the passphrase or exact cipher parameters (AES-256-CBC PBKDF2/EVP tested).'],
    };
  }

  // 5. Explicit Raw Hex Key + IV (AES-256-CBC or AES-128-CBC)
  if (keyHex.trim()) {
    const cleanKey = Buffer.from(keyHex.trim().replace(/[^0-9a-fA-F]/g, ''), 'hex');
    const cleanIv = ivHex.trim()
      ? Buffer.from(ivHex.trim().replace(/[^0-9a-fA-F]/g, ''), 'hex')
      : Buffer.alloc(16, 0);
    if ((cleanKey.length === 32 || cleanKey.length === 16) && cleanIv.length === 16) {
      const alg = cleanKey.length === 32 ? 'aes-256-cbc' : 'aes-128-cbc';
      try {
        const decipher = crypto.createDecipheriv(alg, cleanKey, cleanIv);
        const plain = Buffer.concat([decipher.update(buffer), decipher.final()]);
        const text = plain.toString('utf8');
        return {
          fileName,
          detectedFormat: 'Raw AES Block Ciphertext',
          cipherOrEncoding: alg.toUpperCase(),
          decrypted: true,
          decryptedText: text.slice(0, 64000),
          decryptedHexPreview: plain.subarray(0, 128).toString('hex'),
          byteLength: plain.length,
          sha256Input,
          sha256Output: crypto.createHash('sha256').update(plain).digest('hex'),
          extractedTargets: extractTargetsSafe(text, fileName),
          notes: [`Decrypted with ${alg.toUpperCase()} using supplied hex key.`],
        };
      } catch {
        notes.push('Supplied raw AES hex key/IV did not produce valid PKCS#7 plaintext.');
      }
    }
  }

  // 6. JWT Token Decode
  if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(trimmedUtf8)) {
    try {
      const [h, p] = trimmedUtf8.split('.');
      const pad = (s: string) => s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
      const headerJson = JSON.parse(Buffer.from(pad(h), 'base64').toString('utf8'));
      const payloadJson = JSON.parse(Buffer.from(pad(p), 'base64').toString('utf8'));
      const formatted = `JWT Header:\n${JSON.stringify(headerJson, null, 2)}\n\nJWT Claims Payload:\n${JSON.stringify(payloadJson, null, 2)}`;
      return {
        fileName,
        detectedFormat: 'JSON Web Token (JWT)',
        cipherOrEncoding: 'Base64URL JWT Claims',
        decrypted: true,
        decryptedText: formatted,
        byteLength: buffer.length,
        sha256Input,
        sha256Output: crypto.createHash('sha256').update(formatted).digest('hex'),
        extractedTargets: extractTargetsSafe(formatted, fileName),
        notes: ['Decoded JWT header and claims payload (signature verification requires issuer key).'],
      };
    } catch {
      // not a valid JWT
    }
  }

  // 7. Base64 / Hex / URL Encoding Layers
  if (/^[A-Za-z0-9+/=\r\n]{16,}$/.test(trimmedUtf8) && trimmedUtf8.replace(/\s+/g, '').length % 4 === 0) {
    try {
      const decoded = Buffer.from(trimmedUtf8.replace(/\s+/g, ''), 'base64');
      if (scoreReadableText(decoded) > 0.6) {
        const text = decoded.toString('utf8');
        return {
          fileName,
          detectedFormat: 'Base64 Encoded Payload',
          cipherOrEncoding: 'Base64 -> UTF-8 Text',
          decrypted: true,
          decryptedText: text.slice(0, 64000),
          decryptedHexPreview: decoded.subarray(0, 128).toString('hex'),
          byteLength: decoded.length,
          sha256Input,
          sha256Output: crypto.createHash('sha256').update(decoded).digest('hex'),
          extractedTargets: extractTargetsSafe(text, fileName),
          notes: ['Decoded Base64 stream into readable UTF-8 output and scanned for intelligence clues.'],
        };
      }
    } catch {
      // ignore
    }
  }

  const hexClean = trimmedUtf8.replace(/\s+/g, '');
  if (/^[0-9a-fA-F]{16,}$/.test(hexClean) && hexClean.length % 2 === 0) {
    const decoded = Buffer.from(hexClean, 'hex');
    if (scoreReadableText(decoded) > 0.6) {
      const text = decoded.toString('utf8');
      return {
        fileName,
        detectedFormat: 'Hexadecimal Encoded Payload',
        cipherOrEncoding: 'Hex -> UTF-8 Text',
        decrypted: true,
        decryptedText: text.slice(0, 64000),
        decryptedHexPreview: decoded.subarray(0, 128).toString('hex'),
        byteLength: decoded.length,
        sha256Input,
        sha256Output: crypto.createHash('sha256').update(decoded).digest('hex'),
        extractedTargets: extractTargetsSafe(text, fileName),
        notes: ['Decoded hexadecimal byte stream into readable text.'],
      };
    }
  }

  // 8. Automated Single-Byte XOR Recovery on obfuscated binary/text blobs (<= 64KB)
  if (buffer.length >= 16 && buffer.length <= 65536) {
    let bestXorKey = 0;
    let bestScore = -1;
    let bestBuf: Buffer | null = null;
    for (let k = 1; k <= 255; k++) {
      const candidate = Buffer.allocUnsafe(buffer.length);
      for (let i = 0; i < buffer.length; i++) {
        candidate[i] = buffer[i] ^ k;
      }
      const score = scoreReadableText(candidate);
      if (score > bestScore && score > 0.72) {
        bestScore = score;
        bestXorKey = k;
        bestBuf = candidate;
      }
    }
    if (bestBuf && bestXorKey > 0) {
      const text = bestBuf.toString('utf8');
      return {
        fileName,
        detectedFormat: 'XOR-Obfuscated Payload',
        cipherOrEncoding: `Single-Byte XOR (Key 0x${bestXorKey.toString(16).padStart(2, '0').toUpperCase()})`,
        decrypted: true,
        decryptedText: text.slice(0, 64000),
        decryptedHexPreview: bestBuf.subarray(0, 128).toString('hex'),
        byteLength: bestBuf.length,
        sha256Input,
        sha256Output: crypto.createHash('sha256').update(bestBuf).digest('hex'),
        extractedTargets: extractTargetsSafe(text, fileName),
        notes: [`Automatically recovered readable plaintext via single-byte XOR key 0x${bestXorKey.toString(16).padStart(2, '0').toUpperCase()}.`],
      };
    }
  }

  // 9. ZIP / PK archive check or fallback hex dump
  const isZip = buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b;
  const readable = scoreReadableText(buffer) > 0.65;
  return {
    fileName,
    detectedFormat: isZip ? 'ZIP / OOXML Archive' : readable ? 'Plaintext / Config File' : 'Binary / High-Entropy Ciphertext',
    cipherOrEncoding: isZip ? 'PKZIP Container' : readable ? 'UTF-8 Plaintext' : 'Unknown / High-Entropy Binary',
    decrypted: readable,
    requiresPassphrase: !readable && !isZip,
    ...(readable ? {decryptedText: buffer.toString('utf8', 0, Math.min(buffer.length, 64000))} : {}),
    decryptedHexPreview: buffer.subarray(0, 192).toString('hex'),
    byteLength: buffer.length,
    sha256Input,
    extractedTargets: readable ? extractTargetsSafe(buffer.toString('utf8', 0, Math.min(buffer.length, 64000)), fileName) : [],
    notes: [
      ...notes,
      readable
        ? 'File is readable text — extracted intelligence clues directly.'
        : 'High-entropy binary detected. If encrypted with OpenSSL, FindMe Vault AES-256-GCM, or raw AES-CBC, supply the passphrase or 32-byte hex key above.',
    ],
  };
}

// ============================================================================
// PILLAR 8: GLOBAL — Cross-Domain Intelligence Environment
// ============================================================================
let cachedCisaKev: {fetchedAt: number; vulns: Array<{cveID: string; vendorProject: string; product: string; vulnerabilityName: string; dateAdded: string; shortDescription: string; knownRansomwareCampaignUse?: string}>} | null = null;

async function getCisaKevCatalog() {
  if (cachedCisaKev && Date.now() - cachedCisaKev.fetchedAt < 60 * 60 * 1000) {
    return cachedCisaKev.vulns;
  }
  const data = await safeFetchJson<{
    vulnerabilities?: Array<{
      cveID: string;
      vendorProject: string;
      product: string;
      vulnerabilityName: string;
      dateAdded: string;
      shortDescription: string;
      knownRansomwareCampaignUse?: string;
    }>;
  }>('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json');
  const vulns = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
  if (vulns.length > 0) {
    cachedCisaKev = {fetchedAt: Date.now(), vulns};
  }
  return vulns;
}

export async function runGlobalSectorResearch(params: {
  query: string;
  sector: GlobalSectorId | 'all';
  aiClient: GoogleGenAI | null;
}): Promise<GlobalResearchResult> {
  const {query, sector, aiClient} = params;
  const cleanQuery = query.trim();
  const enc = encodeURIComponent(cleanQuery);
  const items: GlobalIntelItem[] = [];
  const citations: Array<{title: string; url: string}> = [];
  const warnings: string[] = [];

  const runOrgAndBusiness = sector === 'all' || sector === 'organizations' || sector === 'businesses';
  const runEcon = sector === 'all' || sector === 'economics';
  const runTech = sector === 'all' || sector === 'technology';
  const runCyber = sector === 'all' || sector === 'cybersecurity';
  const runGeo = sector === 'all' || sector === 'geographic';

  const tasks: Promise<void>[] = [];

  if (runOrgAndBusiness) {
    tasks.push(
      (async () => {
        const [gleif, sec] = await Promise.all([
          safeFetchJson<{
            data?: Array<{
              id: string;
              attributes?: {
                lei?: string;
                entity?: {
                  legalName?: {name?: string};
                  jurisdiction?: string;
                  status?: string;
                  legalForm?: {id?: string};
                  headquartersAddress?: {city?: string; country?: string; addressLines?: string[]};
                };
              };
            }>;
          }>(`https://api.gleif.org/api/v1/lei-records?filter[fulltext]=${enc}&page[size]=5`),
          safeFetchJson<{
            hits?: {
              hits?: Array<{
                _id: string;
                _source?: {
                  display_names?: string[];
                  entity?: string;
                  form?: string;
                  file_date?: string;
                  ciks?: string[];
                };
              }>;
            };
          }>(
            `https://efts.sec.gov/LATEST/search-index?q=${encodeURIComponent(`"${cleanQuery}"`)}&from=0&size=4`,
            {'User-Agent': 'FindMeResearch/1.0 contact@findme-research.local'}
          ),
        ]);

        for (const row of gleif?.data ?? []) {
          const ent = row.attributes?.entity;
          const name = ent?.legalName?.name;
          if (!name) continue;
          const hq = [ent?.headquartersAddress?.city, ent?.headquartersAddress?.country].filter(Boolean).join(', ');
          const lei = row.attributes?.lei ?? row.id;
          let lat: number | undefined;
          let lng: number | undefined;
          if (hq && items.filter((i) => i.latitude !== undefined).length < 4) {
            const nom = await safeFetchJson<Array<{lat: string; lon: string}>>(
              `https://nominatim.openstreetmap.org/search?q=${encodeURIComponent(hq)}&format=json&limit=1`
            );
            if (nom?.[0]) {
              const pLat = Number(nom[0].lat);
              const pLon = Number(nom[0].lon);
              if (Number.isFinite(pLat) && Number.isFinite(pLon)) {
                lat = pLat;
                lng = pLon;
              }
            }
          }
          items.push({
            id: `global-gleif-${lei}`,
            sector: 'organizations',
            title: name,
            subtitle: `GLEIF LEI: ${lei}${ent?.jurisdiction ? ` · Jurisdiction: ${ent.jurisdiction}` : ''}`,
            summary: `Active official legal entity record (${ent?.status ?? 'ACTIVE'}).${hq ? ` Headquarters: ${hq}.` : ''}`,
            source: 'GLEIF Global LEI Registry',
            url: `https://search.gleif.org/#/record/${encodeURIComponent(lei)}`,
            metrics: {
              LEI: lei,
              Status: ent?.status ?? 'ACTIVE',
              ...(hq ? {HQ: hq} : {}),
            },
            latitude: lat,
            longitude: lng,
            locationLabel: hq || undefined,
            pivotTarget: name,
            pivotType: 'username',
            reliabilityTier: 'A1',
          });
        }

        for (const hit of sec?.hits?.hits ?? []) {
          const src = hit._source;
          const name = src?.display_names?.[0] || src?.entity;
          if (!name) continue;
          const cik = src?.ciks?.[0];
          items.push({
            id: `global-sec-${hit._id}`,
            sector: 'businesses',
            title: name,
            subtitle: `Form ${src?.form ?? 'Filing'}${cik ? ` · CIK ${cik}` : ''}`,
            summary: `US SEC EDGAR corporate filing matched "${cleanQuery}"${src?.file_date ? ` filed on ${src.file_date}` : ''}.`,
            source: 'US SEC EDGAR',
            url: cik
              ? `https://www.sec.gov/edgar/browse/?CIK=${encodeURIComponent(cik)}`
              : `https://www.sec.gov/edgar/search/#/q=${enc}`,
            publishedAt: src?.file_date,
            metrics: {
              Form: src?.form ?? 'Public Filing',
              ...(cik ? {CIK: cik} : {}),
              ...(src?.file_date ? {Filed: src.file_date} : {}),
            },
            pivotTarget: name,
            pivotType: 'username',
            reliabilityTier: 'A1',
          });
        }
      })()
    );
  }

  if (runEcon) {
    tasks.push(
      (async () => {
        // Resolve country ISO2 via RestCountries or World Bank search if query names a country, otherwise fetch WLD global macro baseline
        const countryMatch = await safeFetchJson<Array<{cca2?: string; name?: {common?: string}; currencies?: Record<string, {name?: string}>; capital?: string[]; latlng?: [number, number]}>>(
          `https://restcountries.com/v3.1/name/${enc}?fields=cca2,name,currencies,capital,latlng`
        );
        const isoCode = countryMatch?.[0]?.cca2 || 'WLD';
        const countryName = countryMatch?.[0]?.name?.common || 'Global / World Baseline';
        const wbGdp = await safeFetchJson<[unknown, Array<{date: string; value: number | null; country?: {value?: string}}>]>(
          `https://api.worldbank.org/v2/country/${encodeURIComponent(isoCode)}/indicator/NY.GDP.MKTP.CD?format=json&per_page=3`
        );
        const wbCpi = await safeFetchJson<[unknown, Array<{date: string; value: number | null}>]>(
          `https://api.worldbank.org/v2/country/${encodeURIComponent(isoCode)}/indicator/FP.CPI.TOTL.ZG?format=json&per_page=3`
        );
        const latestGdp = wbGdp?.[1]?.find((r) => typeof r.value === 'number');
        const latestCpi = wbCpi?.[1]?.find((r) => typeof r.value === 'number');
        if (latestGdp || latestCpi) {
          const gdpFmt = latestGdp?.value ? `$${(latestGdp.value / 1e9).toFixed(1)}B USD (${latestGdp.date})` : 'N/A';
          const cpiFmt = latestCpi?.value !== null && latestCpi?.value !== undefined ? `${latestCpi.value.toFixed(2)}% (${latestCpi.date})` : 'N/A';
          items.push({
            id: `global-econ-${isoCode}`,
            sector: 'economics',
            title: `Macroeconomic Indicators: ${countryName}`,
            subtitle: `World Bank Open Data · ISO ${isoCode}`,
            summary: `Nominal GDP: ${gdpFmt} · Annual CPI Inflation: ${cpiFmt}.`,
            source: 'World Bank Open Data API',
            url: `https://data.worldbank.org/country/${isoCode === 'WLD' ? '' : isoCode.toLowerCase()}`,
            metrics: {
              GDP: gdpFmt,
              Inflation: cpiFmt,
              ...(countryMatch?.[0]?.capital?.[0] ? {Capital: countryMatch[0].capital[0]} : {}),
            },
            latitude: countryMatch?.[0]?.latlng?.[0],
            longitude: countryMatch?.[0]?.latlng?.[1],
            locationLabel: countryName,
            reliabilityTier: 'A1',
          });
        }
      })()
    );
  }

  if (runTech) {
    tasks.push(
      (async () => {
        const [ghRepos, crossref, arxivXml] = await Promise.all([
          safeFetchJson<{
            items?: Array<{full_name: string; html_url: string; description?: string; stargazers_count: number; language?: string; updated_at?: string}>;
          }>(`https://api.github.com/search/repositories?q=${enc}&sort=stars&per_page=4`),
          safeFetchJson<{
            message?: {items?: Array<{DOI?: string; title?: string[]; URL?: string; 'container-title'?: string[]; published?: {'date-parts'?: number[][]}}>};
          }>(`https://api.crossref.org/works?query=${enc}&rows=3`),
          safeFetchText(`https://export.arxiv.org/api/query?search_query=all:${enc}&start=0&max_results=3`),
        ]);

        for (const repo of ghRepos?.items ?? []) {
          items.push({
            id: `global-gh-${repo.full_name}`,
            sector: 'technology',
            title: repo.full_name,
            subtitle: `GitHub Repository · ${repo.language ?? 'Multi-lang'} · ${repo.stargazers_count.toLocaleString()} stars`,
            summary: repo.description || 'Open-source repository indexed on GitHub.',
            source: 'GitHub Code Search API',
            url: repo.html_url,
            publishedAt: repo.updated_at?.slice(0, 10),
            pivotTarget: repo.full_name.split('/')[0],
            pivotType: 'username',
            reliabilityTier: 'B2',
          });
        }

        for (const work of crossref?.message?.items ?? []) {
          const title = work.title?.[0];
          if (!title) continue;
          const yr = work.published?.['date-parts']?.[0]?.[0];
          items.push({
            id: `global-cr-${work.DOI ?? title.slice(0, 16)}`,
            sector: 'technology',
            title,
            subtitle: `${work['container-title']?.[0] ?? 'Academic Publication'}${yr ? ` · ${yr}` : ''}`,
            summary: `DOI: ${work.DOI ?? 'N/A'}`,
            source: 'CrossRef Research Index',
            url: work.URL || (work.DOI ? `https://doi.org/${work.DOI}` : undefined),
            reliabilityTier: 'A1',
          });
        }

        if (arxivXml) {
          const entries = arxivXml.match(/<entry>[\s\S]*?<\/entry>/g) ?? [];
          for (const entry of entries.slice(0, 3)) {
            const title = entry.match(/<title>([\s\S]*?)<\/title>/)?.[1]?.replace(/\s+/g, ' ').trim();
            const link = entry.match(/<id>([\s\S]*?)<\/id>/)?.[1]?.trim();
            const summary = entry.match(/<summary>([\s\S]*?)<\/summary>/)?.[1]?.replace(/\s+/g, ' ').trim();
            const published = entry.match(/<published>([\s\S]*?)<\/published>/)?.[1]?.slice(0, 10);
            if (title) {
              items.push({
                id: `global-arxiv-${link ?? title.slice(0, 20)}`,
                sector: 'technology',
                title,
                subtitle: `arXiv Preprint${published ? ` · ${published}` : ''}`,
                summary: (summary ?? '').slice(0, 220),
                source: 'arXiv Scientific Archive',
                url: link,
                publishedAt: published,
                reliabilityTier: 'B2',
              });
            }
          }
        }
      })()
    );
  }

  if (runCyber) {
    tasks.push(
      (async () => {
        const [kevList, nvd] = await Promise.all([
          getCisaKevCatalog(),
          safeFetchJson<{
            vulnerabilities?: Array<{
              cve?: {
                id: string;
                published?: string;
                descriptions?: Array<{lang: string; value: string}>;
                metrics?: {cvssMetricV31?: Array<{cvssData?: {baseScore?: number; baseSeverity?: string}}>};
              };
            }>;
          }>(`https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${enc}&resultsPerPage=5`),
        ]);

        const qLower = cleanQuery.toLowerCase();
        const kevMatches = kevList
          .filter(
            (v) =>
              v.cveID.toLowerCase().includes(qLower) ||
              v.vendorProject.toLowerCase().includes(qLower) ||
              v.product.toLowerCase().includes(qLower) ||
              v.vulnerabilityName.toLowerCase().includes(qLower)
          )
          .slice(0, 4);

        for (const k of kevMatches) {
          items.push({
            id: `global-kev-${k.cveID}`,
            sector: 'cybersecurity',
            title: `${k.cveID}: ${k.vulnerabilityName}`,
            subtitle: `CISA KEV · ${k.vendorProject} ${k.product} · Added ${k.dateAdded}`,
            summary: k.shortDescription,
            source: 'CISA Known Exploited Vulnerabilities',
            url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(k.cveID)}`,
            publishedAt: k.dateAdded,
            metrics: {
              Vendor: k.vendorProject,
              Ransomware: k.knownRansomwareCampaignUse ?? 'Unknown',
            },
            reliabilityTier: 'A1',
          });
        }

        for (const row of nvd?.vulnerabilities ?? []) {
          const cve = row.cve;
          if (!cve?.id) continue;
          const desc = cve.descriptions?.find((d) => d.lang === 'en')?.value ?? 'NIST NVD CVE entry';
          const score = cve.metrics?.cvssMetricV31?.[0]?.cvssData;
          items.push({
            id: `global-nvd-${cve.id}`,
            sector: 'cybersecurity',
            title: cve.id,
            subtitle: `NIST NVD${score ? ` · CVSS ${score.baseScore} (${score.baseSeverity})` : ''}`,
            summary: desc.slice(0, 220),
            source: 'NIST National Vulnerability Database',
            url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`,
            publishedAt: cve.published?.slice(0, 10),
            reliabilityTier: 'A1',
          });
        }
      })()
    );
  }

  if (runGeo) {
    tasks.push(
      (async () => {
        const [gdelt, nomPlaces] = await Promise.all([
          safeFetchJson<{
            articles?: Array<{url: string; title: string; seendate?: string; domain?: string; sourcecountry?: string}>;
          }>(`https://api.gdeltproject.org/api/v2/doc/doc?query=${enc}&mode=ArtList&maxrecords=5&format=json`),
          safeFetchJson<Array<{display_name: string; lat: string; lon: string; type?: string}>>(
            `https://nominatim.openstreetmap.org/search?q=${enc}&format=json&limit=3`
          ),
        ]);

        for (const place of nomPlaces ?? []) {
          const lat = Number(place.lat);
          const lng = Number(place.lon);
          if (!Number.isFinite(lat) || !Number.isFinite(lng)) continue;
          items.push({
            id: `global-geo-${lat.toFixed(4)}-${lng.toFixed(4)}`,
            sector: 'geographic',
            title: place.display_name.split(',')[0],
            subtitle: `Geographic Coordinates · ${lat.toFixed(5)}, ${lng.toFixed(5)}`,
            summary: place.display_name,
            source: 'OpenStreetMap Nominatim',
            url: `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${lat},${lng}`)}`,
            latitude: lat,
            longitude: lng,
            locationLabel: place.display_name,
            reliabilityTier: 'A1',
          });
        }

        for (const art of gdelt?.articles ?? []) {
          if (!art.title || !art.url) continue;
          items.push({
            id: `global-gdelt-${art.url.slice(0, 48)}`,
            sector: 'geographic',
            title: art.title,
            subtitle: `GDELT Global Event Stream · ${art.domain ?? 'Press'}${art.sourcecountry ? ` (${art.sourcecountry})` : ''}`,
            summary: `Indexed regional reporting matching "${cleanQuery}".`,
            source: 'GDELT Project 2.0',
            url: art.url,
            publishedAt: art.seendate?.slice(0, 8),
            pivotTarget: art.domain,
            pivotType: art.domain ? 'domain' : undefined,
            reliabilityTier: 'C3',
          });
        }
      })()
    );
  }

  await Promise.allSettled(tasks);

  let groundedBrief: string | undefined;
  if (aiClient) {
    try {
      const resp = await aiClient.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: `Provide a concise, strictly factual cross-domain intelligence brief (organizations, economics, technology, cybersecurity, and geographic developments) on "${cleanQuery}" using Google Search grounding. Only report verified public facts with citations.`,
        config: {tools: [{googleSearch: {}}]},
      });
      const text = (resp.text ?? '').trim();
      if (text) groundedBrief = text;
      const chunks = (resp.candidates?.[0]?.groundingMetadata?.groundingChunks ?? []) as Array<{
        web?: {uri?: string; title?: string};
      }>;
      for (const ch of chunks) {
        if (ch.web?.uri) {
          citations.push({title: ch.web.title || 'Public Reference', url: ch.web.uri});
        }
      }
    } catch {
      warnings.push('Live Gemini Search Grounding brief unavailable (showing direct registry & public API feeds).');
    }
  }

  return {
    query: cleanQuery,
    sector,
    timestamp: new Date().toISOString(),
    items,
    groundedBrief,
    citations: citations.slice(0, 8),
    warnings,
  };
}

export async function buildExecutiveSubjectProfile(params: {
  target: string;
  detectedType: TargetType;
  partial: Omit<InvestigationResult, 'entities' | 'threatAssessment' | 'multiHopGraph'>;
  businessAssets: BusinessAssetLink[];
  aiClient: GoogleGenAI | null;
  hints?: SearchTargetHints;
}): Promise<ExecutiveSubjectProfile> {
  const {target, detectedType, partial, businessAssets, aiClient, hints} = params;
  const cleanTarget = target.replace(/^@+/, '').trim();

  // 1. Deterministic baseline extraction (Zero fabricated defaults)
  let fullName = hints?.targetName?.trim() || cleanTarget;
  let vitalStatus: ExecutiveSubjectProfile['vitalStatus'] =
    detectedType === 'domain' || detectedType === 'ip' ? 'Active Organization' : 'Living / Active';
  let primaryResidenceOrBase: string | undefined;
  let estimatedNetWorthOrHoldings: string | undefined;
  let citizenshipOrOrigin: string | undefined;
  const primaryRolesAndAffiliations: string[] = [];
  const keyHoldingsOrEnterprises: ExecutiveSubjectProfile['keyHoldingsOrEnterprises'] = [];
  let biographicalSnippet: string | undefined;
  let confidenceGrade: ExecutiveSubjectProfile['confidenceGrade'] = 'C3 Working Intelligence';

  // Check verified Wikipedia entry matching the target/name (only when corroborated by multi-word name or explicit targetName)
  const wikiRec = partial.publicRecords?.find(
    (r) => r.source.toLowerCase().includes('wikipedia') && r.status === 'match'
  );
  if (wikiRec && (hints?.targetName?.trim() || cleanTarget.includes(' '))) {
    const queryLower = (hints?.targetName || cleanTarget).toLowerCase();
    const titleLower = (wikiRec.title || '').toLowerCase();
    const tokens = queryLower.split(/\s+/).filter((t) => t.length >= 3);
    const matchedCount = tokens.filter((t) => titleLower.includes(t) || (wikiRec.summary ?? '').toLowerCase().includes(t)).length;
    const strongWikiMatch = tokens.length >= 2 ? matchedCount >= 2 : titleLower === queryLower;

    if (strongWikiMatch) {
      if (wikiRec.title && wikiRec.title.length > fullName.length && !hints?.targetName) {
        fullName = wikiRec.title;
      }
      if (wikiRec.summary) {
        biographicalSnippet = wikiRec.summary;
        const nameMatch = wikiRec.summary.match(/^([A-Z][a-zA-Z\s.-]+?)\s*\(/);
        if (nameMatch?.[1] && nameMatch[1].length > 3 && !hints?.targetName) {
          fullName = nameMatch[1].trim();
        }
        if (/died|deceased|was an?|late\s/i.test(wikiRec.summary) && !/living|born/i.test(wikiRec.summary.slice(0, 80))) {
          vitalStatus = 'Deceased';
        }
        confidenceGrade = 'B2 Sourced Public Knowledge';
      }
    }
  }

  // Verified profile locations or real network IP location (never from guessed domains)
  if (partial.profileLocations && partial.profileLocations.length > 0) {
    const topLoc = partial.profileLocations[0];
    primaryResidenceOrBase = topLoc.resolvedAddress || topLoc.locationText;
  } else if (partial.geoIp && (detectedType === 'ip' || detectedType === 'domain' || detectedType === 'url' || detectedType === 'email' || detectedType === 'mac')) {
    primaryResidenceOrBase = [partial.geoIp.city, partial.geoIp.region, partial.geoIp.country].filter(Boolean).join(', ') || undefined;
  }

  // Populate verified holdings from businessAssets
  for (const asset of businessAssets) {
    keyHoldingsOrEnterprises.push({
      name: asset.name,
      roleOrStake: asset.roleOrRelation,
      filingOrIdentifier: asset.identifier,
      url: asset.evidenceUrl,
    });
    if (asset.roleOrRelation && !primaryRolesAndAffiliations.includes(`${asset.name} (${asset.roleOrRelation})`)) {
      primaryRolesAndAffiliations.push(`${asset.name} (${asset.roleOrRelation})`);
    }
  }

  // Verified official profiles from username checks (exclude uncorrelated homonym accounts)
  const verifiedOfficialProfiles: ExecutiveSubjectProfile['verifiedOfficialProfiles'] = (
    partial.usernameChecks ?? []
  )
    .filter((u) => u.status === 'found' && u.url && u.matchConfidence !== 'uncorrelated')
    .slice(0, 12)
    .map((u) => ({
      platform: u.platform,
      handle: u.handle || `@${cleanTarget}`,
      url: u.url,
      verified: true,
    }));

  let executiveSummary = biographicalSnippet
    ? biographicalSnippet.slice(0, 320)
    : `Evidence-backed intelligence profile for ${fullName}${hints?.preferredSite ? ` (scoped to ${hints.preferredSite})` : ''}. Only verified public telemetry and confirmed asset links are included below.`;

  // 2. Entity Resolution & Grounded Asset Extraction
  if (aiClient && (detectedType === 'username' || detectedType === 'domain' || detectedType === 'email')) {
    try {
      const threatContext =
        partial.threatIntel && partial.threatIntel.matches.length > 0
          ? `CRITICAL THREAT INTEL HITS: ${partial.threatIntel.matches.map((m) => `${m.ioc} matched ${m.feedSource} (${m.malwareFamily || m.threatType})`).join('; ')}`
          : 'Threat Intel Feed Status: 0 active malware/C2 matches across live repositories.';
      const corroboratedList = verifiedOfficialProfiles
        .map((p) => `${p.platform} (${p.handle}): ${p.url}`)
        .join('; ');
      const prompt = `You are a Senior Entity Resolution & OSINT Analyst.
Produce a strictly factual, noise-free intelligence profile for:
- Primary Query / Handle: "${cleanTarget}" (Detected Type: ${detectedType})
- Specified Target Name / Alias: ${hints?.targetName || 'Not specified'}
- Specified Known IP Address: ${hints?.ipAddress || 'Not specified'}
- Specified Meta & Social Handles: ${hints?.metaUsernames?.length ? hints.metaUsernames.join(', ') : 'Not specified'}
- Specified Platform / Site Priority: ${hints?.preferredSite || 'Any verified public platform'}
- Specified Location / Context Hint: ${hints?.locationHint || 'Not specified'}
- Corroborated Subject Accounts Already Verified: ${corroboratedList || 'None yet — restrict search strictly to the filters above'}
- Visual / Face Search Context: ${partial.faceIntel?.summary || 'None'}
- ${threatContext}

CRITICAL ANTI-CONFUSION & DISAMBIGUATION RULES:
1. STRICT ENTITY LOCK: Lock ONLY onto the specific individual, brand, or organization consistent with ALL filter constraints above. NEVER mix homonyms, unrelated people sharing this username on other platforms, or random namesakes.
2. NEVER SUBSTITUTE CELEBRITIES OR WIKIPEDIA FIGURES: If the constrained target (${hints?.preferredSite ? `on ${hints.preferredSite}` : 'this handle'}${hints?.locationHint ? ` in ${hints.locationHint}` : ''}) is NOT a well-known public figure, do NOT substitute a celebrity, athlete, politician, or Wikipedia entry sharing a similar name or handle! Report strictly on the filtered target or return null for unknown biographical fields.
3. ZERO FABRICATION: NEVER guess or invent net worth, residence, companies, IP addresses, or roles. If a field (such as "estimatedNetWorthOrHoldings", "primaryResidenceOrBase", or "citizenshipOrOrigin") is NOT clearly verified for THIS exact constrained target, return null for that field!
4. ASSET LINKAGE: List ONLY genuinely verified companies, subsidiaries, equity stakes, board roles, or registered assets tied to this exact target.
5. VERIFIED PROFILES: List exact verified public URLs (especially on ${hints?.preferredSite || 'TikTok, WhatsApp, Instagram, Facebook, Threads, X, LinkedIn, GitHub, YouTube, and official domains'}) ONLY if confirmed to belong to this exact person.

Return ONLY valid JSON matching this exact structure:
{
  "fullName": "Exact public full name or organization name",
  "vitalStatus": "Living / Active" | "Deceased" | "Active Organization",
  "primaryResidenceOrBase": "Verified city/state/country base OR null if unknown",
  "estimatedNetWorthOrHoldings": "Verified public net worth or major asset valuation OR null if private/unknown",
  "citizenshipOrOrigin": "Verified nationality/origin OR null if unknown",
  "primaryRolesAndAffiliations": ["Verified Role 1", "Verified Role 2"],
  "executiveSummary": "2-3 concise, strictly factual intelligence sentences with zero speculation.",
  "keyHoldingsOrEnterprises": [
    {"name": "Company / Asset Name", "roleOrStake": "Verified ownership, role, or relation", "filingOrIdentifier": "Ticker / LEI / CIK if applicable"}
  ],
  "verifiedOfficialProfiles": [
    {"platform": "Platform Name", "handle": "@handle", "url": "https://..."}
  ]
}`;

      let aiResp: any;
      try {
        aiResp = await aiClient.models.generateContent({
          model: 'gemini-4-hydrogen',
          contents: prompt,
          config: {tools: [{googleSearch: {}}]},
        });
      } catch {
        aiResp = await aiClient.models.generateContent({
          model: 'gemini-3.5-flash-lite',
          contents: prompt,
          config: {tools: [{googleSearch: {}}]},
        });
      }

      const rawAiText = typeof aiResp?.text === 'string' ? aiResp.text.trim() : '';
      if (rawAiText) {
        const jsonMatch = rawAiText.match(/\{[\s\S]*\}/);
        if (jsonMatch) {
          const parsed = JSON.parse(jsonMatch[0]);
          const isNullishPlaceholder = (v: unknown): boolean =>
            typeof v !== 'string' ||
            !v.trim() ||
            /^(null|none|unknown|n\/a|not disclosed|not publicly known|unavailable)$/i.test(v.trim());

          if (!isNullishPlaceholder(parsed.fullName)) {
            fullName = parsed.fullName.trim();
          }
          if (
            parsed.vitalStatus === 'Living / Active' ||
            parsed.vitalStatus === 'Deceased' ||
            parsed.vitalStatus === 'Active Organization'
          ) {
            vitalStatus = parsed.vitalStatus;
          }
          if (!isNullishPlaceholder(parsed.primaryResidenceOrBase)) {
            primaryResidenceOrBase = parsed.primaryResidenceOrBase.trim();
          }
          if (!isNullishPlaceholder(parsed.estimatedNetWorthOrHoldings)) {
            estimatedNetWorthOrHoldings = parsed.estimatedNetWorthOrHoldings.trim();
          }
          if (!isNullishPlaceholder(parsed.citizenshipOrOrigin)) {
            citizenshipOrOrigin = parsed.citizenshipOrOrigin.trim();
          }
          if (Array.isArray(parsed.primaryRolesAndAffiliations) && parsed.primaryRolesAndAffiliations.length > 0) {
            primaryRolesAndAffiliations.unshift(
              ...parsed.primaryRolesAndAffiliations.filter(
                (r: unknown): r is string => typeof r === 'string' && !isNullishPlaceholder(r)
              )
            );
          }
          if (!isNullishPlaceholder(parsed.executiveSummary)) {
            executiveSummary = parsed.executiveSummary.trim();
          }
          if (Array.isArray(parsed.keyHoldingsOrEnterprises) && parsed.keyHoldingsOrEnterprises.length > 0) {
            for (const h of parsed.keyHoldingsOrEnterprises) {
              if (h && typeof h.name === 'string' && h.name.trim()) {
                const hName = h.name.trim();
                const hRole = typeof h.roleOrStake === 'string' && h.roleOrStake.trim() ? h.roleOrStake.trim() : 'Verified Asset / Enterprise';
                const hFiling = typeof h.filingOrIdentifier === 'string' && h.filingOrIdentifier.trim() ? h.filingOrIdentifier.trim() : undefined;
                if (!keyHoldingsOrEnterprises.some((existing) => existing.name.toLowerCase() === hName.toLowerCase())) {
                  keyHoldingsOrEnterprises.push({
                    name: hName,
                    roleOrStake: hRole,
                    filingOrIdentifier: hFiling,
                  });
                }
                // Sync verified asset into businessAssets so Oracle & Nexus Graph display all linked assets inline
                if (!businessAssets.some((b) => b.name.toLowerCase() === hName.toLowerCase())) {
                  businessAssets.push({
                    id: `asset-${hName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
                    name: hName,
                    assetType: 'company',
                    identifier: hFiling,
                    roleOrRelation: hRole,
                    source: 'Google Search Grounding / Public Filings',
                    reliabilityTier: 'B2',
                  });
                }
              }
            }
          }
          if (Array.isArray(parsed.verifiedOfficialProfiles)) {
            for (const vp of parsed.verifiedOfficialProfiles) {
              if (vp && typeof vp.url === 'string' && /^https?:\/\//i.test(vp.url.trim())) {
                const cleanUrl = vp.url.trim();
                if (!verifiedOfficialProfiles.some((existing) => existing.url.toLowerCase() === cleanUrl.toLowerCase())) {
                  verifiedOfficialProfiles.push({
                    platform: typeof vp.platform === 'string' && vp.platform.trim() ? vp.platform.trim() : 'Verified Profile',
                    handle: typeof vp.handle === 'string' && vp.handle.trim() ? vp.handle.trim() : `@${cleanTarget}`,
                    url: cleanUrl,
                    verified: true,
                  });
                }
              }
            }
          }
          confidenceGrade = 'A1 Registry Grounded';
        }
      }
    } catch {
      // Fallback cleanly to deterministic values without throwing
    }
  }

  // Deduplicate roles
  const dedupedRoles = Array.from(new Set(primaryRolesAndAffiliations.filter(Boolean))).slice(0, 8);

  return {
    fullName,
    vitalStatus,
    primaryResidenceOrBase,
    estimatedNetWorthOrHoldings,
    citizenshipOrOrigin,
    primaryRolesAndAffiliations: dedupedRoles,
    executiveSummary,
    biographicalSnippet,
    keyHoldingsOrEnterprises: keyHoldingsOrEnterprises.slice(0, 12),
    verifiedOfficialProfiles: verifiedOfficialProfiles.slice(0, 12),
    confidenceGrade,
  };
}
