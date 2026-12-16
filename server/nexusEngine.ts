import net from 'node:net';
import type {
  AutonomousHopStep,
  DiscoveredSiteMatch,
  FaceCorrelationBundle,
  FileAnalysisResult,
  GeoIpSummary,
  InvestigationEntity,
  InvestigationResult,
  IpOsintIntel,
  MultiHopNode,
  NexusEdgeEvidence,
  PlatformPresence,
  RdapSummary,
  SearchTargetHints,
  SubjectPortrait,
  TargetType,
  ThreatIntelFeedReport,
  UsernameLocationClue,
} from '../src/types/osint.ts';
import {correlateIocsWithThreatFeeds} from './threatIntel.ts';

export interface ParsedMetaHandleSpec {
  platform: string;
  handle: string;
  url: string;
  category: PlatformPresence['category'];
}

export interface ExtractedSocialAnchor {
  platform: string;
  category: PlatformPresence['category'];
  url: string;
  handle?: string;
}

const META_PLATFORM_TEMPLATES: Record<
  string,
  {platform: string; category: PlatformPresence['category']; buildUrl: (h: string) => string}
> = {
  ig: {platform: 'Instagram', category: 'Social', buildUrl: (h) => `https://www.instagram.com/${encodeURIComponent(h)}/`},
  instagram: {platform: 'Instagram', category: 'Social', buildUrl: (h) => `https://www.instagram.com/${encodeURIComponent(h)}/`},
  fb: {platform: 'Facebook', category: 'Social', buildUrl: (h) => `https://www.facebook.com/${encodeURIComponent(h)}`},
  facebook: {platform: 'Facebook', category: 'Social', buildUrl: (h) => `https://www.facebook.com/${encodeURIComponent(h)}`},
  threads: {platform: 'Threads', category: 'Social', buildUrl: (h) => `https://www.threads.net/@${encodeURIComponent(h)}`},
  th: {platform: 'Threads', category: 'Social', buildUrl: (h) => `https://www.threads.net/@${encodeURIComponent(h)}`},
  x: {platform: 'X', category: 'Social', buildUrl: (h) => `https://x.com/${encodeURIComponent(h)}`},
  twitter: {platform: 'X', category: 'Social', buildUrl: (h) => `https://x.com/${encodeURIComponent(h)}`},
  tiktok: {platform: 'TikTok', category: 'Video', buildUrl: (h) => `https://www.tiktok.com/@${encodeURIComponent(h)}`},
  tt: {platform: 'TikTok', category: 'Video', buildUrl: (h) => `https://www.tiktok.com/@${encodeURIComponent(h)}`},
  gh: {platform: 'GitHub', category: 'Developer', buildUrl: (h) => `https://github.com/${encodeURIComponent(h)}`},
  github: {platform: 'GitHub', category: 'Developer', buildUrl: (h) => `https://github.com/${encodeURIComponent(h)}`},
  yt: {platform: 'YouTube', category: 'Video', buildUrl: (h) => `https://www.youtube.com/@${encodeURIComponent(h)}`},
  youtube: {platform: 'YouTube', category: 'Video', buildUrl: (h) => `https://www.youtube.com/@${encodeURIComponent(h)}`},
  reddit: {platform: 'Reddit', category: 'Community', buildUrl: (h) => `https://www.reddit.com/user/${encodeURIComponent(h)}`},
  tg: {platform: 'Telegram', category: 'Chat', buildUrl: (h) => `https://t.me/${encodeURIComponent(h)}`},
  telegram: {platform: 'Telegram', category: 'Chat', buildUrl: (h) => `https://t.me/${encodeURIComponent(h)}`},
  wa: {platform: 'WhatsApp', category: 'Chat', buildUrl: (h) => `https://wa.me/${encodeURIComponent(h.replace(/[^0-9+]/g, '').replace(/^\+/, ''))}`},
  whatsapp: {platform: 'WhatsApp', category: 'Chat', buildUrl: (h) => `https://wa.me/${encodeURIComponent(h.replace(/[^0-9+]/g, '').replace(/^\+/, ''))}`},
  li: {platform: 'LinkedIn', category: 'Professional', buildUrl: (h) => `https://www.linkedin.com/in/${encodeURIComponent(h)}`},
  linkedin: {platform: 'LinkedIn', category: 'Professional', buildUrl: (h) => `https://www.linkedin.com/in/${encodeURIComponent(h)}`},
};

export function extractSocialLinksFromHtml(html: string): ExtractedSocialAnchor[] {
  if (!html) return [];
  const results: ExtractedSocialAnchor[] = [];
  const seen = new Set<string>();

  const urlMatches = html.match(/https?:\/\/(?:www\.)?[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:\/[^\s"'<>\\)]*)?/gi) ?? [];
  const platformRules: Array<{
    regex: RegExp;
    platform: string;
    category: PlatformPresence['category'];
    handleIdx?: number;
  }> = [
    {regex: /^https?:\/\/(?:www\.)?instagram\.com\/([a-zA-Z0-9._]{2,40})\/?(?:\?.*)?$/i, platform: 'Instagram', category: 'Social', handleIdx: 1},
    {regex: /^https?:\/\/(?:www\.)?(?:x|twitter)\.com\/([a-zA-Z0-9_]{2,30})\/?(?:\?.*)?$/i, platform: 'X', category: 'Social', handleIdx: 1},
    {regex: /^https?:\/\/(?:www\.)?facebook\.com\/([a-zA-Z0-9.]{3,60})\/?(?:\?.*)?$/i, platform: 'Facebook', category: 'Social', handleIdx: 1},
    {regex: /^https?:\/\/(?:www\.)?threads\.net\/@?([a-zA-Z0-9._]{2,40})\/?(?:\?.*)?$/i, platform: 'Threads', category: 'Social', handleIdx: 1},
    {regex: /^https?:\/\/(?:www\.)?tiktok\.com\/@([a-zA-Z0-9._]{2,40})\/?(?:\?.*)?$/i, platform: 'TikTok', category: 'Video', handleIdx: 1},
    {regex: /^https?:\/\/(?:www\.)?youtube\.com\/(@[a-zA-Z0-9._-]{2,60}|c\/[a-zA-Z0-9._-]+|channel\/UC[a-zA-Z0-9_-]+)\/?(?:\?.*)?$/i, platform: 'YouTube', category: 'Video', handleIdx: 1},
    {regex: /^https?:\/\/(?:www\.)?linkedin\.com\/(?:in|company)\/([a-zA-Z0-9._-]{2,80})\/?(?:\?.*)?$/i, platform: 'LinkedIn', category: 'Professional', handleIdx: 1},
    {regex: /^https?:\/\/(?:www\.)?github\.com\/([a-zA-Z0-9-]{2,39})\/?(?:\?.*)?$/i, platform: 'GitHub', category: 'Developer', handleIdx: 1},
    {regex: /^https?:\/\/(?:www\.)?t\.me\/([a-zA-Z0-9_]{3,40})\/?(?:\?.*)?$/i, platform: 'Telegram', category: 'Chat', handleIdx: 1},
    {regex: /^https?:\/\/(?:wa\.me|api\.whatsapp\.com\/send\?phone=)(\+?[0-9]{7,16})/i, platform: 'WhatsApp', category: 'Chat', handleIdx: 1},
    {regex: /^https?:\/\/(?:www\.)?bsky\.app\/profile\/([a-zA-Z0-9.-]{3,80})\/?(?:\?.*)?$/i, platform: 'Bluesky', category: 'Social', handleIdx: 1},
    {regex: /^https?:\/\/(?:www\.)?reddit\.com\/(?:user|u)\/([a-zA-Z0-9_-]{2,40})\/?(?:\?.*)?$/i, platform: 'Reddit', category: 'Community', handleIdx: 1},
    {regex: /^https?:\/\/(?:www\.)?twitch\.tv\/([a-zA-Z0-9_]{2,35})\/?(?:\?.*)?$/i, platform: 'Twitch', category: 'Streaming', handleIdx: 1},
  ];

  const ignoredHandles = new Set([
    'intent',
    'share',
    'sharer',
    'login',
    'signup',
    'explore',
    'p',
    'reel',
    'reels',
    'watch',
    'privacy',
    'terms',
    'help',
    'about',
    'home',
    'search',
    'settings',
  ]);

  for (const rawUrl of urlMatches) {
    const cleanUrl = rawUrl.replace(/[),.;]+$/, '');
    for (const rule of platformRules) {
      const m = cleanUrl.match(rule.regex);
      if (!m) continue;
      const rawHandle = rule.handleIdx ? m[rule.handleIdx] : undefined;
      if (rawHandle && ignoredHandles.has(rawHandle.replace(/^@/, '').toLowerCase())) continue;
      const key = `${rule.platform}:${cleanUrl.toLowerCase()}`;
      if (seen.has(key)) continue;
      seen.add(key);
      results.push({
        platform: rule.platform,
        category: rule.category,
        url: cleanUrl,
        handle: rawHandle ? `@${rawHandle.replace(/^@/, '')}` : undefined,
      });
    }
  }

  return results.slice(0, 12);
}

export function parseMetaUsernameSpecs(rawEntries: string[] = []): ParsedMetaHandleSpec[] {
  const specs: ParsedMetaHandleSpec[] = [];
  const seen = new Set<string>();

  for (const rawItem of rawEntries) {
    const tokens = rawItem
      .split(/[\n,;]+/)
      .map((t) => t.trim())
      .filter(Boolean);

    for (const token of tokens) {
      const colonIdx = token.indexOf(':');
      if (colonIdx > 0) {
        const prefix = token.slice(0, colonIdx).trim().toLowerCase();
        const handle = token.slice(colonIdx + 1).trim().replace(/^@+/, '');
        const tpl = META_PLATFORM_TEMPLATES[prefix];
        if (tpl && /^[a-zA-Z0-9._-]{2,60}$/.test(handle)) {
          const key = `${tpl.platform.toLowerCase()}:${handle.toLowerCase()}`;
          if (!seen.has(key)) {
            seen.add(key);
            specs.push({
              platform: tpl.platform,
              handle,
              url: tpl.buildUrl(handle),
              category: tpl.category,
            });
          }
          continue;
        }
      }

      // Bare handle -> verify across TikTok + Meta + X cleanly in-app
      const bare = token.replace(/^@+/, '');
      if (/^[a-zA-Z0-9._-]{2,60}$/.test(bare)) {
        for (const pKey of ['tiktok', 'instagram', 'threads', 'facebook', 'x'] as const) {
          const tpl = META_PLATFORM_TEMPLATES[pKey];
          const key = `${tpl.platform.toLowerCase()}:${bare.toLowerCase()}`;
          if (!seen.has(key)) {
            seen.add(key);
            specs.push({
              platform: tpl.platform,
              handle: bare,
              url: tpl.buildUrl(bare),
              category: tpl.category,
            });
          }
        }
      }

      // Phone number format -> check WhatsApp
      const cleanPhone = token.replace(/[^0-9+]/g, '');
      if (/^\+?[0-9]{7,15}$/.test(cleanPhone)) {
        const key = `whatsapp:${cleanPhone.replace(/^\+/, '')}`;
        if (!seen.has(key)) {
          seen.add(key);
          const tpl = META_PLATFORM_TEMPLATES.wa;
          specs.push({
            platform: tpl.platform,
            handle: cleanPhone,
            url: tpl.buildUrl(cleanPhone),
            category: tpl.category,
          });
        }
      }
    }
  }

  return specs.slice(0, 12);
}

export interface ExtractedProfileLocation {
  locationLabel: string;
  locationSource: string;
  locationPrecision: 'exact_venue' | 'city_region' | 'country';
  latitude?: number;
  longitude?: number;
}

export function extractPublicLocationFromText(text?: string): ExtractedProfileLocation | null {
  if (!text) return null;
  const normalized = text.replace(/\r/g, '\n').trim();
  if (!normalized) return null;

  const pinMatch = normalized.match(/📍\s*([A-Za-z0-9][^\n•|()[\]{}<>]{1,55})/);
  if (pinMatch?.[1]) {
    const clean = pinMatch[1].replace(/[,;:\-–\s]+$/, '').trim();
    if (clean.length >= 2 && !/^(link|bio|dm|http|www|click|subscribe)/i.test(clean)) {
      return {
        locationLabel: clean,
        locationSource: 'Bio Pin Indicator',
        locationPrecision: 'city_region',
      };
    }
  }

  const phraseMatch = normalized.match(
    /(?:^|[•|\n.,;])\s*(?:based in|located in|living in|lives in|hq in|headquartered in|location\s*:)\s*([A-Z][A-Za-zÀ-ÖØ-öø-ÿ\s,.-]{2,48})(?=$|[•|\n.;!?])/i
  );
  if (phraseMatch?.[1]) {
    const clean = phraseMatch[1].replace(/\s+/g, ' ').replace(/[,;:\-–\s]+$/, '').trim();
    if (
      clean.length >= 2 &&
      clean.length <= 50 &&
      !/^(the|a|an|my|our|your|this|that|remote|worldwide|earth|unknown|private|online)$/i.test(clean)
    ) {
      return {
        locationLabel: clean,
        locationSource: 'Public Bio Disclosure',
        locationPrecision: 'city_region',
      };
    }
  }

  return null;
}

export interface PublicPostRecordInput {
  platform: string;
  text: string;
  publishedAt?: string;
  evidenceUrl?: string;
  contextPrefix?: string;
}

export function extractPublicPostLocationSignals(
  posts: PublicPostRecordInput[]
): UsernameLocationClue[] {
  const results: UsernameLocationClue[] = [];
  const seen = new Set<string>();

  for (const post of posts) {
    const rawText = (post.text || '').replace(/\r/g, '\n').trim();
    if (!rawText) continue;

    let locationText: string | undefined;
    let signalType: UsernameLocationClue['signalType'] = 'public_post';
    let confidence: UsernameLocationClue['confidence'] = 'medium';
    let lat: number | undefined;
    let lng: number | undefined;

    // 1. Explicit coordinate pairs in post text
    const coordMatch = rawText.match(/\b([+-]?\d{1,2}\.\d{3,7})\s*,\s*([+-]?\d{1,3}\.\d{3,7})\b/);
    if (coordMatch) {
      const pLat = Number(coordMatch[1]);
      const pLng = Number(coordMatch[2]);
      if (
        Number.isFinite(pLat) &&
        Number.isFinite(pLng) &&
        Math.abs(pLat) <= 90 &&
        Math.abs(pLng) <= 180 &&
        (pLat !== 0 || pLng !== 0)
      ) {
        lat = pLat;
        lng = pLng;
        locationText = `${pLat.toFixed(5)}, ${pLng.toFixed(5)}`;
        signalType = 'checkin_geotag';
        confidence = 'high';
      }
    }

    // 2. Pin emoji check-in
    if (!locationText) {
      const pinMatch = rawText.match(/📍\s*([A-Za-z0-9][^\n•|()[\]{}<>]{1,58})/);
      if (pinMatch?.[1]) {
        const clean = pinMatch[1].replace(/[,;:\-–\s]+$/, '').trim();
        if (clean.length >= 2 && !/^(link|bio|dm|http|www|click|subscribe)/i.test(clean)) {
          locationText = clean;
          signalType = 'checkin_geotag';
          confidence = 'high';
        }
      }
    }

    // 3. Explicit public post location/check-in phrasing
    if (!locationText) {
      const postLocMatch = rawText.match(
        /(?:^|[\s.,;!?(])(?:checked in at|checking in at|live from|reporting from|currently in|here in|arrived in|landed in|staying in|visiting|based in|living in|lives in|located in)\s+([A-Z][A-Za-zÀ-ÖØ-öø-ÿ0-9'&., -]{2,52}?)(?=$|[•|\n.;!?)\]])/
      );
      if (postLocMatch?.[1]) {
        const clean = postLocMatch[1].replace(/\s+/g, ' ').replace(/[,;:\-–\s]+$/, '').trim();
        if (
          clean.length >= 2 &&
          clean.length <= 55 &&
          !/^(the|a|an|my|our|your|this|that|here|there|town|city|home|work|office|school|remote|worldwide|earth|online)$/i.test(
            clean
          )
        ) {
          locationText = clean;
          signalType = /(?:checked in|checking in|live from|reporting from|arrived in|landed in)/i.test(
            postLocMatch[0]
          )
            ? 'checkin_geotag'
            : 'public_post';
          confidence = signalType === 'checkin_geotag' ? 'high' : 'medium';
        }
      }
    }

    if (!locationText) continue;

    const dedupeKey = `${post.platform.toLowerCase()}::${locationText.toLowerCase()}::${(post.publishedAt || '').slice(0, 10)}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);

    const cleanSnippet = rawText.replace(/\s+/g, ' ').slice(0, 150);
    results.push({
      source: `${post.platform} (Public Post)`,
      platform: post.platform,
      signalType,
      publishedAt: post.publishedAt,
      locationText,
      confidence,
      evidenceUrl: post.evidenceUrl,
      snippet: post.contextPrefix ? `${post.contextPrefix} ${cleanSnippet}` : cleanSnippet,
      ...(lat !== undefined && lng !== undefined ? {latitude: lat, longitude: lng} : {}),
    });
  }

  return results;
}

export function extractPublicLocationFromProfileHtml(
  html?: string,
  fallbackText?: string
): ExtractedProfileLocation | null {
  if (html) {
    const ldBlocks = html.match(/<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi) ?? [];
    for (const block of ldBlocks.slice(0, 6)) {
      const inner = block.replace(/^<script[^>]*>/i, '').replace(/<\/script>$/i, '').trim();
      if (!inner || inner.length > 50000) continue;
      try {
        const parsed = JSON.parse(inner) as unknown;
        const queue: unknown[] = [parsed];
        let steps = 0;
        while (queue.length > 0 && steps < 40) {
          steps += 1;
          const node = queue.shift();
          if (!node || typeof node !== 'object') continue;
          if (Array.isArray(node)) {
            for (const item of node) queue.push(item);
            continue;
          }
          const rec = node as Record<string, unknown>;
          for (const key of ['homeLocation', 'location', 'workLocation', 'contentLocation', 'address']) {
            const val = rec[key];
            if (typeof val === 'string' && val.trim().length >= 2 && val.trim().length <= 80) {
              return {
                locationLabel: val.trim(),
                locationSource: 'Structured Profile Metadata',
                locationPrecision: 'city_region',
              };
            }
            if (val && typeof val === 'object' && !Array.isArray(val)) {
              const locObj = val as Record<string, unknown>;
              const nestedAddr =
                locObj.address && typeof locObj.address === 'object' && !Array.isArray(locObj.address)
                  ? (locObj.address as Record<string, unknown>)
                  : locObj;
              const parts = [
                nestedAddr.streetAddress,
                nestedAddr.addressLocality || locObj.name,
                nestedAddr.addressRegion,
                nestedAddr.addressCountry,
              ]
                .filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
                .map((p) => p.trim());
              const geoObj =
                locObj.geo && typeof locObj.geo === 'object' && !Array.isArray(locObj.geo)
                  ? (locObj.geo as Record<string, unknown>)
                  : undefined;
              const lat = geoObj?.latitude !== undefined ? Number(geoObj.latitude) : Number.NaN;
              const lng = geoObj?.longitude !== undefined ? Number(geoObj.longitude) : Number.NaN;
              if (parts.length > 0) {
                const uniqueParts = Array.from(new Set(parts)).slice(0, 3);
                return {
                  locationLabel: uniqueParts.join(', '),
                  locationSource: 'Structured Profile Metadata',
                  locationPrecision: Number.isFinite(lat) && Number.isFinite(lng) ? 'exact_venue' : 'city_region',
                  ...(Number.isFinite(lat) && Number.isFinite(lng) ? {latitude: lat, longitude: lng} : {}),
                };
              }
            }
          }
          for (const child of Object.values(rec)) {
            if (child && typeof child === 'object') queue.push(child);
          }
        }
      } catch {
        // Ignore malformed JSON-LD script blocks
      }
    }
  }

  return extractPublicLocationFromText(fallbackText);
}

function isGenericPlatformWall(platform: string, title?: string, desc?: string): boolean {
  const combined = `${title || ''} ${desc || ''}`.trim().toLowerCase();
  if (!combined) return true;
  if (/^(instagram|facebook|threads|tiktok|youtube|x|twitter|linkedin)\s*$/i.test((title || '').trim())) {
    return true;
  }
  return /(log in|sign in|sign up|create an account|page not found|content isn't available|something went wrong|join instagram)/i.test(
    combined
  );
}

export async function probeMetaPlatformSpecs(
  specs: ParsedMetaHandleSpec[],
  verifyBlockedViaSearchFn?: (unresolved: ParsedMetaHandleSpec[]) => Promise<PlatformPresence[]>
): Promise<PlatformPresence[]> {
  if (specs.length === 0) return [];

  const unresolvedSpecs: ParsedMetaHandleSpec[] = [];
  const directResolved: PlatformPresence[] = [];

  await Promise.all(
    specs.map(async (spec): Promise<void> => {
      try {
        if (spec.platform === 'GitHub') {
          const [userRes, reposRes] = await Promise.all([
            fetch(`https://api.github.com/users/${encodeURIComponent(spec.handle)}`, {
              headers: {'User-Agent': 'FindMe-OSINT-Workbench/2.0', Accept: 'application/vnd.github+json'},
              signal: AbortSignal.timeout(4500),
            }),
            fetch(`https://api.github.com/users/${encodeURIComponent(spec.handle)}/repos?sort=updated&per_page=3`, {
              headers: {'User-Agent': 'FindMe-OSINT-Workbench/2.0', Accept: 'application/vnd.github+json'},
              signal: AbortSignal.timeout(4500),
            }).catch(() => null),
          ]);
          if (userRes.status === 404) {
            directResolved.push({
              platform: spec.platform,
              category: spec.category,
              status: 'not_found',
              handle: `@${spec.handle}`,
              url: spec.url,
              provider: 'Verified API',
            });
            return;
          }
          if (userRes.ok) {
            const data = (await userRes.json()) as {
              login?: string;
              name?: string;
              bio?: string;
              location?: string;
              blog?: string;
              twitter_username?: string;
              public_repos?: number;
              followers?: number;
              avatar_url?: string;
            };
            const highlights: string[] = [];
            if (reposRes && reposRes.ok) {
              const repos = (await reposRes.json()) as Array<{
                name?: string;
                stargazers_count?: number;
                language?: string;
              }>;
              if (Array.isArray(repos)) {
                for (const r of repos.slice(0, 3)) {
                  if (r?.name) {
                    const details = [r.language, r.stargazers_count ? `${r.stargazers_count} stars` : '']
                      .filter(Boolean)
                      .join(' · ');
                    highlights.push(details ? `${r.name} (${details})` : r.name);
                  }
                }
              }
            }
            const verifiedLinks: string[] = [];
            if (data.blog && /^https?:\/\//i.test(data.blog)) verifiedLinks.push(data.blog);
            if (data.twitter_username) verifiedLinks.push(`https://x.com/${data.twitter_username}`);

            directResolved.push({
              platform: spec.platform,
              category: spec.category,
              status: 'found',
              url: spec.url,
              handle: `@${data.login || spec.handle}`,
              displayName: data.name || data.login || spec.handle,
              bio: data.bio || undefined,
              highlights: highlights.length > 0 ? highlights : undefined,
              verifiedLinks: verifiedLinks.length > 0 ? verifiedLinks : undefined,
              avatarUrl: data.avatar_url,
              summary: [data.name, data.bio].filter(Boolean).join(' · ') || `@${spec.handle} on GitHub`,
              provider: 'Verified API',
              ...(data.location?.trim()
                ? {
                    locationLabel: data.location.trim(),
                    locationSource: 'Profile Location Field',
                    locationPrecision: 'city_region' as const,
                  }
                : {locationPrecision: 'private' as const}),
              metadata: {
                Handle: `@${data.login || spec.handle}`,
                ...(data.name ? {Name: data.name} : {}),
                ...(data.location ? {Location: data.location} : {}),
                ...(data.followers !== undefined ? {Followers: data.followers} : {}),
                ...(data.public_repos !== undefined ? {Repos: data.public_repos} : {}),
                ...(data.blog ? {Website: data.blog} : {}),
              },
            });
            return;
          }
        }

        if (spec.platform === 'Reddit') {
          const [aboutRes, postsRes] = await Promise.all([
            fetch(`https://www.reddit.com/user/${encodeURIComponent(spec.handle)}/about.json`, {
              headers: {'User-Agent': 'FindMe-OSINT-Workbench/2.0'},
              signal: AbortSignal.timeout(4500),
            }),
            fetch(`https://www.reddit.com/user/${encodeURIComponent(spec.handle)}/submitted.json?limit=3`, {
              headers: {'User-Agent': 'FindMe-OSINT-Workbench/2.0'},
              signal: AbortSignal.timeout(4500),
            }).catch(() => null),
          ]);
          if (aboutRes.status === 404) {
            directResolved.push({
              platform: spec.platform,
              category: spec.category,
              status: 'not_found',
              handle: `u/${spec.handle}`,
              url: spec.url,
              provider: 'Verified API',
            });
            return;
          }
          if (aboutRes.status === 429 || aboutRes.status === 403) {
            try {
              const rssRes = await fetch(`https://www.reddit.com/user/${encodeURIComponent(spec.handle)}/.rss`, {
                headers: {'User-Agent': 'web:findme-osint:v1.0.0 (by /u/findme_research)'},
                signal: AbortSignal.timeout(4000),
              });
              if (rssRes.status === 404) {
                directResolved.push({
                  platform: spec.platform,
                  category: spec.category,
                  status: 'not_found',
                  handle: `u/${spec.handle}`,
                  url: spec.url,
                  provider: 'Direct RSS',
                });
                return;
              }
              if (rssRes.ok) {
                const xml = await rssRes.text();
                const entries = [...xml.matchAll(/<entry>([\s\S]*?)<\/entry>/gi)].slice(0, 3);
                const highlights = entries
                  .map((m) => m[1].match(/<title>([^<]+)<\/title>/i)?.[1]?.trim())
                  .filter((t): t is string => Boolean(t));
                directResolved.push({
                  platform: spec.platform,
                  category: spec.category,
                  status: 'found',
                  url: spec.url,
                  handle: `u/${spec.handle}`,
                  displayName: `u/${spec.handle}`,
                  highlights: highlights.length > 0 ? highlights : undefined,
                  summary: highlights[0] || `Active Reddit profile (u/${spec.handle})`,
                  provider: 'Verified RSS Feed',
                  locationPrecision: 'private',
                  metadata: {Handle: `u/${spec.handle}`},
                });
                return;
              }
            } catch {
              // fall through to rate_limited
            }
            directResolved.push({
              platform: spec.platform,
              category: spec.category,
              status: 'rate_limited',
              handle: `u/${spec.handle}`,
              url: spec.url,
              summary: `Reddit gated this check behind a rate-limit/login wall — click Open Reddit to view u/${spec.handle}`,
              provider: 'Direct API',
            });
            return;
          }
          if (aboutRes.ok) {
            const data = (await aboutRes.json()) as {
              data?: {
                name?: string;
                total_karma?: number;
                created_utc?: number;
                subreddit?: {title?: string; public_description?: string};
                icon_img?: string;
              };
            };
            const highlights: string[] = [];
            const redditPosts: PublicPostRecordInput[] = [];
            if (postsRes && postsRes.ok) {
              const postsBody = (await postsRes.json()) as {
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
              };
              for (const child of postsBody.data?.children?.slice(0, 5) ?? []) {
                const pd = child.data;
                if (!pd?.title) continue;
                const dateLabel = pd.created_utc
                  ? new Date(pd.created_utc * 1000).toISOString().slice(0, 10)
                  : undefined;
                if (highlights.length < 3) {
                  highlights.push(
                    pd.subreddit_name_prefixed
                      ? `[${pd.subreddit_name_prefixed}${dateLabel ? ` · ${dateLabel}` : ''}] ${pd.title}`
                      : pd.title
                  );
                }
                redditPosts.push({
                  platform: 'Reddit',
                  text: [pd.title, pd.selftext].filter(Boolean).join(' — '),
                  publishedAt: pd.created_utc ? new Date(pd.created_utc * 1000).toISOString() : undefined,
                  evidenceUrl: pd.permalink ? `https://www.reddit.com${pd.permalink}` : spec.url,
                  contextPrefix: pd.subreddit_name_prefixed ? `[${pd.subreddit_name_prefixed}]` : undefined,
                });
              }
            }
            const bio = data.data?.subreddit?.public_description?.trim();
            const postClues = extractPublicPostLocationSignals(redditPosts);
            const bioLoc = extractPublicLocationFromText(bio);
            const primaryLoc = postClues[0]
              ? {
                  locationLabel: postClues[0].locationText,
                  locationSource: 'Public Post Disclosure',
                  locationPrecision: (postClues[0].latitude !== undefined ? 'exact_venue' : 'city_region') as
                    | 'exact_venue'
                    | 'city_region',
                  ...(postClues[0].latitude !== undefined ? {latitude: postClues[0].latitude} : {}),
                  ...(postClues[0].longitude !== undefined ? {longitude: postClues[0].longitude} : {}),
                }
              : bioLoc;
            directResolved.push({
              platform: spec.platform,
              category: spec.category,
              status: 'found',
              url: spec.url,
              handle: `u/${data.data?.name || spec.handle}`,
              displayName: data.data?.subreddit?.title || `u/${spec.handle}`,
              bio: bio || undefined,
              highlights: highlights.length > 0 ? highlights : undefined,
              avatarUrl: data.data?.icon_img?.split('?')[0],
              summary: bio || `Total Karma ${data.data?.total_karma ?? 0}`,
              provider: 'Verified API',
              ...(primaryLoc ?? {locationPrecision: 'private' as const}),
              metadata: {
                Handle: `u/${spec.handle}`,
                ...(primaryLoc ? {Location: primaryLoc.locationLabel} : {}),
                ...(data.data?.total_karma !== undefined ? {Karma: data.data.total_karma} : {}),
                ...(data.data?.created_utc ? {Joined: new Date(data.data.created_utc * 1000).toISOString().slice(0, 10)} : {}),
              },
            });
            return;
          }
        }

        // Direct HTML/OG/rehydration extraction (Desktop UA for TikTok, crawler UA for OG platforms)
        const userAgent =
          spec.platform === 'TikTok'
            ? 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36'
            : 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
        const res = await fetch(spec.url, {
          headers: {
            'User-Agent': userAgent,
            'Accept-Language': 'en-US,en;q=0.9',
          },
          signal: AbortSignal.timeout(5500),
        });
        if (res.status === 404) {
          directResolved.push({
            platform: spec.platform,
            category: spec.category,
            status: 'not_found',
            handle: `@${spec.handle}`,
            url: spec.url,
            provider: 'Direct Probe',
          });
          return;
        }
        if (res.ok) {
          const fullHtml = await res.text();
          const html = fullHtml.slice(0, 90000);
          if (spec.platform === 'Telegram') {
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

            if (tgTitle) {
              const tgLoc = extractPublicLocationFromProfileHtml(html, tgDesc);
              directResolved.push({
                platform: 'Telegram',
                category: 'Chat',
                status: 'found',
                url: spec.url,
                handle: `@${spec.handle}`,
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
                  Handle: `@${spec.handle}`,
                  Name: tgTitle,
                  ...(tgLoc ? {Location: tgLoc.locationLabel} : {}),
                  ...(tgExtra ? {Members: tgExtra} : {}),
                  ...(tgDesc ? {Bio: tgDesc.slice(0, 240)} : {}),
                },
              });
              return;
            }
          }

          if (spec.platform === 'WhatsApp') {
            const cleanPhone = spec.handle.replace(/[^0-9+]/g, '').replace(/^\+/, '');
            const waTitle =
              html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim() ||
              html.match(/<title>([^<]+)<\/title>/i)?.[1]?.trim();
            const waDesc = html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim();
            const ogImg = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim();
            const waLoc = extractPublicLocationFromProfileHtml(html, waDesc);
            directResolved.push({
              platform: 'WhatsApp',
              category: 'Chat',
              status: 'found',
              url: spec.url,
              handle: `+${cleanPhone || spec.handle}`,
              displayName: waTitle?.replace(/Share on WhatsApp/i, '')?.trim() || `WhatsApp (+${cleanPhone || spec.handle})`,
              bio: waDesc || undefined,
              avatarUrl: ogImg && ogImg.startsWith('http') ? ogImg : undefined,
              summary: waDesc || `WhatsApp contact link for +${cleanPhone || spec.handle}`,
              provider: 'Direct Probe',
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
                Handle: `+${cleanPhone || spec.handle}`,
                WhatsAppLink: spec.url,
                ...(waLoc ? {Location: waLoc.locationLabel} : {}),
              },
            });
            return;
          }

          if (spec.platform === 'TikTok') {
            const rehydMatch = fullHtml.match(
              /<script\s+id=["']__UNIVERSAL_DATA_FOR_REHYDRATION__["'][^>]*>([\s\S]*?)<\/script>/i
            );
            if (rehydMatch?.[1]) {
              try {
                const payload = JSON.parse(rehydMatch[1]) as {
                  __DEFAULT_SCOPE__?: {
                    'webapp.user-detail'?: {
                      statusCode?: number;
                      userInfo?: {
                        user?: {uniqueId?: string; nickname?: string; signature?: string; avatarLarger?: string; avatarMedium?: string};
                        stats?: {followerCount?: number; followingCount?: number; heartCount?: number; videoCount?: number};
                      };
                    };
                  };
                };
                const detail = payload?.__DEFAULT_SCOPE__?.['webapp.user-detail'];
                const u = detail?.userInfo?.user;
                if (u?.uniqueId) {
                  const bio = u.signature?.trim() || undefined;
                  const ttLoc = extractPublicLocationFromProfileHtml(html, bio);
                  directResolved.push({
                    platform: 'TikTok',
                    category: 'Video',
                    status: 'found',
                    url: `https://www.tiktok.com/@${encodeURIComponent(u.uniqueId)}`,
                    handle: `@${u.uniqueId}`,
                    displayName: u.nickname || `@${u.uniqueId}`,
                    bio,
                    avatarUrl: u.avatarLarger || u.avatarMedium || undefined,
                    summary: [u.nickname, detail?.userInfo?.stats?.followerCount !== undefined ? `${detail.userInfo.stats.followerCount} followers` : '', bio].filter(Boolean).join(' · ') || `Active TikTok (@${u.uniqueId})`,
                    provider: 'Direct Profile Telemetry',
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
                      Handle: `@${u.uniqueId}`,
                      ...(u.nickname ? {Name: u.nickname} : {}),
                      ...(detail?.userInfo?.stats?.followerCount !== undefined ? {Followers: detail.userInfo.stats.followerCount} : {}),
                      ...(detail?.userInfo?.stats?.followingCount !== undefined ? {Following: detail.userInfo.stats.followingCount} : {}),
                      ...(ttLoc ? {Location: ttLoc.locationLabel} : {}),
                      ...(bio ? {Bio: bio.slice(0, 240)} : {}),
                    },
                  });
                  return;
                }
                if (detail?.statusCode === 10221 || detail?.statusCode === 10202) {
                  directResolved.push({
                    platform: 'TikTok',
                    category: 'Video',
                    status: 'not_found',
                    handle: `@${spec.handle}`,
                    url: spec.url,
                    provider: 'Direct Profile Telemetry',
                  });
                  return;
                }
              } catch {
                // fallback
              }
            }
          }

          const rawOgTitle = html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']{2,220})["']/i)?.[1]?.trim();
          const rawOgDesc =
            html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']{2,400})["']/i)?.[1]?.trim() ||
            html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']{2,400})["']/i)?.[1]?.trim();
          const ogImg = html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim();

          const ogTitle = rawOgTitle?.replace(/&#064;/g, '@').replace(/&#x2022;|&bull;/g, '•').replace(/&amp;/g, '&');
          const ogDesc = rawOgDesc?.replace(/&#064;/g, '@').replace(/&#x2022;|&bull;/g, '•').replace(/&amp;/g, '&');

          if (spec.platform === 'Threads' && (!ogTitle || /^threads(\s*[•|·-]\s*log\s*in)?$/i.test(ogTitle))) {
            directResolved.push({
              platform: 'Threads',
              category: 'Social',
              status: 'not_found',
              handle: `@${spec.handle}`,
              url: spec.url,
              provider: 'Direct Probe',
            });
            return;
          }

          const handleLower = spec.handle.toLowerCase();
          const notBlockedWall = !isGenericPlatformWall(spec.platform, ogTitle, ogDesc);
          const matchesHandleOrTitle =
            Boolean(ogTitle && ogTitle.toLowerCase().includes(handleLower)) ||
            Boolean(ogDesc && ogDesc.toLowerCase().includes(handleLower)) ||
            (spec.platform === 'YouTube' && Boolean(ogTitle && !/^youtube$/i.test(ogTitle))) ||
            (spec.platform === 'Threads' && Boolean(ogTitle && notBlockedWall));

          if (notBlockedWall && matchesHandleOrTitle) {
            const cleanDisplay = ogTitle
              ?.replace(/\s*\(@[^)]+\).*$/i, '')
              .replace(/\s*[-|•]\s*(Instagram|YouTube|Threads|Facebook|TikTok|X).*$/i, '')
              .trim();
            const extractedLoc = extractPublicLocationFromProfileHtml(html, ogDesc);
            directResolved.push({
              platform: spec.platform,
              category: spec.category,
              status: 'found',
              url: spec.url,
              handle: `@${spec.handle}`,
              displayName: cleanDisplay || ogTitle,
              bio: ogDesc || undefined,
              avatarUrl: ogImg && ogImg.startsWith('http') ? ogImg : undefined,
              summary: ogDesc || ogTitle || `@${spec.handle} on ${spec.platform}`,
              provider: 'Direct Metadata Probe',
              ...(extractedLoc
                ? {
                    locationLabel: extractedLoc.locationLabel,
                    locationSource: extractedLoc.locationSource,
                    locationPrecision: extractedLoc.locationPrecision,
                    ...(extractedLoc.latitude !== undefined ? {latitude: extractedLoc.latitude} : {}),
                    ...(extractedLoc.longitude !== undefined ? {longitude: extractedLoc.longitude} : {}),
                  }
                : {locationPrecision: 'private' as const}),
              metadata: {
                Handle: `@${spec.handle}`,
                ...(cleanDisplay ? {Name: cleanDisplay} : {}),
                ...(extractedLoc ? {Location: extractedLoc.locationLabel} : {}),
                ...(ogDesc ? {Bio: ogDesc.slice(0, 260)} : {}),
              },
            });
            return;
          }
        }

        // Meta cross-verification: Instagram & Threads share unified handle namespaces
        if (spec.platform === 'Instagram') {
          try {
            const thRes = await fetch(`https://www.threads.net/@${encodeURIComponent(spec.handle)}`, {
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
                directResolved.push({
                  platform: 'Instagram',
                  category: 'Social',
                  status: 'found',
                  url: spec.url,
                  handle: `@${spec.handle}`,
                  displayName: cleanName || `@${spec.handle}`,
                  avatarUrl: thImg && thImg.startsWith('http') ? thImg : undefined,
                  summary: `Active Meta/Instagram handle verified via linked Threads profile (${cleanName || `@${spec.handle}`}). Click Open Instagram to inspect directly.`,
                  provider: 'Meta Threads Cross-Verification',
                  associatedFrom: `Threads (@${spec.handle})`,
                  locationPrecision: 'private',
                  metadata: {
                    Handle: `@${spec.handle}`,
                    ...(cleanName ? {Name: cleanName} : {}),
                    ...(thDesc ? {MetaThreads: thDesc.slice(0, 180)} : {}),
                  },
                });
                return;
              }
            }
          } catch {
            // fall through to unresolved
          }
        }

        // Blocked by login wall or inconclusive HTTP response -> pass to grounded verification
        unresolvedSpecs.push(spec);
      } catch {
        unresolvedSpecs.push(spec);
      }
    })
  );

  // Attempt grounded search enrichment for login-walled handles; never mislabel login-walled platforms as 'not_found'
  if (unresolvedSpecs.length > 0 && verifyBlockedViaSearchFn) {
    try {
      const groundedResults = await verifyBlockedViaSearchFn(unresolvedSpecs);
      const groundedMap = new Map<string, PlatformPresence>();
      for (const g of groundedResults) {
        groundedMap.set(`${g.platform.toLowerCase()}:${(g.handle || '').replace(/^@/, '').toLowerCase()}`, g);
      }
      for (const spec of unresolvedSpecs) {
        const key = `${spec.platform.toLowerCase()}:${spec.handle.toLowerCase()}`;
        const matched =
          groundedMap.get(key) ||
          groundedResults.find((g) => g.platform.toLowerCase() === spec.platform.toLowerCase() && g.status === 'found');
        if (matched && matched.status === 'found') {
          directResolved.push(matched);
        } else {
          directResolved.push({
            platform: spec.platform,
            category: spec.category,
            status: 'rate_limited',
            handle: `@${spec.handle}`,
            url: spec.url,
            summary: `${spec.platform} gated this check behind a login wall — click Open ${spec.platform} to view @${spec.handle} directly`,
            provider: 'Direct Probe',
          });
        }
      }
    } catch {
      for (const spec of unresolvedSpecs) {
        directResolved.push({
          platform: spec.platform,
          category: spec.category,
          status: 'rate_limited',
          handle: `@${spec.handle}`,
          url: spec.url,
          summary: `${spec.platform} gated this check behind a login wall — click Open ${spec.platform} to view @${spec.handle} directly`,
          provider: 'Direct Probe',
        });
      }
    }
  } else {
    for (const spec of unresolvedSpecs) {
      directResolved.push({
        platform: spec.platform,
        category: spec.category,
        status: 'rate_limited',
        handle: `@${spec.handle}`,
        url: spec.url,
        summary: `${spec.platform} gated this check behind a login wall — click Open ${spec.platform} to view @${spec.handle} directly`,
        provider: 'Direct Probe',
      });
    }
  }

  return directResolved;
}

// ============================================================================
// Autonomous Multi-Hop Enrichment & IOC Correlation
// ============================================================================
export interface AutonomousPivotContext {
  target: string;
  detectedType: TargetType;
  hints?: SearchTargetHints;
  dns?: InvestigationResult['dns'];
  rdap?: RdapSummary;
  geoIp?: GeoIpSummary;
  ipOsint?: IpOsintIntel;
  subdomains?: InvestigationResult['subdomains'];
  usernameChecks?: PlatformPresence[];
  discoveredSites?: DiscoveredSiteMatch[];
  emailIntel?: InvestigationResult['emailIntel'];
  hashIntel?: InvestigationResult['hashIntel'];
  macIntel?: InvestigationResult['macIntel'];
  lookupGeoIpFn: (ip: string) => Promise<GeoIpSummary | undefined>;
  lookupRdapIpFn: (ip: string) => Promise<RdapSummary | undefined>;
  lookupIpOsintFn: (ip: string, geoIp?: GeoIpSummary) => Promise<IpOsintIntel | undefined>;
  lookupDomainDnsFn: (domain: string) => Promise<InvestigationResult['dns']>;
  lookupRdapDomainFn: (domain: string) => Promise<RdapSummary | undefined>;
  lookupUsernamePlatformsFn: (username: string) => Promise<PlatformPresence[]>;
  verifySocialSpecsFn?: (specs: ParsedMetaHandleSpec[]) => Promise<PlatformPresence[]>;
  isPrivateOrReservedIpFn: (ip: string) => boolean;
}

export async function executeAutonomousPivots(ctx: AutonomousPivotContext): Promise<{
  autonomousLog: AutonomousHopStep[];
  geoIp?: GeoIpSummary;
  rdap?: RdapSummary;
  ipOsint?: IpOsintIntel;
  dns?: InvestigationResult['dns'];
  usernameChecks?: PlatformPresence[];
  threatIntel: ThreatIntelFeedReport;
}> {
  const autonomousLog: AutonomousHopStep[] = [];
  let hopNum = 1;

  let geoIp = ctx.geoIp;
  let rdap = ctx.rdap;
  let ipOsint = ctx.ipOsint;
  let dns = ctx.dns;
  let usernameChecks = ctx.usernameChecks ? [...ctx.usernameChecks] : undefined;

  autonomousLog.push({
    hop: hopNum++,
    action: 'Primary Target Intake & Telemetry Resolution',
    target: ctx.target,
    targetType: ctx.detectedType,
    outcome: 'resolved',
    findings: `Classified target as ${ctx.detectedType.toUpperCase()} and collected baseline registry/platform intelligence.`,
  });

  // Hop A: If user supplied a Known IP Address in Advanced Filters when searching a person/username/domain
  const hintIp = ctx.hints?.ipAddress?.trim();
  if (hintIp && net.isIP(hintIp) !== 0 && !ctx.isPrivateOrReservedIpFn(hintIp) && hintIp !== ctx.target) {
    try {
      const [hGeo, hRdap] = await Promise.all([
        ctx.lookupGeoIpFn(hintIp),
        ctx.lookupRdapIpFn(hintIp),
      ]);
      const hOsint = await ctx.lookupIpOsintFn(hintIp, hGeo);
      if (!geoIp) geoIp = hGeo;
      if (!rdap) rdap = hRdap;
      if (!ipOsint) ipOsint = hOsint;
      autonomousLog.push({
        hop: hopNum++,
        action: 'Filter IP Infrastructure Fusion',
        target: hintIp,
        targetType: 'ip',
        outcome: 'resolved',
        findings: [
          hGeo?.city && hGeo?.country ? `${hGeo.city}, ${hGeo.country}` : '',
          hGeo?.org || hGeo?.asn || '',
          hOsint && hOsint.openPorts.length > 0 ? `${hOsint.openPorts.length} open port(s)` : '',
        ]
          .filter(Boolean)
          .join(' · ') || `Resolved IP telemetry for ${hintIp}.`,
      });
    } catch {
      autonomousLog.push({
        hop: hopNum++,
        action: 'Filter IP Infrastructure Fusion',
        target: hintIp,
        targetType: 'ip',
        outcome: 'no_new_data',
        findings: `Public lookup for ${hintIp} returned no additional records.`,
      });
    }
  }

  // Hop B: Meta & Cross-Platform Username Probes from Advanced Filters & Preferred Site Filter
  const metaProbeEntries = [...(ctx.hints?.metaUsernames ?? [])];
  if (ctx.hints?.preferredSite && ctx.detectedType === 'username') {
    const cleanTargetHandle = ctx.target.replace(/^@+/, '').replace(/\s+/g, '').replace(/[^a-zA-Z0-9._-]/g, '');
    const siteKey = ctx.hints.preferredSite.toLowerCase().replace(/^www\./, '').replace(/\.(com|net|org|app|tv|me|io)$/i, '');
    if (cleanTargetHandle && META_PLATFORM_TEMPLATES[siteKey]) {
      metaProbeEntries.push(`${siteKey}:${cleanTargetHandle}`);
    }
  }
  if (metaProbeEntries.length > 0) {
    const metaSpecs = parseMetaUsernameSpecs(metaProbeEntries);
    if (metaSpecs.length > 0) {
      const probed = await probeMetaPlatformSpecs(metaSpecs, ctx.verifySocialSpecsFn);
      const merged = [...(usernameChecks ?? [])];
      for (const item of probed) {
        if (item.status === 'found') {
          item.matchConfidence = 'corroborated';
        }
        const idx = merged.findIndex(
          (u) => u.platform.toLowerCase() === item.platform.toLowerCase() && u.url.toLowerCase() === item.url.toLowerCase()
        );
        if (idx >= 0) {
          if (item.status === 'found' || merged[idx].status !== 'found') {
            merged[idx] = item;
          }
        } else {
          merged.unshift(item);
        }
      }
      usernameChecks = merged;
      const foundCount = probed.filter((p) => p.status === 'found').length;
      autonomousLog.push({
        hop: hopNum++,
        action: 'Meta & Cross-Platform Account Verification',
        target: metaSpecs.map((s) => `${s.platform}:@${s.handle}`).slice(0, 4).join(', '),
        targetType: 'username',
        outcome: foundCount > 0 ? 'resolved' : 'no_new_data',
        findings: `Verified ${probed.length} specified account(s) in-app; ${foundCount} confirmed live.`,
      });
    }
  }

  // Hop C: Autonomous Auto-Pilot Pivot from Person/Username -> Discovered Official Domain -> DNS/RDAP/IP
  const isAutoPilot = ctx.hints?.autoPilot !== false;
  if (isAutoPilot && ctx.detectedType === 'username' && !dns && ctx.discoveredSites && ctx.discoveredSites.length > 0) {
    const primarySite = ctx.discoveredSites[0];
    try {
      const [siteDns, siteRdap, siteGeo] = await Promise.all([
        ctx.lookupDomainDnsFn(primarySite.domain),
        ctx.lookupRdapDomainFn(primarySite.domain),
        !geoIp && primarySite.ip && !ctx.isPrivateOrReservedIpFn(primarySite.ip)
          ? ctx.lookupGeoIpFn(primarySite.ip)
          : Promise.resolve(undefined),
      ]);
      dns = siteDns;
      if (!rdap) rdap = siteRdap;
      if (!geoIp && siteGeo) {
        geoIp = siteGeo;
        if (!ipOsint) {
          ipOsint = await ctx.lookupIpOsintFn(siteGeo.ip, siteGeo);
        }
      }
      autonomousLog.push({
        hop: hopNum++,
        action: 'Autonomous Website Infrastructure Pivot',
        target: primarySite.domain,
        targetType: 'domain',
        outcome: 'resolved',
        findings: `Resolved linked official site ${primarySite.domain} (${primarySite.ip}) with ${siteDns?.records.length ?? 0} DNS records.`,
      });
    } catch {
      autonomousLog.push({
        hop: hopNum++,
        action: 'Autonomous Website Infrastructure Pivot',
        target: primarySite.domain,
        targetType: 'domain',
        outcome: 'no_new_data',
        findings: `Attempted pivot to ${primarySite.domain}.`,
      });
    }
  }

  // Hop D: Autonomous Email -> Local-part handle sweep if not populated
  if (isAutoPilot && ctx.detectedType === 'email' && ctx.emailIntel && (!usernameChecks || usernameChecks.length === 0)) {
    const local = ctx.emailIntel.localPart;
    if (/^[a-zA-Z0-9._-]{2,39}$/.test(local)) {
      const checks = await ctx.lookupUsernamePlatformsFn(local);
      usernameChecks = checks;
      const found = checks.filter((c) => c.status === 'found').length;
      autonomousLog.push({
        hop: hopNum++,
        action: 'Autonomous Email Handle Correlation',
        target: local,
        targetType: 'username',
        outcome: found > 0 ? 'resolved' : 'no_new_data',
        findings: `Scanned email handle "${local}" across social & developer platforms (${found} verified matches).`,
      });
    }
  }

  // Hop E: Live Malware Repository & Threat Intelligence Feed Correlation across ALL collected IOCs
  const ips: string[] = [];
  const domains: string[] = [];
  const urls: string[] = [];
  const hashes: string[] = [];
  const cves: string[] = [];

  if (ctx.detectedType === 'ip') ips.push(ctx.target);
  if (hintIp && net.isIP(hintIp) !== 0 && !ctx.isPrivateOrReservedIpFn(hintIp)) ips.push(hintIp);
  if (geoIp?.ip && !ctx.isPrivateOrReservedIpFn(geoIp.ip)) ips.push(geoIp.ip);
  for (const rec of dns?.records ?? []) {
    if ((rec.type === 'A' || rec.type === 'AAAA') && net.isIP(rec.data) !== 0 && !ctx.isPrivateOrReservedIpFn(rec.data)) {
      ips.push(rec.data);
    }
  }
  for (const mxIp of ctx.emailIntel?.mxIps ?? []) {
    if (net.isIP(mxIp.ip) !== 0 && !ctx.isPrivateOrReservedIpFn(mxIp.ip)) ips.push(mxIp.ip);
  }
  for (const ds of ctx.discoveredSites ?? []) {
    if (ds.domain) domains.push(ds.domain);
    if (ds.ip && net.isIP(ds.ip) !== 0 && !ctx.isPrivateOrReservedIpFn(ds.ip)) ips.push(ds.ip);
  }
  for (const mIp of ctx.macIntel?.linkedPublicIps ?? []) {
    if (net.isIP(mIp.ip) !== 0 && !ctx.isPrivateOrReservedIpFn(mIp.ip)) ips.push(mIp.ip);
  }

  if (ctx.detectedType === 'domain') domains.push(ctx.target);
  if (ctx.detectedType === 'url') {
    urls.push(ctx.target);
    try {
      domains.push(new URL(ctx.target).hostname);
    } catch {
      // ignore invalid
    }
  }
  if (ctx.emailIntel?.domain) domains.push(ctx.emailIntel.domain);
  if (ctx.hints?.preferredSite && ctx.hints.preferredSite.includes('.')) {
    domains.push(ctx.hints.preferredSite);
  }
  for (const sub of (ctx.subdomains ?? []).slice(0, 8)) {
    domains.push(sub.hostname);
  }

  if (ctx.detectedType === 'hash' || ctx.hashIntel?.hash) {
    hashes.push(ctx.hashIntel?.hash || ctx.target);
  }
  for (const v of ipOsint?.vulns ?? []) {
    cves.push(v);
  }

  const threatIntel = await correlateIocsWithThreatFeeds({ips, domains, urls, hashes, cves});

  autonomousLog.push({
    hop: hopNum++,
    action: 'Live Threat Intel & Malware Repository Sweep',
    target: `${threatIntel.correlatedIocs.length} observable(s)`,
    targetType: ctx.detectedType,
    outcome: threatIntel.matches.length > 0 ? 'resolved' : 'no_new_data',
    findings:
      threatIntel.matches.length > 0
        ? `ALERT: ${threatIntel.matches.length} threat match(es) across ${threatIntel.feedsChecked.filter((f) => f.status !== 'unavailable').length} live repositories (${threatIntel.activeMalwareMatches} malware/C2, ${threatIntel.cisaKevMatches} CISA KEV).`
        : `Correlated ${threatIntel.correlatedIocs.length} observable(s) across ${threatIntel.feedsChecked.filter((f) => f.status !== 'unavailable').length} live feeds — 0 malicious hits.`,
  });

  return {
    autonomousLog,
    geoIp,
    rdap,
    ipOsint,
    dns,
    usernameChecks,
    threatIntel,
  };
}

// ============================================================================
// Face Photo Hint Ingestion Helper
// ============================================================================
export async function ingestHintFacePhoto(params: {
  facePhoto: NonNullable<SearchTargetHints['facePhoto']>;
  analyzeUploadedFileFn: (args: {fileName: string; mimeType: string; buffer: Buffer}) => Promise<FileAnalysisResult>;
}): Promise<{
  faceIntel: FaceCorrelationBundle;
  derivedTarget?: string;
  derivedLocation?: string;
  portraits: SubjectPortrait[];
  discoveredMatches: PlatformPresence[];
}> {
  const {facePhoto, analyzeUploadedFileFn} = params;
  const cleanedB64 = facePhoto.dataBase64.replace(/^data:[^;]+;base64,/, '');
  const buffer = Buffer.from(cleanedB64, 'base64');
  if (buffer.length === 0 || buffer.length > 10 * 1024 * 1024) {
    throw new Error('Uploaded face photo must be between 1 byte and 10 MB.');
  }

  const allowedMime = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif']);
  const mimeType = allowedMime.has(facePhoto.mimeType.toLowerCase())
    ? facePhoto.mimeType.toLowerCase()
    : 'image/jpeg';
  const fileName = facePhoto.fileName ? facePhoto.fileName.slice(0, 140) : 'face-query.jpg';

  const analysis = await analyzeUploadedFileFn({fileName, mimeType, buffer});

  const faces = analysis.faceRecognition?.faces ?? [];
  const pHash = analysis.faceRecognition?.visualPerceptualHash ?? '';
  const allLocationClues = analysis.locationClues ?? [];
  const landmarkClues = analysis.landmarkClues ?? [];
  const exifLocation =
    allLocationClues.find((c) => c.signalType === 'exif_geotag') ??
    allLocationClues.find((c) => typeof c.lat === 'number' && typeof c.lng === 'number') ??
    allLocationClues[0];
  const deviceClues = analysis.deviceClues ?? [];

  const portraits: SubjectPortrait[] = [];
  const discoveredMatches: PlatformPresence[] = [];
  let derivedTarget: string | undefined;

  // Prefer high-confidence extracted name/username from image/face web matches
  const nonHashTargets = analysis.targets.filter((t) => t.type !== 'hash');
  if (nonHashTargets.length > 0) {
    derivedTarget = nonHashTargets[0].value;
  }

  for (const face of faces) {
    for (const match of face.pulledResults ?? []) {
      if (!derivedTarget && match.pivotTarget) {
        derivedTarget = match.pivotTarget;
      }
      if (match.thumbnailUrl) {
        portraits.push({
          source: `Face Match · ${match.source}`,
          url: match.thumbnailUrl,
          label: match.title,
        });
      }
      if (match.url && /^https?:\/\//i.test(match.url)) {
        const platMatch = match.url.match(/https?:\/\/(?:www\.)?([^/]+)/i)?.[1] ?? match.source;
        discoveredMatches.push({
          platform: match.source || platMatch,
          category: /github|dev/i.test(match.url) ? 'Developer' : 'Social',
          status: 'found',
          url: match.url,
          displayName: match.title,
          bio: match.snippet,
          avatarUrl: match.thumbnailUrl,
          summary: match.snippet || match.title,
          provider: 'Integrated Face Search',
          associatedFrom: `Visual Subject Match (${fileName})`,
        });
      }
    }
  }

  return {
    faceIntel: {
      summary: analysis.summary,
      visualPerceptualHash: pHash,
      faces,
      exifLocation,
      geotagStatus: analysis.geotagStatus,
      captureTimestamp: analysis.captureTimestamp,
      landmarkClues: landmarkClues.length > 0 ? landmarkClues : undefined,
      allLocationClues: allLocationClues.length > 0 ? allLocationClues : undefined,
      deviceClues,
      extractedTargets: analysis.targets,
    },
    derivedTarget,
    derivedLocation:
      exifLocation?.label ||
      (landmarkClues[0]
        ? [landmarkClues[0].landmark, landmarkClues[0].regionOrCountry].filter(Boolean).join(', ')
        : undefined),
    portraits,
    discoveredMatches,
  };
}

// ============================================================================
// Graph & Entity Threat IOC Decorators
// ============================================================================
export function appendThreatIntelToEntitiesAndGraph(params: {
  threatIntel?: ThreatIntelFeedReport;
  entities: InvestigationEntity[];
  nodes: MultiHopNode[];
  links: Array<{source: string; target: string; relation: string}>;
  nexusEdges: NexusEdgeEvidence[];
  target: string;
}) {
  const {threatIntel, entities, nodes, links, nexusEdges, target} = params;
  if (!threatIntel || threatIntel.matches.length === 0) return;

  const rootId = `target:${target}`;
  const seenEntityIds = new Set(entities.map((e) => e.id));
  const seenNodeIds = new Set(nodes.map((n) => n.id));

  for (const match of threatIntel.matches.slice(0, 12)) {
    const eid = `ioc:${match.feedSource}:${match.ioc}`;
    const label = match.malwareFamily ? `${match.ioc} (${match.malwareFamily})` : match.ioc;
    if (!seenEntityIds.has(eid)) {
      seenEntityIds.add(eid);
      entities.push({
        id: eid,
        label,
        type: 'threat_ioc',
        relation: `${match.feedSource} · ${match.threatType}`,
        pivotable: match.iocType === 'ip' || match.iocType === 'domain' || match.iocType === 'hash',
        pivotType:
          match.iocType === 'ip'
            ? 'ip'
            : match.iocType === 'domain'
              ? 'domain'
              : match.iocType === 'hash'
                ? 'hash'
                : undefined,
        metadata: `Confidence ${match.confidence}%${match.tags.length > 0 ? ` · ${match.tags.slice(0, 3).join(', ')}` : ''}`,
        evidenceSource: match.feedSource,
        evidenceUrl: match.referenceUrl,
        reliabilityTier: 'A1',
      });
    }

    if (!seenNodeIds.has(eid)) {
      seenNodeIds.add(eid);
      nodes.push({
        id: eid,
        label,
        type: 'threat_ioc',
        hopDepth: 2,
        relation: `${match.feedSource} (${match.severity.toUpperCase()})`,
        confidence: match.confidence,
      });
      if (!links.some((l) => l.source === rootId && l.target === eid)) {
        links.push({
          source: rootId,
          target: eid,
          relation: match.threatType,
        });
      }
      nexusEdges.push({
        source: rootId,
        target: eid,
        relation: match.threatType,
        evidenceSource: match.feedSource,
        evidenceSnippet: match.details || `Matched in ${match.feedSource} (${match.confidence}% confidence)`,
        evidenceUrl: match.referenceUrl,
        reliabilityTier: 'A1',
        confidence: match.confidence,
      });
    }
  }
}
