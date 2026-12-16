import crypto from 'node:crypto';
import type {
  ActivityAlertEvent,
  ActivitySnapshot,
  ActivityWatchCheckResponse,
  ActivityWatchTarget,
} from '../src/types/osint.ts';

const PROBE_TIMEOUT_MS = 5500;
const RECENT_ONLINE_WINDOW_MS = 15 * 60 * 1000;

function sha256Short(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex').slice(0, 24);
}

function sanitizeHandle(raw: string): string {
  return raw.trim().replace(/^@+/, '').replace(/[^a-zA-Z0-9._\-+]/g, '').slice(0, 64);
}

function decodeHtmlEntities(str: string): string {
  return str
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : '';
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const code = Number.parseInt(dec, 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : '';
    });
}

function extractMetaContent(html: string, key: string): string {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re1 = new RegExp(
    `<meta[^>]+(?:property|name)=["']${escaped}["'][^>]+content=["']([^"']*)["']`,
    'i'
  );
  const re2 = new RegExp(
    `<meta[^>]+content=["']([^"']*)["'][^>]+(?:property|name)=["']${escaped}["']`,
    'i'
  );
  const match = html.match(re1) || html.match(re2);
  return match?.[1] ? decodeHtmlEntities(match[1].trim()) : '';
}

function extractHtmlTitle(html: string): string {
  const m = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  return m?.[1] ? decodeHtmlEntities(m[1].replace(/\s+/g, ' ').trim()) : '';
}

function normalizeIsoTimestamp(value: string | number | undefined): string | undefined {
  if (value === undefined || value === null || value === '') return undefined;
  const ms = typeof value === 'number' ? value : Date.parse(String(value));
  if (!Number.isFinite(ms) || ms <= 0) return undefined;
  return new Date(ms).toISOString();
}

function isRecentIso(iso?: string): boolean {
  if (!iso) return false;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) && Date.now() - ms <= RECENT_ONLINE_WINDOW_MS;
}

function normalizePlatformKey(platform: string, url: string): string {
  const combined = `${platform} ${url}`.toLowerCase();
  if (combined.includes('instagram')) return 'instagram';
  if (combined.includes('threads')) return 'threads';
  if (combined.includes('facebook') || combined.includes('fb.com')) return 'facebook';
  if (combined.includes('tiktok')) return 'tiktok';
  if (combined.includes('github')) return 'github';
  if (combined.includes('reddit')) return 'reddit';
  if (combined.includes('bsky') || combined.includes('bluesky')) return 'bluesky';
  if (combined.includes('t.me') || combined.includes('telegram')) return 'telegram';
  if (combined.includes('youtube') || combined.includes('youtu.be')) return 'youtube';
  if (combined.includes('mastodon') || combined.includes('fosstodon')) return 'mastodon';
  if (combined.includes('lichess')) return 'lichess';
  if (combined.includes('chess.com')) return 'chess';
  if (combined.includes('hackernews') || combined.includes('ycombinator')) return 'hackernews';
  if (combined.includes('medium')) return 'medium';
  if (combined.includes('twitch')) return 'twitch';
  if (combined.includes('x.com') || combined.includes('twitter') || platform.toLowerCase() === 'x') return 'x';
  return 'unsupported';
}

function buildAllowlistedUrl(platformKey: string, handle: string, rawUrl: string): string | null {
  switch (platformKey) {
    case 'instagram':
      return `https://www.instagram.com/${encodeURIComponent(handle)}/`;
    case 'threads':
      return `https://www.threads.net/@${encodeURIComponent(handle)}`;
    case 'facebook':
      return `https://www.facebook.com/${encodeURIComponent(handle)}`;
    case 'tiktok':
      return `https://www.tiktok.com/@${encodeURIComponent(handle)}`;
    case 'github':
      return `https://github.com/${encodeURIComponent(handle)}`;
    case 'reddit':
      return `https://www.reddit.com/user/${encodeURIComponent(handle)}`;
    case 'bluesky': {
      const actor = handle.includes('.') ? handle : `${handle}.bsky.social`;
      return `https://bsky.app/profile/${encodeURIComponent(actor)}`;
    }
    case 'telegram':
      return `https://t.me/s/${encodeURIComponent(handle)}`;
    case 'youtube':
      return `https://www.youtube.com/@${encodeURIComponent(handle)}`;
    case 'mastodon': {
      // Allow mastodon.social by default or safe HTTPS instance extracted from known profile URL
      try {
        const parsed = new URL(rawUrl);
        if (parsed.protocol === 'https:' && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(parsed.hostname)) {
          return `https://${parsed.hostname}/@${encodeURIComponent(handle)}`;
        }
      } catch {
        // fallback
      }
      return `https://mastodon.social/@${encodeURIComponent(handle)}`;
    }
    case 'lichess':
      return `https://lichess.org/@/${encodeURIComponent(handle)}`;
    case 'chess':
      return `https://www.chess.com/member/${encodeURIComponent(handle)}`;
    case 'hackernews':
      return `https://news.ycombinator.com/user?id=${encodeURIComponent(handle)}`;
    case 'medium':
      return `https://medium.com/@${encodeURIComponent(handle)}`;
    case 'twitch':
      return `https://www.twitch.tv/${encodeURIComponent(handle)}`;
    case 'x':
      return `https://x.com/${encodeURIComponent(handle)}`;
    default:
      return null;
  }
}

async function probePublicActivityTarget(target: ActivityWatchTarget): Promise<ActivitySnapshot> {
  const checkedAt = new Date().toISOString();
  const handle = sanitizeHandle(target.handle);
  const key = normalizePlatformKey(target.platform, target.url);
  const safeUrl = buildAllowlistedUrl(key, handle, target.url);

  if (!handle || !safeUrl || key === 'unsupported') {
    return {
      targetId: target.id,
      platform: target.platform,
      handle: target.handle,
      url: target.url,
      checkedAt,
      probeStatus: 'unsupported',
      signalMethod: 'Unsupported platform for passive polling',
      fingerprint: 'unsupported',
      onlineState: 'unknown',
    };
  }

  try {
    // 1. GitHub Public Events API (exact public action timestamps)
    if (key === 'github') {
      const [userRes, evRes] = await Promise.all([
        fetch(`https://api.github.com/users/${encodeURIComponent(handle)}`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0', Accept: 'application/vnd.github+json'},
          signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
        }),
        fetch(`https://api.github.com/users/${encodeURIComponent(handle)}/events/public?per_page=3`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0', Accept: 'application/vnd.github+json'},
          signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
        }),
      ]);

      if (userRes.status === 404) {
        return {
          targetId: target.id,
          platform: 'GitHub',
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'not_found',
          signalMethod: 'GitHub Public Events API',
          fingerprint: 'not_found',
          onlineState: 'unknown',
        };
      }
      if (!userRes.ok) {
        return {
          targetId: target.id,
          platform: 'GitHub',
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'rate_limited',
          signalMethod: 'GitHub Public Events API',
          fingerprint: 'rate_limited',
          onlineState: 'unknown',
        };
      }

      const userJson = (await userRes.json()) as {
        public_repos?: number;
        followers?: number;
        following?: number;
        bio?: string;
        updated_at?: string;
      };
      const events = evRes.ok
        ? ((await evRes.json()) as Array<{type?: string; created_at?: string; repo?: {name?: string}}>)
        : [];
      const newest = Array.isArray(events) && events.length > 0 ? events[0] : undefined;
      const latestActivityAt = normalizeIsoTimestamp(newest?.created_at || userJson.updated_at);
      const latestActivityLabel = newest?.type
        ? `${newest.type.replace(/Event$/, '')}${newest.repo?.name ? ` on ${newest.repo.name}` : ''}`
        : 'Profile metadata update';
      const statsSummary = `${userJson.public_repos ?? 0} repos · ${userJson.followers ?? 0} followers · ${userJson.following ?? 0} following`;
      const fingerprint = sha256Short(
        JSON.stringify({latestActivityAt, latestActivityLabel, statsSummary, bio: userJson.bio ?? ''})
      );

      return {
        targetId: target.id,
        platform: 'GitHub',
        handle,
        url: safeUrl,
        checkedAt,
        probeStatus: 'accessible',
        signalMethod: 'GitHub Public Events API',
        fingerprint,
        latestActivityAt,
        latestActivityLabel,
        statsSummary,
        onlineState: isRecentIso(latestActivityAt) ? 'active_recently' : 'unknown',
      };
    }

    // 2. Bluesky Public AppView API
    if (key === 'bluesky') {
      const actor = handle.includes('.') ? handle : `${handle}.bsky.social`;
      const [profRes, feedRes] = await Promise.all([
        fetch(
          `https://public.api.bsky.app/xrpc/app.bsky.feed.getProfile?actor=${encodeURIComponent(actor)}`,
          {headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'}, signal: AbortSignal.timeout(PROBE_TIMEOUT_MS)}
        ),
        fetch(
          `https://public.api.bsky.app/xrpc/app.bsky.feed.getAuthorFeed?actor=${encodeURIComponent(actor)}&limit=2`,
          {headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'}, signal: AbortSignal.timeout(PROBE_TIMEOUT_MS)}
        ),
      ]);

      if (profRes.status === 400 || profRes.status === 404) {
        return {
          targetId: target.id,
          platform: 'Bluesky',
          handle: actor,
          url: safeUrl,
          checkedAt,
          probeStatus: 'not_found',
          signalMethod: 'Bluesky Public AppView API',
          fingerprint: 'not_found',
          onlineState: 'unknown',
        };
      }
      if (!profRes.ok) {
        return {
          targetId: target.id,
          platform: 'Bluesky',
          handle: actor,
          url: safeUrl,
          checkedAt,
          probeStatus: 'rate_limited',
          signalMethod: 'Bluesky Public AppView API',
          fingerprint: 'rate_limited',
          onlineState: 'unknown',
        };
      }

      const prof = (await profRes.json()) as {
        followersCount?: number;
        followsCount?: number;
        postsCount?: number;
        description?: string;
        displayName?: string;
      };
      const feed = feedRes.ok
        ? ((await feedRes.json()) as {feed?: Array<{post?: {indexedAt?: string; record?: {text?: string}}}>})
        : {feed: []};
      const latestPost = feed.feed?.[0]?.post;
      const latestActivityAt = normalizeIsoTimestamp(latestPost?.indexedAt);
      const latestText = latestPost?.record?.text?.slice(0, 72);
      const statsSummary = `${prof.postsCount ?? 0} posts · ${prof.followersCount ?? 0} followers · ${prof.followsCount ?? 0} following`;
      const fingerprint = sha256Short(
        JSON.stringify({latestActivityAt, statsSummary, displayName: prof.displayName, desc: prof.description})
      );

      return {
        targetId: target.id,
        platform: 'Bluesky',
        handle: actor,
        url: safeUrl,
        checkedAt,
        probeStatus: 'accessible',
        signalMethod: 'Bluesky Public AppView API',
        fingerprint,
        latestActivityAt,
        latestActivityLabel: latestText ? `Post: "${latestText}"` : 'Public profile snapshot',
        statsSummary,
        onlineState: isRecentIso(latestActivityAt) ? 'active_recently' : 'unknown',
      };
    }

    // 3. Reddit Public JSON Feed
    if (key === 'reddit') {
      const [aboutRes, overviewRes] = await Promise.all([
        fetch(`https://www.reddit.com/user/${encodeURIComponent(handle)}/about.json`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0 (passive OSINT)'},
          signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
        }),
        fetch(`https://www.reddit.com/user/${encodeURIComponent(handle)}/overview.json?limit=2`, {
          headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0 (passive OSINT)'},
          signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
        }),
      ]);

      if (aboutRes.status === 404) {
        return {
          targetId: target.id,
          platform: 'Reddit',
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'not_found',
          signalMethod: 'Reddit Public JSON Feed',
          fingerprint: 'not_found',
          onlineState: 'unknown',
        };
      }
      if (!aboutRes.ok) {
        return {
          targetId: target.id,
          platform: 'Reddit',
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'rate_limited',
          signalMethod: 'Reddit Public JSON Feed',
          fingerprint: 'rate_limited',
          onlineState: 'unknown',
        };
      }

      const aboutJson = (await aboutRes.json()) as {
        data?: {link_karma?: number; comment_karma?: number; total_karma?: number};
      };
      const overviewJson = overviewRes.ok
        ? ((await overviewRes.json()) as {
            data?: {children?: Array<{kind?: string; data?: {created_utc?: number; subreddit?: string}}>};
          })
        : {};
      const newestChild = overviewJson.data?.children?.[0];
      const createdUtc = newestChild?.data?.created_utc;
      const latestActivityAt = createdUtc ? normalizeIsoTimestamp(createdUtc * 1000) : undefined;
      const latestActivityLabel = newestChild?.data?.subreddit
        ? `${newestChild.kind === 't1' ? 'Comment' : 'Post'} in r/${newestChild.data.subreddit}`
        : 'Public karma / profile baseline';
      const statsSummary = `${aboutJson.data?.total_karma ?? (aboutJson.data?.link_karma ?? 0) + (aboutJson.data?.comment_karma ?? 0)} karma`;
      const fingerprint = sha256Short(
        JSON.stringify({latestActivityAt, latestActivityLabel, statsSummary})
      );

      return {
        targetId: target.id,
        platform: 'Reddit',
        handle,
        url: safeUrl,
        checkedAt,
        probeStatus: 'accessible',
        signalMethod: 'Reddit Public JSON Feed',
        fingerprint,
        latestActivityAt,
        latestActivityLabel,
        statsSummary,
        onlineState: isRecentIso(latestActivityAt) ? 'active_recently' : 'unknown',
      };
    }

    // 4. Lichess Public User API (official seenAt & playing telemetry)
    if (key === 'lichess') {
      const res = await fetch(`https://lichess.org/api/user/${encodeURIComponent(handle)}`, {
        headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0', Accept: 'application/json'},
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      if (res.status === 404) {
        return {
          targetId: target.id,
          platform: 'Lichess',
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'not_found',
          signalMethod: 'Lichess Official Public API',
          fingerprint: 'not_found',
          onlineState: 'unknown',
        };
      }
      if (!res.ok) {
        return {
          targetId: target.id,
          platform: 'Lichess',
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'rate_limited',
          signalMethod: 'Lichess Official Public API',
          fingerprint: 'rate_limited',
          onlineState: 'unknown',
        };
      }
      const data = (await res.json()) as {
        seenAt?: number;
        playing?: string;
        count?: {all?: number};
      };
      const latestActivityAt = normalizeIsoTimestamp(data.seenAt);
      const isPlaying = Boolean(data.playing);
      const statsSummary = `${data.count?.all ?? 0} total games`;
      const fingerprint = sha256Short(
        JSON.stringify({latestActivityAt, isPlaying, statsSummary})
      );

      return {
        targetId: target.id,
        platform: 'Lichess',
        handle,
        url: safeUrl,
        checkedAt,
        probeStatus: 'accessible',
        signalMethod: 'Lichess Official Public API (seenAt)',
        fingerprint,
        latestActivityAt,
        latestActivityLabel: isPlaying ? 'Currently playing a live game' : 'Last seen online timestamp',
        statsSummary,
        onlineState: isPlaying ? 'live_now' : isRecentIso(latestActivityAt) ? 'active_recently' : 'unknown',
      };
    }

    // 5. Chess.com Public Player API (official last_online timestamp)
    if (key === 'chess') {
      const res = await fetch(`https://api.chess.com/pub/player/${encodeURIComponent(handle.toLowerCase())}`, {
        headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      if (res.status === 404) {
        return {
          targetId: target.id,
          platform: 'Chess.com',
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'not_found',
          signalMethod: 'Chess.com Official Public API',
          fingerprint: 'not_found',
          onlineState: 'unknown',
        };
      }
      if (!res.ok) {
        return {
          targetId: target.id,
          platform: 'Chess.com',
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'rate_limited',
          signalMethod: 'Chess.com Official Public API',
          fingerprint: 'rate_limited',
          onlineState: 'unknown',
        };
      }
      const data = (await res.json()) as {last_online?: number; followers?: number; status?: string};
      const latestActivityAt = data.last_online ? normalizeIsoTimestamp(data.last_online * 1000) : undefined;
      const statsSummary = `${data.followers ?? 0} followers`;
      const fingerprint = sha256Short(JSON.stringify({latestActivityAt, statsSummary, status: data.status}));

      return {
        targetId: target.id,
        platform: 'Chess.com',
        handle,
        url: safeUrl,
        checkedAt,
        probeStatus: 'accessible',
        signalMethod: 'Chess.com Public Player API (last_online)',
        fingerprint,
        latestActivityAt,
        latestActivityLabel: 'Last online timestamp reported',
        statsSummary,
        onlineState: isRecentIso(latestActivityAt) ? 'active_recently' : 'unknown',
      };
    }

    // 6. Telegram Public Channel / Profile Preview (t.me/s/<handle>)
    if (key === 'telegram') {
      const res = await fetch(`https://t.me/s/${encodeURIComponent(handle)}`, {
        headers: {'User-Agent': 'Mozilla/5.0 (compatible; FindMeOSINT/1.0)'},
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      if (!res.ok) {
        return {
          targetId: target.id,
          platform: 'Telegram',
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'rate_limited',
          signalMethod: 'Telegram Public Web Preview',
          fingerprint: 'rate_limited',
          onlineState: 'unknown',
        };
      }
      const html = await res.text();
      const times = [...html.matchAll(/<time[^>]+datetime=["']([^"']+)["']/gi)].map((m) => m[1]);
      const latestActivityAt = times.length > 0 ? normalizeIsoTimestamp(times[times.length - 1]) : undefined;
      const subsMatch = html.match(/<div class="tgme_channel_info_counter">\s*<span class="counter_value">([^<]+)<\/span>\s*<span class="counter_type">([^<]+)<\/span>/i);
      const statsSummary = subsMatch ? `${subsMatch[1].trim()} ${subsMatch[2].trim()}` : undefined;
      const ogTitle = extractMetaContent(html, 'og:title');
      const ogDesc = extractMetaContent(html, 'og:description');
      const fingerprint = sha256Short(
        JSON.stringify({latestActivityAt, statsSummary, ogTitle, ogDesc, count: times.length})
      );

      return {
        targetId: target.id,
        platform: 'Telegram',
        handle,
        url: safeUrl,
        checkedAt,
        probeStatus: 'accessible',
        signalMethod: 'Telegram Public Preview & Post Timestamps',
        fingerprint,
        latestActivityAt,
        latestActivityLabel: latestActivityAt ? 'Latest public channel message' : ogTitle || 'Public Telegram preview',
        statsSummary,
        onlineState: isRecentIso(latestActivityAt) ? 'active_recently' : 'unknown',
      };
    }

    // 7. Mastodon Public Lookup + Statuses API
    if (key === 'mastodon') {
      const origin = new URL(safeUrl).origin;
      const acctRes = await fetch(
        `${origin}/api/v1/accounts/lookup?acct=${encodeURIComponent(handle)}`,
        {headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'}, signal: AbortSignal.timeout(PROBE_TIMEOUT_MS)}
      );
      if (acctRes.status === 404) {
        return {
          targetId: target.id,
          platform: 'Mastodon',
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'not_found',
          signalMethod: 'Mastodon Public API',
          fingerprint: 'not_found',
          onlineState: 'unknown',
        };
      }
      if (!acctRes.ok) {
        return {
          targetId: target.id,
          platform: 'Mastodon',
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'rate_limited',
          signalMethod: 'Mastodon Public API',
          fingerprint: 'rate_limited',
          onlineState: 'unknown',
        };
      }
      const acct = (await acctRes.json()) as {
        id?: string;
        statuses_count?: number;
        followers_count?: number;
        following_count?: number;
        last_status_at?: string;
        note?: string;
      };
      let latestIso = normalizeIsoTimestamp(acct.last_status_at);
      if (acct.id) {
        try {
          const stRes = await fetch(
            `${origin}/api/v1/accounts/${encodeURIComponent(acct.id)}/statuses?limit=1`,
            {headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'}, signal: AbortSignal.timeout(3500)}
          );
          if (stRes.ok) {
            const statuses = (await stRes.json()) as Array<{created_at?: string}>;
            if (statuses[0]?.created_at) {
              latestIso = normalizeIsoTimestamp(statuses[0].created_at) || latestIso;
            }
          }
        } catch {
          // keep last_status_at
        }
      }
      const statsSummary = `${acct.statuses_count ?? 0} posts · ${acct.followers_count ?? 0} followers · ${acct.following_count ?? 0} following`;
      const fingerprint = sha256Short(
        JSON.stringify({latestIso, statsSummary, note: acct.note ?? ''})
      );

      return {
        targetId: target.id,
        platform: 'Mastodon',
        handle,
        url: safeUrl,
        checkedAt,
        probeStatus: 'accessible',
        signalMethod: 'Mastodon Public Statuses API',
        fingerprint,
        latestActivityAt: latestIso,
        latestActivityLabel: latestIso ? 'Latest public post timestamp' : 'Public Fediverse profile',
        statsSummary,
        onlineState: isRecentIso(latestIso) ? 'active_recently' : 'unknown',
      };
    }

    // 8. YouTube Public Handle + Atom RSS Feed
    if (key === 'youtube') {
      const pageRes = await fetch(safeUrl, {
        headers: {'User-Agent': 'Mozilla/5.0 (compatible; FindMeOSINT/1.0)', 'Accept-Language': 'en-US,en;q=0.9'},
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      if (pageRes.status === 404) {
        return {
          targetId: target.id,
          platform: 'YouTube',
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'not_found',
          signalMethod: 'YouTube Public Channel & RSS',
          fingerprint: 'not_found',
          onlineState: 'unknown',
        };
      }
      const html = await pageRes.text();
      const channelIdMatch =
        html.match(/"externalId":"(UC[a-zA-Z0-9_-]{20,})"/) ||
        html.match(/channel_id=(UC[a-zA-Z0-9_-]{20,})/);
      let latestActivityAt: string | undefined;
      let latestActivityLabel: string | undefined;
      if (channelIdMatch?.[1]) {
        try {
          const rssRes = await fetch(
            `https://www.youtube.com/feeds/videos.xml?channel_id=${encodeURIComponent(channelIdMatch[1])}`,
            {signal: AbortSignal.timeout(3500)}
          );
          if (rssRes.ok) {
            const xml = await rssRes.text();
            const entryMatch = xml.match(/<entry>([\s\S]*?)<\/entry>/i);
            if (entryMatch?.[1]) {
              const pubMatch = entryMatch[1].match(/<published>([^<]+)<\/published>/i);
              const titleMatch = entryMatch[1].match(/<title>([^<]+)<\/title>/i);
              latestActivityAt = normalizeIsoTimestamp(pubMatch?.[1]);
              latestActivityLabel = titleMatch?.[1]
                ? `Video: ${decodeHtmlEntities(titleMatch[1])}`
                : 'Latest public video upload';
            }
          }
        } catch {
          // keep HTML metadata fallback
        }
      }
      const ogTitle = extractMetaContent(html, 'og:title');
      const ogDesc = extractMetaContent(html, 'og:description');
      const isLive = /"isLiveNow":true|"isLive":true/i.test(html);
      const fingerprint = sha256Short(
        JSON.stringify({latestActivityAt, latestActivityLabel, ogTitle, ogDesc, isLive})
      );

      return {
        targetId: target.id,
        platform: 'YouTube',
        handle,
        url: safeUrl,
        checkedAt,
        probeStatus: 'accessible',
        signalMethod: 'YouTube Public RSS & Livestream Check',
        fingerprint,
        latestActivityAt,
        latestActivityLabel: isLive ? 'Streaming LIVE now' : latestActivityLabel || ogTitle,
        statsSummary: ogDesc ? ogDesc.slice(0, 120) : undefined,
        onlineState: isLive ? 'live_now' : isRecentIso(latestActivityAt) ? 'active_recently' : 'unknown',
      };
    }

    // 9. HackerNews Public Firebase API
    if (key === 'hackernews') {
      const res = await fetch(
        `https://hacker-news.firebaseio.com/v0/user/${encodeURIComponent(handle)}.json`,
        {signal: AbortSignal.timeout(PROBE_TIMEOUT_MS)}
      );
      if (!res.ok) {
        return {
          targetId: target.id,
          platform: 'HackerNews',
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'rate_limited',
          signalMethod: 'HackerNews Public API',
          fingerprint: 'rate_limited',
          onlineState: 'unknown',
        };
      }
      const user = (await res.json()) as {karma?: number; submitted?: number[]} | null;
      if (!user) {
        return {
          targetId: target.id,
          platform: 'HackerNews',
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'not_found',
          signalMethod: 'HackerNews Public API',
          fingerprint: 'not_found',
          onlineState: 'unknown',
        };
      }
      let latestActivityAt: string | undefined;
      const latestItemId = user.submitted?.[0];
      if (latestItemId) {
        try {
          const itemRes = await fetch(
            `https://hacker-news.firebaseio.com/v0/item/${latestItemId}.json`,
            {signal: AbortSignal.timeout(3000)}
          );
          if (itemRes.ok) {
            const item = (await itemRes.json()) as {time?: number};
            if (item?.time) latestActivityAt = normalizeIsoTimestamp(item.time * 1000);
          }
        } catch {
          // ignore
        }
      }
      const statsSummary = `${user.karma ?? 0} karma · ${user.submitted?.length ?? 0} items`;
      const fingerprint = sha256Short(JSON.stringify({latestItemId, statsSummary}));

      return {
        targetId: target.id,
        platform: 'HackerNews',
        handle,
        url: safeUrl,
        checkedAt,
        probeStatus: 'accessible',
        signalMethod: 'HackerNews Public Firebase API',
        fingerprint,
        latestActivityAt,
        latestActivityLabel: latestItemId ? `Latest submission #${latestItemId}` : 'Public karma baseline',
        statsSummary,
        onlineState: isRecentIso(latestActivityAt) ? 'active_recently' : 'unknown',
      };
    }

    // 10. Meta (Instagram, Facebook, Threads) & Social Public OpenGraph / Meta Delta Probe (TikTok, X, Twitch)
    let finalHtml = '';
    let finalResUrl = safeUrl;
    let isLoginWall = false;

    if (key === 'instagram' || key === 'threads') {
      try {
        const thRes = await fetch(`https://www.threads.net/@${encodeURIComponent(handle)}`, {
          headers: {
            'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
            'Accept-Language': 'en-US,en;q=0.9',
          },
          signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
        });
        if (thRes.ok) {
          finalHtml = await thRes.text();
          finalResUrl = thRes.url || `https://www.threads.net/@${encodeURIComponent(handle)}`;
        }
      } catch {
        // fall through to direct url
      }
    }

    if (!finalHtml) {
      const res = await fetch(safeUrl, {
        headers: {
          'User-Agent':
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9',
        },
        redirect: 'follow',
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });

      if (res.status === 404) {
        return {
          targetId: target.id,
          platform: target.platform,
          handle,
          url: safeUrl,
          checkedAt,
          probeStatus: 'not_found',
          signalMethod: 'Public Profile Metadata Delta',
          fingerprint: 'not_found',
          onlineState: 'unknown',
        };
      }

      finalHtml = await res.text();
      finalResUrl = res.url || safeUrl;
      isLoginWall =
        res.status === 401 ||
        res.status === 403 ||
        res.status === 429 ||
        /\/accounts\/login|\/login\/|checkpoint/i.test(finalResUrl);
    }

    const ogTitle = extractMetaContent(finalHtml, 'og:title');
    const ogDesc = extractMetaContent(finalHtml, 'og:description') || extractMetaContent(finalHtml, 'description');
    const ogImage = extractMetaContent(finalHtml, 'og:image');
    const pageTitle = extractHtmlTitle(finalHtml);

    // Strip generic login wall text if page gated public metadata
    const hasPublicMetadata =
      Boolean(ogDesc && ogDesc.length > 8 && !/create an account|log in to/i.test(ogDesc)) ||
      Boolean(ogTitle && !/login|instagram$|facebook$/i.test(ogTitle));

    const isMetaLiveOrActive =
      /live|broadcast|streaming|active|story/i.test(finalHtml) ||
      /live|broadcast|streaming/i.test(ogDesc) ||
      /live/i.test(ogTitle);

    if (isLoginWall && !hasPublicMetadata && !isMetaLiveOrActive) {
      return {
        targetId: target.id,
        platform: target.platform,
        handle,
        url: safeUrl,
        checkedAt,
        probeStatus: 'rate_limited',
        signalMethod: 'Public OpenGraph / Meta Delta (Login Wall Gated)',
        fingerprint: 'rate_limited',
        onlineState: 'unknown',
      };
    }

    // Extract common public counters from Meta / TikTok / Twitch descriptions
    const statsMatch = ogDesc.match(
      /([\d.,]+[KMB]?\s+Followers?,?\s*[\d.,]+[KMB]?\s+Following(?:,\s*[\d.,]+[KMB]?\s+Posts?)?)/i
    );
    const statsSummary = statsMatch?.[1] || (ogDesc ? ogDesc.slice(0, 110) : pageTitle.slice(0, 90));
    const isTwitchLive = key === 'twitch' && /"isLiveBroadcast"\s*:\s*true/i.test(finalHtml);
    const isLiveNow = isTwitchLive || isMetaLiveOrActive;
    const fingerprint = sha256Short(
      JSON.stringify({
        ogTitle,
        ogDesc,
        avatarBase: ogImage ? ogImage.split('?')[0] : '',
        isLiveNow,
      })
    );

    return {
      targetId: target.id,
      platform: target.platform,
      handle,
      url: safeUrl,
      checkedAt,
      probeStatus: 'accessible',
      signalMethod:
        key === 'twitch'
          ? 'Twitch Public Stream & Profile Metadata'
          : key === 'instagram' || key === 'threads'
            ? 'Meta Unified Threads & OpenGraph Live Probe'
            : 'Public OpenGraph Bio, Counter & Avatar Delta',
      fingerprint,
      latestActivityLabel: isLiveNow
        ? `${target.platform} account is LIVE right now`
        : ogTitle || pageTitle || `Public ${target.platform} metadata baseline`,
      statsSummary: statsSummary || undefined,
      onlineState: isLiveNow ? 'live_now' : 'active_recently',
    };
  } catch {
    return {
      targetId: target.id,
      platform: target.platform,
      handle,
      url: safeUrl,
      checkedAt,
      probeStatus: 'rate_limited',
      signalMethod: 'Public Profile Metadata Delta',
      fingerprint: 'unreachable',
      onlineState: 'unknown',
    };
  }
}

export async function runActivityWatchCheck(params: {
  targets: ActivityWatchTarget[];
  previousSnapshots?: Record<string, ActivitySnapshot>;
}): Promise<ActivityWatchCheckResponse> {
  const checkedAt = new Date().toISOString();
  const warnings: string[] = [];

  // Deduplicate and cap per check to keep passive polling polite and fast
  const deduped: ActivityWatchTarget[] = [];
  const seenIds = new Set<string>();
  for (const t of params.targets ?? []) {
    if (!t || typeof t.id !== 'string' || typeof t.platform !== 'string' || typeof t.handle !== 'string') {
      continue;
    }
    if (seenIds.has(t.id)) continue;
    seenIds.add(t.id);
    deduped.push({
      id: t.id.slice(0, 80),
      platform: t.platform.slice(0, 40),
      handle: t.handle.slice(0, 64),
      url: typeof t.url === 'string' ? t.url.slice(0, 300) : '',
    });
    if (deduped.length >= 12) break;
  }

  const settled = await Promise.allSettled(deduped.map((t) => probePublicActivityTarget(t)));
  const snapshots: ActivitySnapshot[] = settled
    .filter((r): r is PromiseFulfilledResult<ActivitySnapshot> => r.status === 'fulfilled')
    .map((r) => r.value);

  const alerts: ActivityAlertEvent[] = [];
  const prevMap = params.previousSnapshots ?? {};

  for (const snap of snapshots) {
    if (snap.probeStatus !== 'accessible') continue;
    const prev = prevMap[snap.targetId];
    if (!prev || prev.probeStatus !== 'accessible') continue;

    // 1. Live stream / active presence state transition
    if (snap.onlineState === 'live_now' && prev.onlineState !== 'live_now') {
      alerts.push({
        id: `alert-${snap.targetId}-${Date.now()}`,
        targetId: snap.targetId,
        platform: snap.platform,
        handle: snap.handle,
        url: snap.url,
        detectedAt: checkedAt,
        changeType: 'presence_updated',
        confidence: 'high',
        summary: `${snap.platform} (@${snap.handle}) just went LIVE publicly`,
        previousValue: prev.latestActivityLabel || 'Offline',
        currentValue: snap.latestActivityLabel || 'Live now',
        signalMethod: snap.signalMethod,
      });
      continue;
    }

    // 2. Official timestamped activity advanced (GitHub push, Reddit post, Bluesky post, Lichess/Chess.com seenAt, Telegram, YouTube)
    if (
      snap.latestActivityAt &&
      (!prev.latestActivityAt || Date.parse(snap.latestActivityAt) > Date.parse(prev.latestActivityAt))
    ) {
      alerts.push({
        id: `alert-${snap.targetId}-${Date.now()}`,
        targetId: snap.targetId,
        platform: snap.platform,
        handle: snap.handle,
        url: snap.url,
        detectedAt: checkedAt,
        changeType: 'new_activity_timestamp',
        confidence: 'high',
        summary: `New public activity detected on ${snap.platform} (@${snap.handle}): ${snap.latestActivityLabel || 'timestamp updated'}`,
        previousValue: prev.latestActivityAt,
        currentValue: snap.latestActivityAt,
        signalMethod: snap.signalMethod,
      });
      continue;
    }

    // 3. Public follower / following / post counter changed
    if (snap.statsSummary && prev.statsSummary && snap.statsSummary !== prev.statsSummary) {
      alerts.push({
        id: `alert-${snap.targetId}-${Date.now()}`,
        targetId: snap.targetId,
        platform: snap.platform,
        handle: snap.handle,
        url: snap.url,
        detectedAt: checkedAt,
        changeType: 'stats_changed',
        confidence: 'high',
        summary: `${snap.platform} (@${snap.handle}) public stats/post counter updated`,
        previousValue: prev.statsSummary,
        currentValue: snap.statsSummary,
        signalMethod: snap.signalMethod,
      });
      continue;
    }

    // 4. Bio, display name, or avatar URL fingerprint changed
    if (snap.fingerprint !== prev.fingerprint) {
      alerts.push({
        id: `alert-${snap.targetId}-${Date.now()}`,
        targetId: snap.targetId,
        platform: snap.platform,
        handle: snap.handle,
        url: snap.url,
        detectedAt: checkedAt,
        changeType: 'profile_updated',
        confidence: 'medium',
        summary: `${snap.platform} (@${snap.handle}) public bio, title, or profile metadata changed`,
        previousValue: prev.latestActivityLabel || prev.fingerprint.slice(0, 8),
        currentValue: snap.latestActivityLabel || snap.fingerprint.slice(0, 8),
        signalMethod: snap.signalMethod,
      });
    }
  }

  const gatedCount = snapshots.filter((s) => s.probeStatus === 'rate_limited').length;
  if (gatedCount > 0) {
    warnings.push(
      `${gatedCount} platform probe(s) returned a login wall or rate limit on this pass (Meta platforms frequently gate unauthenticated reads; passive checks will retry on the next cycle).`
    );
  }

  return {
    checkedAt,
    snapshots,
    alerts,
    warnings,
  };
}
