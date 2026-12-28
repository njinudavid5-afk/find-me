import crypto from 'node:crypto';
import type {NextFunction, Request, Response} from 'express';
import type {AuditLogEntry, UsageSummary, WorkspaceRole} from '../src/types/osint.ts';

interface RateBucket {
  count: number;
  resetAt: number;
}

const ipGlobalBuckets = new Map<string, RateBucket>();
const ipAuthBuckets = new Map<string, RateBucket>();
const actorAiMinBuckets = new Map<string, RateBucket>();
const actorAiHourBuckets = new Map<string, RateBucket>();

// Clean up expired rate buckets periodically so memory stays bounded
const cleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const store of [ipGlobalBuckets, ipAuthBuckets, actorAiMinBuckets, actorAiHourBuckets]) {
    for (const [key, bucket] of store.entries()) {
      if (bucket.resetAt <= now) {
        store.delete(key);
      }
    }
  }
}, 5 * 60 * 1000);
cleanupTimer.unref?.();

function parsePositiveIntEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export const RATE_LIMITS = {
  globalPerMinute: parsePositiveIntEnv('RATE_LIMIT_GLOBAL_PER_MIN', 180),
  authPerMinute: parsePositiveIntEnv('RATE_LIMIT_AUTH_PER_MIN', 20),
  aiPerMinute: parsePositiveIntEnv('RATE_LIMIT_AI_PER_MIN', 20),
  aiPerHour: parsePositiveIntEnv('RATE_LIMIT_AI_PER_HOUR', 120),
};

export function getClientIpSafe(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim().slice(0, 64);
  }
  const realIp = req.headers['x-real-ip'];
  if (typeof realIp === 'string' && realIp.trim()) {
    return realIp.trim().slice(0, 64);
  }
  return (req.ip || req.socket.remoteAddress || 'unknown').slice(0, 64);
}

function consumeBucket(
  store: Map<string, RateBucket>,
  key: string,
  limit: number,
  windowMs: number
): {allowed: boolean; remaining: number; resetAt: number; retryAfterSec: number} {
  const now = Date.now();
  let bucket = store.get(key);
  if (!bucket || bucket.resetAt <= now) {
    bucket = {count: 0, resetAt: now + windowMs};
    store.set(key, bucket);
  }
  if (bucket.count >= limit) {
    const retryAfterSec = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));
    return {allowed: false, remaining: 0, resetAt: bucket.resetAt, retryAfterSec};
  }
  bucket.count += 1;
  return {
    allowed: true,
    remaining: Math.max(0, limit - bucket.count),
    resetAt: bucket.resetAt,
    retryAfterSec: 0,
  };
}

export function securityHeadersMiddleware(req: Request, res: Response, next: NextFunction): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(self), camera=(), microphone=(), payment=()');
  res.setHeader('X-DNS-Prefetch-Control', 'off');
  if (process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  // Avoid wildcard CORS on authenticated API routes; echo allowed origin when explicitly configured
  const origin = req.headers.origin;
  const configuredOrigins = (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);
  if (origin && configuredOrigins.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  }
  if (req.method === 'OPTIONS' && req.path.startsWith('/api/')) {
    res.status(204).end();
    return;
  }
  next();
}

export function globalApiRateLimiter(req: Request, res: Response, next: NextFunction): void {
  if (!req.path.startsWith('/api/') || req.path === '/api/health') {
    next();
    return;
  }
  const ip = getClientIpSafe(req);
  const result = consumeBucket(ipGlobalBuckets, `g:${ip}`, RATE_LIMITS.globalPerMinute, 60_000);
  res.setHeader('X-RateLimit-Limit', String(RATE_LIMITS.globalPerMinute));
  res.setHeader('X-RateLimit-Remaining', String(result.remaining));
  if (!result.allowed) {
    res.setHeader('Retry-After', String(result.retryAfterSec));
    res.status(429).json({
      error: `Rate limit exceeded. Retry in ${result.retryAfterSec}s.`,
    });
    return;
  }
  next();
}

export function enforceAuthRateLimit(req: Request, res: Response): boolean {
  const ip = getClientIpSafe(req);
  const result = consumeBucket(ipAuthBuckets, `a:${ip}`, RATE_LIMITS.authPerMinute, 60_000);
  if (!result.allowed) {
    res.setHeader('Retry-After', String(result.retryAfterSec));
    res.status(429).json({
      error: `Too many authentication attempts. Retry in ${result.retryAfterSec}s.`,
    });
    return false;
  }
  return true;
}

export function enforceAiCostQuota(
  actor: string,
  res: Response
): {allowed: boolean; minRemaining: number; hourRemaining: number} {
  const minRes = consumeBucket(actorAiMinBuckets, `aim:${actor}`, RATE_LIMITS.aiPerMinute, 60_000);
  if (!minRes.allowed) {
    incrementUsageCounter(actor, 'rateLimited');
    res.setHeader('Retry-After', String(minRes.retryAfterSec));
    res.status(429).json({
      error: `AI / analysis quota reached (${RATE_LIMITS.aiPerMinute}/min). Retry in ${minRes.retryAfterSec}s.`,
    });
    return {allowed: false, minRemaining: 0, hourRemaining: 0};
  }
  const hrRes = consumeBucket(
    actorAiHourBuckets,
    `aih:${actor}`,
    RATE_LIMITS.aiPerHour,
    60 * 60 * 1000
  );
  if (!hrRes.allowed) {
    incrementUsageCounter(actor, 'rateLimited');
    res.setHeader('Retry-After', String(hrRes.retryAfterSec));
    res.status(429).json({
      error: `Hourly AI / analysis quota reached (${RATE_LIMITS.aiPerHour}/hr). Retry in ${hrRes.retryAfterSec}s.`,
    });
    return {allowed: false, minRemaining: minRes.remaining, hourRemaining: 0};
  }
  return {allowed: true, minRemaining: minRes.remaining, hourRemaining: hrRes.remaining};
}

// ---------------------------------------------------------------------------
// Tamper-Evident SHA-256 Hash-Chained Audit Log & Real Usage Counters
// ---------------------------------------------------------------------------

const MAX_AUDIT_ENTRIES = 1000;
const GENESIS_HASH = '0'.repeat(64);
const auditEntries: AuditLogEntry[] = [];

type UsageCategory =
  | 'investigations'
  | 'visualGeo'
  | 'videoMetadata'
  | 'fileAnalysis'
  | 'ipLookups'
  | 'headerTraces'
  | 'faceSearches'
  | 'threatIntel'
  | 'rateLimited'
  | 'errors';

interface ActorUsageCounters {
  investigations: number;
  visualGeo: number;
  videoMetadata: number;
  fileAnalysis: number;
  ipLookups: number;
  headerTraces: number;
  faceSearches: number;
  threatIntel: number;
  rateLimited: number;
  errors: number;
  lastActivityAt?: string;
}

const usageByActor = new Map<string, ActorUsageCounters>();

function getOrCreateUsage(actor: string): ActorUsageCounters {
  const key = actor.toLowerCase();
  let counters = usageByActor.get(key);
  if (!counters) {
    counters = {
      investigations: 0,
      visualGeo: 0,
      videoMetadata: 0,
      fileAnalysis: 0,
      ipLookups: 0,
      headerTraces: 0,
      faceSearches: 0,
      threatIntel: 0,
      rateLimited: 0,
      errors: 0,
    };
    usageByActor.set(key, counters);
  }
  return counters;
}

export function incrementUsageCounter(actor: string, category: UsageCategory): void {
  const c = getOrCreateUsage(actor);
  c[category] += 1;
  c.lastActivityAt = new Date().toISOString();
}

export function computeAuditEntryHash(entry: Omit<AuditLogEntry, 'entryHash'>): string {
  const canonical = JSON.stringify({
    id: entry.id,
    timestamp: entry.timestamp,
    actor: entry.actor,
    role: entry.role,
    action: entry.action,
    targetSummary: entry.targetSummary,
    outcome: entry.outcome,
    ipPrefix: entry.ipPrefix,
    prevHash: entry.prevHash,
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function maskIpForAudit(rawIp: string): string {
  if (!rawIp || rawIp === 'unknown') return 'unknown';
  if (rawIp.includes(':')) {
    const segs = rawIp.split(':');
    return `${segs.slice(0, 3).join(':')}:*`;
  }
  const parts = rawIp.split('.');
  if (parts.length === 4) {
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  }
  return rawIp.slice(0, 24);
}

export function recordAuditEvent(params: {
  actor: string;
  role: WorkspaceRole;
  action: string;
  targetSummary?: string;
  outcome: AuditLogEntry['outcome'];
  clientIp?: string;
}): AuditLogEntry {
  const prevHash = auditEntries.length > 0 ? auditEntries[auditEntries.length - 1].entryHash : GENESIS_HASH;
  const base: Omit<AuditLogEntry, 'entryHash'> = {
    id: `aud-${Date.now().toString(36)}-${crypto.randomBytes(4).toString('hex')}`,
    timestamp: new Date().toISOString(),
    actor: params.actor.slice(0, 64),
    role: params.role,
    action: params.action.slice(0, 64),
    targetSummary: (params.targetSummary || '').replace(/[\r\n]+/g, ' ').trim().slice(0, 120),
    outcome: params.outcome,
    ipPrefix: maskIpForAudit(params.clientIp || 'unknown'),
    prevHash,
  };
  const entry: AuditLogEntry = {
    ...base,
    entryHash: computeAuditEntryHash(base),
  };
  auditEntries.push(entry);
  if (auditEntries.length > MAX_AUDIT_ENTRIES) {
    // Shift oldest entry while keeping chain verification anchored to the surviving slice
    auditEntries.splice(0, auditEntries.length - MAX_AUDIT_ENTRIES);
  }
  return entry;
}

export function verifyAuditChain(entries: AuditLogEntry[] = auditEntries): {
  valid: boolean;
  verifiedCount: number;
  brokenAtId?: string;
} {
  if (entries.length === 0) {
    return {valid: true, verifiedCount: 0};
  }
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const {entryHash, ...rest} = entry;
    const expectedHash = computeAuditEntryHash(rest);
    if (entryHash !== expectedHash) {
      return {valid: false, verifiedCount: i, brokenAtId: entry.id};
    }
    if (i > 0 && entry.prevHash !== entries[i - 1].entryHash) {
      return {valid: false, verifiedCount: i, brokenAtId: entry.id};
    }
  }
  return {valid: true, verifiedCount: entries.length};
}

export function getAuditLogsForActor(params: {
  actor: string;
  role: WorkspaceRole;
  limit?: number;
}): {
  entries: AuditLogEntry[];
  chainStatus: {valid: boolean; verifiedCount: number; brokenAtId?: string};
} {
  const chainStatus = verifyAuditChain(auditEntries);
  const max = Math.min(Math.max(params.limit ?? 200, 1), 500);
  const visible =
    params.role === 'admin'
      ? auditEntries
      : auditEntries.filter((e) => e.actor.toLowerCase() === params.actor.toLowerCase());
  return {
    entries: [...visible].reverse().slice(0, max),
    chainStatus,
  };
}

export function getUsageSummaryForActor(actor: string, role: WorkspaceRole): UsageSummary {
  const now = Date.now();
  const minBucket = actorAiMinBuckets.get(`aim:${actor}`);
  const hrBucket = actorAiHourBuckets.get(`aih:${actor}`);
  const minUsed = minBucket && minBucket.resetAt > now ? minBucket.count : 0;
  const hrUsed = hrBucket && hrBucket.resetAt > now ? hrBucket.count : 0;

  const own = getOrCreateUsage(actor);
  let aggregate = {...own};
  if (role === 'admin') {
    aggregate = {
      investigations: 0,
      visualGeo: 0,
      videoMetadata: 0,
      fileAnalysis: 0,
      ipLookups: 0,
      headerTraces: 0,
      faceSearches: 0,
      threatIntel: 0,
      rateLimited: 0,
      errors: 0,
    };
    for (const c of usageByActor.values()) {
      aggregate.investigations += c.investigations;
      aggregate.visualGeo += c.visualGeo;
      aggregate.videoMetadata += c.videoMetadata;
      aggregate.fileAnalysis += c.fileAnalysis;
      aggregate.ipLookups += c.ipLookups;
      aggregate.headerTraces += c.headerTraces;
      aggregate.faceSearches += c.faceSearches;
      aggregate.threatIntel += c.threatIntel;
      aggregate.rateLimited += c.rateLimited;
      aggregate.errors += c.errors;
      if (c.lastActivityAt && (!aggregate.lastActivityAt || c.lastActivityAt > aggregate.lastActivityAt)) {
        aggregate.lastActivityAt = c.lastActivityAt;
      }
    }
  }

  return {
    scope: role === 'admin' ? 'workspace' : 'account',
    counters: aggregate,
    quotas: {
      globalPerMinute: RATE_LIMITS.globalPerMinute,
      authPerMinute: RATE_LIMITS.authPerMinute,
      aiPerMinute: RATE_LIMITS.aiPerMinute,
      aiPerHour: RATE_LIMITS.aiPerHour,
      aiUsedThisMinute: minUsed,
      aiUsedThisHour: hrUsed,
    },
    persistenceMode: process.env.FIRESTORE_ENABLED === 'true' ? 'cloud_firestore' : 'ephemeral_memory',
    commercialConfig: {
      customGeocoderConfigured: Boolean(process.env.NOMINATIM_URL?.trim()),
      customTileServerConfigured: Boolean(process.env.VITE_CUSTOM_TILE_URL?.trim()),
      sessionSecretConfigured: Boolean(process.env.SESSION_SECRET?.trim()),
      allowedOriginsConfigured: Boolean(process.env.ALLOWED_ORIGINS?.trim()),
      abuseChKeyConfigured: Boolean(process.env.ABUSECH_AUTH_KEY?.trim()),
    },
    measuredAt: new Date().toISOString(),
  };
}
