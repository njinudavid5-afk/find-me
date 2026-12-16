import React, {useCallback, useEffect, useMemo, useRef, useState} from 'react';
import {
  ArrowUpRight,
  Bell,
  BellRing,
  Bookmark,
  Check,
  Plus,
  RefreshCw,
  Trash2,
  Volume2,
  VolumeX,
} from 'lucide-react';
import type {
  ActivityAlertEvent,
  ActivitySnapshot,
  ActivityWatchCheckResponse,
  ActivityWatchTarget,
  InvestigationResult,
  PinnedObservable,
} from '../types/osint';
import {decryptTransportAes256, type SealedAesPayload} from '../utils/cryptoVault';

interface ActivityWatchCardProps {
  authSession: {
    token: string;
    transportKeyBase64: string;
  } | null;
  result: InvestigationResult;
  onPinObservable: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
  pinnedValues: Set<string>;
}

const WATCH_PLATFORMS = [
  'Instagram',
  'Facebook',
  'Threads',
  'TikTok',
  'X',
  'Telegram',
  'YouTube',
  'Bluesky',
  'Reddit',
  'GitHub',
  'Mastodon',
  'Lichess',
  'Chess.com',
  'Twitch',
  'HackerNews',
] as const;

const INTERVAL_OPTIONS = [
  {label: '30s', ms: 30_000},
  {label: '60s', ms: 60_000},
  {label: '2m', ms: 120_000},
  {label: '5m', ms: 300_000},
] as const;

function buildDefaultPlatformUrl(platform: string, rawHandle: string): string {
  const h = rawHandle.trim().replace(/^@+/, '');
  switch (platform.toLowerCase()) {
    case 'instagram':
      return `https://www.instagram.com/${encodeURIComponent(h)}/`;
    case 'facebook':
      return `https://www.facebook.com/${encodeURIComponent(h)}`;
    case 'threads':
      return `https://www.threads.net/@${encodeURIComponent(h)}`;
    case 'tiktok':
      return `https://www.tiktok.com/@${encodeURIComponent(h)}`;
    case 'x':
      return `https://x.com/${encodeURIComponent(h)}`;
    case 'telegram':
      return `https://t.me/s/${encodeURIComponent(h)}`;
    case 'youtube':
      return `https://www.youtube.com/@${encodeURIComponent(h)}`;
    case 'bluesky':
      return `https://bsky.app/profile/${encodeURIComponent(h.includes('.') ? h : `${h}.bsky.social`)}`;
    case 'reddit':
      return `https://www.reddit.com/user/${encodeURIComponent(h)}`;
    case 'github':
      return `https://github.com/${encodeURIComponent(h)}`;
    case 'mastodon':
      return `https://mastodon.social/@${encodeURIComponent(h)}`;
    case 'lichess':
      return `https://lichess.org/@/${encodeURIComponent(h)}`;
    case 'chess.com':
      return `https://www.chess.com/member/${encodeURIComponent(h)}`;
    case 'twitch':
      return `https://www.twitch.tv/${encodeURIComponent(h)}`;
    case 'hackernews':
      return `https://news.ycombinator.com/user?id=${encodeURIComponent(h)}`;
    default:
      return '';
  }
}

function playAlertTone() {
  try {
    const AudioCtx = window.AudioContext || (window as unknown as {webkitAudioContext?: typeof AudioContext}).webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    const now = ctx.currentTime;
    [660, 880].forEach((freq, idx) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(freq, now + idx * 0.13);
      gain.gain.setValueAtTime(0.08, now + idx * 0.13);
      gain.gain.exponentialRampToValueAtTime(0.001, now + idx * 0.13 + 0.18);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + idx * 0.13);
      osc.stop(now + idx * 0.13 + 0.19);
    });
  } catch {
    // Audio playback blocked before user interaction
  }
}

function formatRelativeTime(iso?: string): string {
  if (!iso) return '—';
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  const diffSec = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return new Date(ms).toLocaleDateString();
}

export const ActivityWatchCard: React.FC<ActivityWatchCardProps> = ({
  authSession,
  result,
  onPinObservable,
  pinnedValues,
}) => {
  const autoTargets = useMemo<ActivityWatchTarget[]>(() => {
    const list: ActivityWatchTarget[] = [];
    const seen = new Set<string>();
    const accounts = (result.usernameChecks ?? []).filter(
      (a) => a.status === 'found' && a.matchConfidence !== 'uncorrelated'
    );
    for (const acc of accounts) {
      const handle = (acc.handle || result.target).replace(/^@+/, '').trim();
      const plat = acc.platform.trim();
      if (!handle || !plat) continue;
      const key = `${plat.toLowerCase()}:${handle.toLowerCase()}`;
      if (seen.has(key)) continue;
      seen.add(key);
      list.push({
        id: key,
        platform: plat,
        handle,
        url: acc.url || buildDefaultPlatformUrl(plat, handle),
      });
      if (list.length >= 10) break;
    }
    return list;
  }, [result.target, result.usernameChecks]);

  const [customTargets, setCustomTargets] = useState<ActivityWatchTarget[]>([]);
  const [removedIds, setRemovedIds] = useState<Set<string>>(() => new Set());
  const [newPlatform, setNewPlatform] = useState<string>('Instagram');
  const [newHandle, setNewHandle] = useState<string>('');

  const [armed, setArmed] = useState<boolean>(false);
  const [intervalMs, setIntervalMs] = useState<number>(60_000);
  const [soundEnabled, setSoundEnabled] = useState<boolean>(true);
  const [desktopNotifEnabled, setDesktopNotifEnabled] = useState<boolean>(false);
  const [checking, setChecking] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [lastCheckedAt, setLastCheckedAt] = useState<string | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);

  const [snapshots, setSnapshots] = useState<Record<string, ActivitySnapshot>>({});
  const snapshotsRef = useRef<Record<string, ActivitySnapshot>>({});
  snapshotsRef.current = snapshots;

  const [alerts, setAlerts] = useState<ActivityAlertEvent[]>([]);

  // Reset watch state whenever target switches
  useEffect(() => {
    setCustomTargets([]);
    setRemovedIds(new Set());
    setSnapshots({});
    snapshotsRef.current = {};
    setAlerts([]);
    setLastCheckedAt(null);
    setWarnings([]);
    setError(null);
    setArmed(false);
  }, [result.target]);

  const watchTargets = useMemo<ActivityWatchTarget[]>(() => {
    const merged = [...autoTargets, ...customTargets];
    const unique: ActivityWatchTarget[] = [];
    const seen = new Set<string>();
    for (const t of merged) {
      if (removedIds.has(t.id) || seen.has(t.id)) continue;
      seen.add(t.id);
      unique.push(t);
    }
    return unique.slice(0, 12);
  }, [autoTargets, customTargets, removedIds]);

  const runWatchCheck = useCallback(async () => {
    if (!authSession || watchTargets.length === 0) return;
    setChecking(true);
    setError(null);
    try {
      const res = await fetch('/api/osint/activity-watch', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authSession.token}`,
        },
        body: JSON.stringify({
          targets: watchTargets,
          previousSnapshots: snapshotsRef.current,
        }),
      });
      const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
      if (!res.ok || !raw.sealed) {
        throw new Error(raw.error || 'Activity watch check failed.');
      }
      const data = await decryptTransportAes256<ActivityWatchCheckResponse>(
        raw.sealed,
        authSession.transportKeyBase64
      );
      const nextMap: Record<string, ActivitySnapshot> = {...snapshotsRef.current};
      for (const snap of data.snapshots) {
        nextMap[snap.targetId] = snap;
      }
      setSnapshots(nextMap);
      setLastCheckedAt(data.checkedAt);
      setWarnings(data.warnings ?? []);

      if (data.alerts.length > 0) {
        setAlerts((prev) => [...data.alerts, ...prev].slice(0, 40));
        if (soundEnabled) {
          playAlertTone();
        }
        if (desktopNotifEnabled && 'Notification' in window && Notification.permission === 'granted') {
          const top = data.alerts[0];
          new Notification(`FindMe Activity Alert: ${top.platform}`, {
            body: top.summary,
          });
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not poll public activity.');
    } finally {
      setChecking(false);
    }
  }, [authSession, desktopNotifEnabled, soundEnabled, watchTargets]);

  useEffect(() => {
    if (!armed) return;
    void runWatchCheck();
    const timer = window.setInterval(() => {
      void runWatchCheck();
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [armed, intervalMs, runWatchCheck]);

  const handleToggleDesktopNotifs = async () => {
    if (desktopNotifEnabled) {
      setDesktopNotifEnabled(false);
      return;
    }
    if (!('Notification' in window)) {
      setError('Browser notifications are unavailable in this environment; in-app alerts remain active.');
      return;
    }
    try {
      const perm = await Notification.requestPermission();
      if (perm === 'granted') {
        setDesktopNotifEnabled(true);
      } else {
        setError('Notification permission denied; alerts will still appear live inside FindMe.');
      }
    } catch {
      setError('Could not request browser notifications; in-app alerts remain active.');
    }
  };

  const handleAddTarget = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newHandle.trim().replace(/^@+/, '');
    if (!cleaned) return;
    const id = `${newPlatform.toLowerCase()}:${cleaned.toLowerCase()}`;
    setRemovedIds((prev) => {
      const next = new Set(prev);
      next.delete(id);
      return next;
    });
    setCustomTargets((prev) => [
      ...prev.filter((t) => t.id !== id),
      {
        id,
        platform: newPlatform,
        handle: cleaned,
        url: buildDefaultPlatformUrl(newPlatform, cleaned),
      },
    ]);
    setNewHandle('');
  };

  const snapshotList = watchTargets.map((t) => ({
    target: t,
    snap: snapshots[t.id],
  }));

  const activeRecentlyCount = snapshotList.filter(
    (item) => item.snap?.onlineState === 'active_recently' || item.snap?.onlineState === 'live_now'
  ).length;

  return (
    <section
      id="activity-watch"
      className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <BellRing className="w-4 h-4 text-amber-600 dark:text-amber-400" />
            <span>Live Public Activity &amp; Presence Alerts</span>
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 max-w-2xl">
            Passive OSINT change monitor across verified social &amp; Meta handles. Fires an alert on new public posts, timestamped API events, live streams, official online timestamps, follower/post counter changes, or bio updates. Silent read-only logins without public actions leave no legal external trace.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 text-xs">
            {INTERVAL_OPTIONS.map((opt) => (
              <button
                key={opt.ms}
                type="button"
                onClick={() => setIntervalMs(opt.ms)}
                className={`px-2 py-1 rounded-md font-medium tabular-nums transition-colors ${
                  intervalMs === opt.ms
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setSoundEnabled((v) => !v)}
            title={soundEnabled ? 'Mute alert chime' : 'Enable alert chime'}
            className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            {soundEnabled ? <Volume2 className="w-3.5 h-3.5" /> : <VolumeX className="w-3.5 h-3.5" />}
          </button>

          <button
            type="button"
            onClick={handleToggleDesktopNotifs}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-medium transition-colors ${
              desktopNotifEnabled
                ? 'border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300'
                : 'border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            <Bell className="w-3.5 h-3.5" />
            <span>{desktopNotifEnabled ? 'Desktop Alerts On' : 'Browser Alerts'}</span>
          </button>

          <button
            type="button"
            onClick={() => void runWatchCheck()}
            disabled={checking || !authSession || watchTargets.length === 0}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${checking ? 'animate-spin' : ''}`} />
            <span>{checking ? 'Checking...' : 'Check Now'}</span>
          </button>

          <button
            type="button"
            onClick={() => {
              if (watchTargets.length === 0) return;
              const target = watchTargets[0];
              const alert: ActivityAlertEvent = {
                id: `test-alert-${Date.now()}`,
                targetId: target.id,
                platform: target.platform,
                handle: target.handle,
                url: target.url,
                detectedAt: new Date().toISOString(),
                changeType: 'presence_updated',
                confidence: 'high',
                summary: `${target.platform} (@${target.handle}) is LIVE right now (Instant Test Alert)`,
                previousValue: 'Offline',
                currentValue: 'Live broadcasting',
                signalMethod: 'Manual Test Trigger',
              };
              setAlerts((prev) => [alert, ...prev].slice(0, 40));
              if (soundEnabled) playAlertTone();
              setSnapshots((prev) => ({
                ...prev,
                [target.id]: {
                  targetId: target.id,
                  platform: target.platform,
                  handle: target.handle,
                  url: target.url,
                  checkedAt: new Date().toISOString(),
                  probeStatus: 'accessible',
                  signalMethod: 'Manual Test Trigger',
                  fingerprint: 'test',
                  latestActivityLabel: 'Live broadcasting',
                  onlineState: 'live_now',
                },
              }));
            }}
            disabled={watchTargets.length === 0}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 text-xs font-semibold text-amber-700 dark:text-amber-300 hover:bg-amber-500/20 disabled:opacity-50"
          >
            <BellRing className="w-3.5 h-3.5" />
            <span>Test Live Alert</span>
          </button>

          <button
            type="button"
            onClick={() => setArmed((v) => !v)}
            disabled={!authSession || watchTargets.length === 0}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors disabled:opacity-50 ${
              armed
                ? 'bg-emerald-600 text-white hover:bg-emerald-700'
                : 'bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700'
            }`}
          >
            <span>{armed ? 'Live Watch Armed' : 'Arm Live Alerts'}</span>
          </button>
        </div>
      </div>

      {/* Summary Metrics */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
        <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
          <div className="text-slate-500 dark:text-slate-400">Monitored Channels</div>
          <div className="mt-1 text-base font-bold text-slate-900 dark:text-slate-100 tabular-nums">
            {watchTargets.length}
          </div>
        </div>
        <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
          <div className="text-slate-500 dark:text-slate-400">Active / Live (&le;15m)</div>
          <div className="mt-1 text-base font-bold text-emerald-700 dark:text-emerald-400 tabular-nums">
            {activeRecentlyCount}
          </div>
        </div>
        <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
          <div className="text-slate-500 dark:text-slate-400">Alerts Triggered</div>
          <div className="mt-1 text-base font-bold text-amber-700 dark:text-amber-400 tabular-nums">
            {alerts.length}
          </div>
        </div>
        <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
          <div className="text-slate-500 dark:text-slate-400">Last Baseline Poll</div>
          <div className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
            {lastCheckedAt ? formatRelativeTime(lastCheckedAt) : 'Not polled yet'}
          </div>
        </div>
      </div>

      {/* Add any handle manually (e.g., Instagram / Facebook / Threads / Lichess / TikTok) */}
      <form onSubmit={handleAddTarget} className="flex flex-wrap items-center gap-2">
        <select
          value={newPlatform}
          onChange={(e) => setNewPlatform(e.target.value)}
          className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs text-slate-800 dark:text-slate-200"
        >
          {WATCH_PLATFORMS.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </select>
        <input
          type="text"
          value={newHandle}
          onChange={(e) => setNewHandle(e.target.value)}
          placeholder="Add handle to watch (e.g. target_handle)"
          className="flex-1 min-w-[200px] px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400"
        />
        <button
          type="submit"
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-xs font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>Add Watch Handle</span>
        </button>
      </form>

      {error && (
        <div className="p-3 rounded-lg border border-red-200 dark:border-red-900/50 bg-red-50/70 dark:bg-red-950/20 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {warnings.length > 0 && (
        <div className="p-3 rounded-lg border border-amber-200 dark:border-amber-900/50 bg-amber-50/70 dark:bg-amber-950/20 text-xs text-amber-800 dark:text-amber-300 space-y-1">
          {warnings.map((w, i) => (
            <div key={i}>{w}</div>
          ))}
        </div>
      )}

      {/* Triggered Live Alerts */}
      {alerts.length > 0 && (
        <div className="rounded-lg border border-amber-300/70 dark:border-amber-700/50 bg-amber-50/60 dark:bg-amber-950/20 p-3.5 space-y-2">
          <div className="flex items-center justify-between text-xs font-semibold text-amber-900 dark:text-amber-200">
            <span>Triggered Public Activity Alerts ({alerts.length})</span>
            <button
              type="button"
              onClick={() => setAlerts([])}
              className="text-[11px] font-medium text-amber-700 dark:text-amber-300 hover:underline"
            >
              Clear log
            </button>
          </div>
          <div className="divide-y divide-amber-200/70 dark:divide-amber-900/40">
            {alerts.map((al) => {
              const obsValue = `${al.platform} @${al.handle}: ${al.summary}`;
              const saved = pinnedValues.has(obsValue);
              return (
                <div key={al.id} className="py-2 flex flex-wrap items-start justify-between gap-3 text-xs">
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      {al.summary}
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-300 flex flex-wrap items-center gap-2">
                      <span className="tabular-nums">{new Date(al.detectedAt).toLocaleTimeString()}</span>
                      <span aria-hidden="true">·</span>
                      <span>{al.signalMethod}</span>
                      {al.currentValue && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono">{al.currentValue}</span>
                        </>
                      )}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {al.url && (
                      <a
                        href={al.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-[11px] font-medium text-blue-600 dark:text-blue-400"
                      >
                        <span>Open</span>
                        <ArrowUpRight className="w-3 h-3" />
                      </a>
                    )}
                    <button
                      type="button"
                      onClick={() =>
                        onPinObservable({
                          value: obsValue,
                          type: 'entity',
                          relation: 'Public Activity Alert',
                          sourceTarget: result.target,
                        })
                      }
                      className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-[11px] font-medium text-slate-700 dark:text-slate-200"
                    >
                      {saved ? <Check className="w-3 h-3 text-emerald-500" /> : <Bookmark className="w-3 h-3" />}
                      <span>{saved ? 'Saved' : 'Save'}</span>
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Monitored Channels Baseline Table */}
      {watchTargets.length === 0 ? (
        <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30 text-xs text-slate-500 dark:text-slate-400">
          No verified social handles were automatically added for this target yet. Add a handle above (for example Instagram, Threads, Facebook, GitHub, Reddit, or Bluesky) to start passive baseline monitoring.
        </div>
      ) : (
        <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/40 dark:bg-slate-950/20">
          {snapshotList.map(({target, snap}) => (
            <div key={target.id} className="p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    {target.platform}
                  </span>
                  <span className="font-mono text-slate-600 dark:text-slate-300">
                    @{target.handle}
                  </span>
                  <span aria-hidden="true" className="text-slate-400">·</span>
                  <span
                    className={`font-medium ${
                      !snap
                        ? 'text-slate-500 dark:text-slate-400'
                        : snap.onlineState === 'live_now' || snap.onlineState === 'active_recently'
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : snap.probeStatus === 'accessible'
                            ? 'text-blue-700 dark:text-blue-400'
                            : 'text-amber-700 dark:text-amber-400'
                    }`}
                  >
                    {!snap
                      ? 'Pending baseline check'
                      : snap.onlineState === 'live_now'
                        ? 'Live right now'
                        : snap.onlineState === 'active_recently'
                          ? 'Active recently'
                          : snap.probeStatus === 'accessible'
                            ? 'Baseline locked'
                            : snap.probeStatus === 'rate_limited'
                              ? 'Login wall / rate limited'
                              : snap.probeStatus === 'not_found'
                                ? 'Not found'
                                : 'Manual link only'}
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-2">
                  {snap?.latestActivityAt && (
                    <>
                      <span className="tabular-nums">Last public signal: {formatRelativeTime(snap.latestActivityAt)}</span>
                      <span aria-hidden="true">·</span>
                    </>
                  )}
                  {snap?.statsSummary && (
                    <>
                      <span>{snap.statsSummary}</span>
                      <span aria-hidden="true">·</span>
                    </>
                  )}
                  <span>{snap?.signalMethod || 'Ready to probe public metadata / feeds'}</span>
                </div>
              </div>

              <div className="flex items-center gap-1.5 shrink-0">
                {target.url && (
                  <a
                    href={target.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <span>Profile</span>
                    <ArrowUpRight className="w-3 h-3" />
                  </a>
                )}
                <button
                  type="button"
                  onClick={() =>
                    setRemovedIds((prev) => {
                      const next = new Set(prev);
                      next.add(target.id);
                      return next;
                    })
                  }
                  title="Remove from watchlist"
                  className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-slate-500 hover:text-red-600 dark:hover:text-red-400"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
};
