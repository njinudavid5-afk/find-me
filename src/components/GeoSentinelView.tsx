import React, {useCallback, useEffect, useMemo, useState} from 'react';
import {
  ArrowUpRight,
  Bookmark,
  Camera,
  Check,
  Compass,
  MapPin,
  Plane,
  RefreshCw,
  Satellite,
  Search,
  Video,
} from 'lucide-react';
import type {
  GeoOverwatchReport,
  InvestigationResult,
  NearbyCameraSignal,
  PinnedObservable,
} from '../types/osint';
import {decryptTransportAes256, type SealedAesPayload} from '../utils/cryptoVault';
import {OpenSourceMap, type OpenSourceMapMarker} from './OpenSourceMap';

interface GeoSentinelViewProps {
  authSession: {
    token: string;
    transportKeyBase64: string;
  } | null;
  activeResult: InvestigationResult | null;
  report: GeoOverwatchReport | null;
  onReportUpdate: (next: GeoOverwatchReport) => void;
  onPinObservable: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
  pinnedValues: Set<string>;
  isDark?: boolean;
}

const RADIUS_OPTIONS = [1, 5, 10, 25] as const;

export const GeoSentinelView: React.FC<GeoSentinelViewProps> = ({
  authSession,
  activeResult,
  report,
  onReportUpdate,
  onPinObservable,
  pinnedValues,
  isDark = false,
}) => {
  const [locationQuery, setLocationQuery] = useState('');
  const [radiusKm, setRadiusKm] = useState<number>(report?.radiusKm ?? 5);
  const [autoMonitor, setAutoMonitor] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [cameraFilter, setCameraFilter] = useState<'all' | NearbyCameraSignal['cameraType']>('all');

  const fetchOverwatch = useCallback(
    async (opts: {lat?: number; lng?: number; query?: string; label?: string; source?: string; radius?: number}) => {
      if (!authSession) return;
      setLoading(true);
      setError(null);
      try {
        const res = await fetch('/api/osint/geo-overwatch', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authSession.token}`,
          },
          body: JSON.stringify({
            ...(typeof opts.lat === 'number' && typeof opts.lng === 'number'
              ? {lat: opts.lat, lng: opts.lng}
              : {}),
            ...(opts.query ? {query: opts.query} : {}),
            ...(opts.label ? {label: opts.label} : {}),
            ...(opts.source ? {source: opts.source} : {}),
            radiusKm: opts.radius ?? radiusKm,
          }),
        });
        const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
        if (!res.ok || !raw.sealed) {
          throw new Error(raw.error || 'Camera and satellite telemetry scan failed.');
        }
        const decrypted = await decryptTransportAes256<GeoOverwatchReport>(
          raw.sealed,
          authSession.transportKeyBase64
        );
        onReportUpdate(decrypted);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to scan orbital and camera feeds.');
      } finally {
        setLoading(false);
      }
    },
    [authSession, onReportUpdate, radiusKm]
  );

  // Automatic 30-second live refresh when continuous monitoring is armed
  useEffect(() => {
    if (!autoMonitor || !report || !authSession) return;
    const timer = window.setInterval(() => {
      void fetchOverwatch({
        lat: report.anchorLat,
        lng: report.anchorLng,
        label: report.anchorLabel,
        source: report.anchorSource,
        radius: radiusKm,
      });
    }, 30_000);
    return () => window.clearInterval(timer);
  }, [autoMonitor, report, authSession, radiusKm, fetchOverwatch]);

  const handleManualSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const raw = locationQuery.trim();
    if (!raw) {
      if (report) {
        void fetchOverwatch({
          lat: report.anchorLat,
          lng: report.anchorLng,
          label: report.anchorLabel,
          source: report.anchorSource,
          radius: radiusKm,
        });
      }
      return;
    }

    const coordMatch = raw.match(/^\s*([+-]?\d{1,2}(?:\.\d+)?)\s*,\s*([+-]?\d{1,3}(?:\.\d+)?)\s*$/);
    if (coordMatch) {
      const lat = Number.parseFloat(coordMatch[1]);
      const lng = Number.parseFloat(coordMatch[2]);
      if (Number.isFinite(lat) && Number.isFinite(lng) && Math.abs(lat) <= 90 && Math.abs(lng) <= 180) {
        void fetchOverwatch({
          lat,
          lng,
          label: `Coordinates ${lat.toFixed(5)}, ${lng.toFixed(5)}`,
          source: 'Manual Coordinate Lock',
          radius: radiusKm,
        });
        return;
      }
    }

    void fetchOverwatch({
      query: raw,
      radius: radiusKm,
    });
  };

  const filteredCameras = useMemo(() => {
    const list = report?.cameras ?? [];
    if (cameraFilter === 'all') return list;
    return list.filter((c) => c.cameraType === cameraFilter);
  }, [report?.cameras, cameraFilter]);

  const mapMarkers = useMemo<OpenSourceMapMarker[]>(() => {
    if (!report) return [];
    const markers: OpenSourceMapMarker[] = [
      {
        id: 'overwatch-anchor',
        title: activeResult ? `Target Anchor · ${activeResult.target}` : 'Target Lock',
        subtitle: `${report.anchorLabel} (${report.anchorSource})`,
        kind: 'exif',
        lat: report.anchorLat,
        lng: report.anchorLng,
      },
    ];

    for (const cam of filteredCameras.slice(0, 24)) {
      markers.push({
        id: `cam-${cam.id}`,
        title: cam.title,
        subtitle: `${cam.cameraType.toUpperCase()} · ${cam.distanceKm} km away${cam.operator ? ` · ${cam.operator}` : ''}`,
        kind: 'camera',
        lat: cam.lat,
        lng: cam.lng,
      });
    }

    for (const ac of report.aircraft.slice(0, 8)) {
      markers.push({
        id: `ac-${ac.icao24}`,
        title: `Aircraft ${ac.callsign}`,
        subtitle: `${ac.originCountry} · ${ac.distanceKm} km${ac.altitudeMeters ? ` · ${ac.altitudeMeters}m` : ''}`,
        kind: 'aircraft',
        lat: ac.lat,
        lng: ac.lng,
      });
    }

    for (const sat of report.satellites.filter((s) => s.groundRangeKm <= 2500).slice(0, 4)) {
      markers.push({
        id: `sat-${sat.noradId}`,
        title: `Satellite ${sat.name}`,
        subtitle: `${sat.category} · El ${sat.elevationDeg}° · Alt ${sat.altitudeKm} km`,
        kind: 'satellite',
        lat: sat.lat,
        lng: sat.lng,
      });
    }

    return markers;
  }, [report, filteredCameras, activeResult]);

  const overheadCount = useMemo(
    () => (report?.satellites ?? []).filter((s) => s.elevationDeg >= 0).length,
    [report?.satellites]
  );

  return (
    <div className="space-y-6">
      {/* Control Bar */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Orbital &amp; Nearby Camera Overwatch
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Monitors public traffic/surveillance cameras, municipal webcam portals, overhead SGP4 satellites, and nearby aircraft around a resolved target location.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={!report}
              onClick={() => setAutoMonitor((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors ${
                autoMonitor
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : 'border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
              } disabled:opacity-40`}
            >
              <RefreshCw className={`w-3.5 h-3.5 ${autoMonitor && loading ? 'animate-spin' : ''}`} />
              <span>{autoMonitor ? 'Live Monitor: 30s On' : 'Auto-Monitor: Off'}</span>
            </button>

            {report && (
              <button
                type="button"
                disabled={loading}
                onClick={() =>
                  void fetchOverwatch({
                    lat: report.anchorLat,
                    lng: report.anchorLng,
                    label: report.anchorLabel,
                    source: report.anchorSource,
                    radius: radiusKm,
                  })
                }
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50"
              >
                <Compass className="w-3.5 h-3.5" />
                <span>{loading ? 'Scanning Feeds…' : 'Scan Now'}</span>
              </button>
            )}
          </div>
        </div>

        <form onSubmit={handleManualSubmit} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={locationQuery}
              onChange={(e) => setLocationQuery(e.target.value)}
              placeholder="Enter city, street address, or lat, lng coordinates (e.g. 51.5074, -0.1278 or Nairobi)..."
              className="w-full pl-10 pr-4 py-2.5 text-sm rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/70 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>

          <div className="flex items-center gap-1.5 p-1 rounded-xl bg-slate-100 dark:bg-slate-950/70 shrink-0">
            {RADIUS_OPTIONS.map((km) => (
              <button
                key={km}
                type="button"
                onClick={() => {
                  setRadiusKm(km);
                  if (report && !locationQuery.trim()) {
                    void fetchOverwatch({
                      lat: report.anchorLat,
                      lng: report.anchorLng,
                      label: report.anchorLabel,
                      source: report.anchorSource,
                      radius: km,
                    });
                  }
                }}
                className={`px-2.5 py-1.5 text-xs font-mono font-semibold rounded-lg transition-colors tabular-nums ${
                  radiusKm === km
                    ? 'bg-white dark:bg-slate-800 text-blue-600 dark:text-blue-400 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {km} km
              </button>
            ))}
          </div>

          <button
            type="submit"
            disabled={loading || (!locationQuery.trim() && !report)}
            className="px-5 py-2.5 text-xs font-semibold rounded-xl bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            {loading ? 'Locking Sector…' : 'Monitor Location'}
          </button>
        </form>
      </section>

      {error && (
        <div className="rounded-xl border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/20 p-4 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {!report ? (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-8 text-center space-y-3">
          <Satellite className="w-6 h-6 text-blue-500 mx-auto" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            No Target Coordinates Locked Yet
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 max-w-lg mx-auto">
            Investigate any target that reveals coordinates (IP, domain, MAC/BSSID, photo EXIF, or active social location) to monitor it automatically, or enter a city or coordinates above.
          </p>
          {activeResult &&
            (activeResult.geoIp?.latitude !== undefined ||
              activeResult.profileLocations?.[0]?.locationText ||
              activeResult.activeHints?.locationHint) && (
              <div className="pt-1">
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => {
                    if (
                      activeResult.geoIp?.latitude !== undefined &&
                      activeResult.geoIp?.longitude !== undefined
                    ) {
                      void fetchOverwatch({
                        lat: activeResult.geoIp.latitude,
                        lng: activeResult.geoIp.longitude,
                        label:
                          [activeResult.geoIp.city, activeResult.geoIp.country].filter(Boolean).join(', ') ||
                          activeResult.target,
                        source: 'Active Target GeoIP',
                        radius: radiusKm,
                      });
                      return;
                    }
                    const hintPlace =
                      activeResult.profileLocations?.[0]?.resolvedAddress ||
                      activeResult.profileLocations?.[0]?.locationText ||
                      activeResult.activeHints?.locationHint;
                    if (hintPlace) {
                      void fetchOverwatch({query: hintPlace, radius: radiusKm});
                    }
                  }}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50"
                >
                  <Compass className="w-3.5 h-3.5" />
                  <span>
                    {loading
                      ? 'Scanning Cameras & Satellites…'
                      : `Scan Cameras Near ${
                          activeResult.profileLocations?.[0]?.locationText ||
                          activeResult.activeHints?.locationHint ||
                          activeResult.geoIp?.city ||
                          activeResult.target
                        }`}
                  </span>
                </button>
              </div>
            )}
        </section>
      ) : (
        <div className="space-y-6">
          {/* 4-Card Operational Summary */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 space-y-1">
              <div className="text-slate-500 dark:text-slate-400">Locked Coordinates</div>
              <div className="font-mono font-semibold text-sm text-slate-900 dark:text-slate-100 tabular-nums">
                {report.anchorLat.toFixed(5)}, {report.anchorLng.toFixed(5)}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate" title={report.anchorLabel}>
                {report.anchorLabel} · {report.anchorSource}
              </div>
            </div>

            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 space-y-1">
              <div className="text-slate-500 dark:text-slate-400">Nearby Public Cameras</div>
              <div className="font-mono font-semibold text-sm text-slate-900 dark:text-slate-100 tabular-nums">
                {report.cameras.length} within {report.radiusKm} km
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {report.cameras[0]
                  ? `Closest: ${report.cameras[0].distanceKm} km (${report.cameras[0].cameraType})`
                  : 'OpenStreetMap & municipal portals'}
              </div>
            </div>

            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 space-y-1">
              <div className="text-slate-500 dark:text-slate-400">Satellites In Line-of-Sight</div>
              <div className="font-mono font-semibold text-sm text-slate-900 dark:text-slate-100 tabular-nums">
                {overheadCount} Overhead / Horizon
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {report.satellites[0]
                  ? `${report.satellites[0].name} · El ${report.satellites[0].elevationDeg}°`
                  : 'CelesTrak SGP4 & ISS ephemeris'}
              </div>
            </div>

            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 space-y-1">
              <div className="text-slate-500 dark:text-slate-400">Last Telemetry Sweep</div>
              <div className="font-mono font-semibold text-sm text-slate-900 dark:text-slate-100 tabular-nums">
                {report.checkedAt.slice(11, 19)} UTC
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                {report.aircraft.length} aircraft nearby · {autoMonitor ? 'Auto-refreshing every 30s' : 'Manual scan'}
              </div>
            </div>
          </div>

          {report.warnings.length > 0 && (
            <div className="rounded-xl border border-amber-200 dark:border-amber-900/50 bg-amber-50/70 dark:bg-amber-950/20 px-4 py-3 text-xs text-amber-800 dark:text-amber-300">
              {report.warnings.join(' ')}
            </div>
          )}

          {/* Open-Source Satellite & Camera Map */}
          {mapMarkers.length > 0 && (
            <OpenSourceMap
              markers={mapMarkers}
              zoom={13}
              heightClass="h-[360px]"
              isDark={isDark}
              caption={`Overwatch Perimeter · ${report.anchorLabel} (${report.cameras.length} camera nodes, ${overheadCount} visible satellites)`}
            />
          )}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Nearby Cameras & Webcams */}
            <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden flex flex-col">
              <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Camera className="w-4 h-4 text-red-500 shrink-0" />
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Nearby Cameras &amp; Webcams ({filteredCameras.length})
                  </h3>
                </div>
                <div className="flex flex-wrap items-center gap-1 p-0.5 rounded-lg bg-slate-100 dark:bg-slate-950/70 text-[11px]">
                  {(
                    [
                      ['all', 'All'],
                      ['traffic', 'Traffic'],
                      ['surveillance', 'CCTV'],
                      ['webcam', 'Webcams'],
                      ['public_stream', 'Portals'],
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      onClick={() => setCameraFilter(key)}
                      className={`px-2 py-1 rounded font-medium transition-colors ${
                        cameraFilter === key
                          ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100'
                          : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              {filteredCameras.length === 0 ? (
                <div className="p-6 text-xs text-slate-500 dark:text-slate-400 space-y-3">
                  <p>
                    No indexed public cameras matched this filter within {report.radiusKm} km. Expand the perimeter to 10 km or 25 km, or open Street View directly at these coordinates.
                  </p>
                  <div className="flex flex-wrap items-center gap-2">
                    <a
                      href={`https://www.openstreetmap.org/?mlat=${encodeURIComponent(String(report.anchorLat))}&mlon=${encodeURIComponent(String(report.anchorLng))}#map=17/${encodeURIComponent(String(report.anchorLat))}/${encodeURIComponent(String(report.anchorLng))}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-blue-600 dark:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium"
                    >
                      <MapPin className="w-3.5 h-3.5" />
                      <span>Open in OpenStreetMap</span>
                      <ArrowUpRight className="w-3.5 h-3.5" />
                    </a>
                  </div>
                </div>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-[480px] overflow-y-auto">
                  {filteredCameras.map((cam) => {
                    const coordStr = `${cam.lat.toFixed(5)}, ${cam.lng.toFixed(5)}`;
                    const isSaved = pinnedValues.has(coordStr);
                    return (
                      <div key={cam.id} className="p-3.5 space-y-2 text-xs hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                              {cam.title}
                            </div>
                            <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-1.5">
                              <span className="font-mono uppercase font-semibold text-red-600 dark:text-red-400">
                                {cam.cameraType.replace('_', ' ')}
                              </span>
                              <span>·</span>
                              <span className="font-mono tabular-nums">
                                {cam.distanceKm > 0 ? `${cam.distanceKm} km away` : 'City-wide portal'}
                              </span>
                              {cam.operator && (
                                <>
                                  <span>·</span>
                                  <span>{cam.operator}</span>
                                </>
                              )}
                              {cam.direction && (
                                <>
                                  <span>·</span>
                                  <span className="font-mono">Heading {cam.direction}</span>
                                </>
                              )}
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() =>
                              onPinObservable({
                                value: coordStr,
                                type: 'entity',
                                relation: `Nearby Camera (${cam.cameraType})`,
                                sourceTarget: report.anchorLabel,
                                sourceAttribution: cam.source,
                                note: cam.title,
                              })
                            }
                            className={`inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] font-medium shrink-0 ${
                              isSaved
                                ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                                : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                            }`}
                          >
                            {isSaved ? <Check className="w-3 h-3" /> : <Bookmark className="w-3 h-3" />}
                            <span>{isSaved ? 'Saved' : 'Save'}</span>
                          </button>
                        </div>

                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                            {coordStr}
                          </span>
                          <div className="flex flex-wrap items-center gap-2 text-[11px]">
                            <a
                              href={cam.streetViewUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium"
                            >
                              <MapPin className="w-3 h-3" />
                              <span>Street View</span>
                            </a>
                            <a
                              href={cam.mapUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 dark:border-slate-700 text-blue-600 dark:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium"
                            >
                              <span>Map</span>
                              <ArrowUpRight className="w-3 h-3" />
                            </a>
                            {cam.streamOrSourceUrl && (
                              <a
                                href={cam.streamOrSourceUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-blue-600 text-white hover:bg-blue-700 font-medium"
                              >
                                <Video className="w-3 h-3" />
                                <span>{cam.cameraType === 'public_stream' || cam.cameraType === 'webcam' ? 'Feed' : 'Registry'}</span>
                              </a>
                            )}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            {/* Overhead Satellites (SGP4 Live Pass Telemetry) */}
            <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden flex flex-col">
              <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Satellite className="w-4 h-4 text-violet-500 shrink-0" />
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Overhead &amp; Horizon Satellites ({report.satellites.length})
                  </h3>
                </div>
                <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  SGP4 · Live Ephemeris
                </span>
              </div>

              {report.satellites.length === 0 ? (
                <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
                  No orbital passes returned on this sweep. Click Scan Now to retry CelesTrak and live ephemeris feeds.
                </div>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-[480px] overflow-y-auto">
                  {report.satellites.map((sat) => (
                    <div key={sat.noradId} className="p-3.5 space-y-1.5 text-xs hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                      <div className="flex items-center justify-between gap-2">
                        <div className="min-w-0 flex items-center gap-2">
                          <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                            {sat.name}
                          </span>
                          <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                            NORAD {sat.noradId}
                          </span>
                        </div>
                        <span
                          className={`font-mono text-[11px] font-semibold uppercase shrink-0 ${
                            sat.overheadStatus === 'directly_overhead'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : sat.overheadStatus === 'in_horizon'
                                ? 'text-blue-600 dark:text-blue-400'
                                : 'text-slate-500 dark:text-slate-400'
                          }`}
                        >
                          {sat.overheadStatus === 'directly_overhead'
                            ? 'Directly Overhead'
                            : sat.overheadStatus === 'in_horizon'
                              ? 'In Horizon'
                              : 'Approaching'}
                        </span>
                      </div>

                      <div className="text-[11px] text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-2 font-mono tabular-nums">
                        <span className="font-sans font-medium text-slate-700 dark:text-slate-300">
                          {sat.category}
                        </span>
                        <span>·</span>
                        <span>El {sat.elevationDeg}° / Az {sat.azimuthDeg}°</span>
                        <span>·</span>
                        <span>Alt {sat.altitudeKm} km</span>
                        <span>·</span>
                        <span>Vel {sat.velocityKms} km/s</span>
                      </div>

                      <div className="text-[11px] text-slate-500 dark:text-slate-400 flex flex-wrap items-center justify-between gap-2 font-mono tabular-nums">
                        <span>
                          Ground Range: {sat.groundRangeKm.toLocaleString()} km · Swath Radius: ~{sat.footprintRadiusKm.toLocaleString()} km
                        </span>
                        <span className="font-sans text-[10px] text-slate-400">{sat.source}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>

          {/* Nearby ADS-B Aircraft Layer */}
          {report.aircraft.length > 0 && (
            <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
              <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Plane className="w-4 h-4 text-sky-500 shrink-0" />
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Nearby Airborne Transponders ({report.aircraft.length})
                  </h3>
                </div>
                <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  OpenSky Network ADS-B
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 divide-y sm:divide-y-0 sm:gap-px bg-slate-200 dark:bg-slate-800">
                {report.aircraft.map((ac) => (
                  <div
                    key={ac.icao24}
                    className="p-3.5 bg-white dark:bg-slate-900/90 text-xs space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {ac.callsign}
                      </span>
                      <span className="font-mono text-[11px] text-sky-600 dark:text-sky-400 tabular-nums">
                        {ac.distanceKm} km away
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                      {ac.originCountry} · ICAO {ac.icao24.toUpperCase()}
                      {ac.altitudeMeters !== undefined ? ` · ${ac.altitudeMeters}m` : ''}
                      {ac.headingDeg !== undefined ? ` · ${ac.headingDeg}°` : ''}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}
    </div>
  );
};
